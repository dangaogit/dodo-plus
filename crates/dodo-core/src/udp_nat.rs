//! UDP NAT: generation-scoped sockets and receivers, plus shared DNS sockets.
//!
//! Standard single-question DNS queries of at most 512 bytes to UDP/53 share a
//! resolver socket. Other UDP, including DNS on configured nonstandard ports,
//! uses endpoint-independent source mappings and address-dependent filtering.
//! Payloads remain unchanged. Shared queries receive
//! unique upstream IDs for the lifetime of that socket; replies must match the
//! resolver endpoint, response header, question, and five-second deadline.
//! Pending admission protects existing requests (128/resolver, 4096/NAT, plus an
//! optional process budget). An exhausted ID pool rotates only after all pending
//! requests finish, binding the replacement before releasing the old port.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::ops::Deref;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, Weak};
use std::time::Duration;

use rand_core::{OsRng, RngCore};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{Instant, sleep_until, timeout};
use tracing::{debug, warn};

use crate::egress::EgressPolicy;
use crate::fd_pressure::{self, process_fd_snapshot};
#[cfg(test)]
use crate::ipv4_udp::parse_udp_v4;
use crate::ipv4_udp::{UdpV4Packet, UdpView, build_udp_v4, view_udp_v4};
use crate::lru::LruMap;

const DEFAULT_MAX: usize = 4096;
const DEFAULT_SESSION_MAX_SOCKETS: usize = 256;
const PEERS_PER_BINDING: usize = 256;
const DEFAULT_IDLE: Duration = Duration::from_secs(60);
const DNS_PENDING_TTL: Duration = Duration::from_secs(5);
const MAX_DNS_PENDING_PER_RESOLVER: usize = 128;
const MAX_DNS_PENDING: usize = 4096;
const MAX_DNS_SHARES: usize = 64;
const MAX_SHARED_DNS_QUERY_LEN: usize = 512;
/// Grace period for UDP replies already in flight when a tunnel input closes.
pub const REPLY_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UdpFlowKey {
    pub src: Ipv4Addr,
    pub sport: u16,
    pub dst: Ipv4Addr,
    pub dport: u16,
}

/// Ordinary UDP mappings depend only on the client source endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UdpSrcKey {
    pub src: Ipv4Addr,
    pub sport: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct DnsDest {
    ip: Ipv4Addr,
    port: u16,
}

// Permits live with the actual socket, including an in-flight send or a receiver
// that has been cancelled but has not yet been polled to completion.
struct NatSocket {
    socket: UdpSocket,
    _local_permit: OwnedSemaphorePermit,
    _global_permit: Option<OwnedSemaphorePermit>,
    _memory_permit: Option<OwnedSemaphorePermit>,
}

impl Deref for NatSocket {
    type Target = UdpSocket;

    fn deref(&self) -> &UdpSocket {
        &self.socket
    }
}

struct LastActivity {
    epoch: Instant,
    nanos: AtomicU64,
}
impl LastActivity {
    fn at(epoch: Instant) -> Self {
        Self {
            epoch,
            nanos: AtomicU64::new(0),
        }
    }
    fn instant(&self) -> Instant {
        self.epoch + Duration::from_nanos(self.nanos.load(Ordering::Relaxed))
    }
    fn elapsed(&self) -> Duration {
        Instant::now().saturating_duration_since(self.instant())
    }
    fn touch(&self) {
        let nanos = self.epoch.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        self.nanos.fetch_max(nanos, Ordering::Relaxed);
    }
}

struct NatFlow {
    peers: LruMap<Ipv4Addr, Instant>,
    sock: Arc<NatSocket>,
    last: Arc<LastActivity>,
    generation: u64,
    cancel: watch::Sender<bool>,
    receiver: Option<AbortHandle>,
}

impl Drop for NatFlow {
    fn drop(&mut self) {
        self.cancel.send_replace(true);
        if let Some(receiver) = &self.receiver {
            receiver.abort();
        }
    }
}

struct DnsShare {
    flow: NatFlow,
    pending: HashMap<u16, Box<DnsPending>>,
    // A wire ID is used only once on this socket, even after a successful
    // response. Late duplicates cannot match a newer transaction.
    assigned_ids: u32,
    used_ids: Box<[u64; 1024]>,
    pending_changed: Arc<Notify>,
}

struct DnsPending {
    key: UdpFlowKey,
    original_id: u16,
    question: DnsQuestion,
    deadline: Instant,
    _local_permit: OwnedSemaphorePermit,
    _global_permit: Option<OwnedSemaphorePermit>,
}

// DNS names have at most 255 expanded wire bytes. Keeping the canonical
// question inline bounds parsing/storage independently of attacker input.
#[derive(Debug, PartialEq, Eq)]
struct DnsQuestion {
    name: [u8; 255],
    name_len: usize,
    qtype: u16,
    qclass: u16,
}

impl DnsShare {
    fn allocate_id(&mut self) -> u16 {
        // Preserve DNS ID entropy while prohibiting reuse on a socket. A fixed
        // 8 KiB bitmap bounds historical state; the pending map stays small.
        for _ in 0..8 {
            let id = OsRng.next_u32() as u16;
            let word = &mut self.used_ids[usize::from(id) / 64];
            let mask = 1u64 << (id % 64);
            if *word & mask == 0 {
                *word |= mask;
                self.assigned_ids += 1;
                return id;
            }
        }
        // Near exhaustion random retries become expensive. Scan at most 1024
        // words to find the next unused bit; the caller checked availability.
        let (index, word) = self
            .used_ids
            .iter_mut()
            .enumerate()
            .find(|(_, word)| **word != u64::MAX)
            .expect("wire ID availability checked before allocation");
        let bit = (!*word).trailing_zeros();
        *word |= 1u64 << bit;
        self.assigned_ids += 1;
        (index * 64 + bit as usize) as u16
    }
}

type Flows = Mutex<HashMap<UdpSrcKey, NatFlow>>;
type DnsShares = Mutex<HashMap<DnsDest, DnsShare>>;

struct Receiver {
    last: Arc<LastActivity>,
    sock: Arc<NatSocket>,
    generation: u64,
    reply_tx: mpsc::Sender<Vec<u8>>,
    shutdown: watch::Receiver<Option<Instant>>,
    cancel: watch::Receiver<bool>,
    idle: Duration,
}

/// Userspace UDP NAT. Replies are L3 datagrams on `reply_tx`.
/// Each entry cancels its receiver on removal; receivers only weakly own tables.
pub struct UdpNat {
    flows: Arc<Flows>,
    dns: Arc<DnsShares>,
    // Maintenance owns only Weak references, never extending the NAT lifetime.
    receivers: Arc<StdMutex<JoinSet<()>>>,
    sweeper: OnceLock<AbortHandle>,
    shared_sweeper: bool,
    reply_tx: mpsc::Sender<Vec<u8>>,
    shutdown: watch::Sender<Option<Instant>>,
    socket_slots: Arc<Semaphore>,
    global_socket_slots: Option<Arc<Semaphore>>,
    memory_budget: Option<Arc<Semaphore>>,
    dns_pending_slots: Arc<Semaphore>,
    global_dns_pending_slots: Option<Arc<Semaphore>>,
    egress_policy: EgressPolicy,
    next_generation: AtomicU64,
    idle: Duration,
}

impl UdpNat {
    pub fn new(reply_tx: mpsc::Sender<Vec<u8>>) -> Self {
        let (shutdown, _) = watch::channel(None);
        Self {
            flows: Arc::new(Mutex::new(HashMap::new())),
            dns: Arc::new(Mutex::new(HashMap::new())),
            receivers: Arc::new(StdMutex::new(JoinSet::new())),
            sweeper: OnceLock::new(),
            shared_sweeper: false,
            reply_tx,
            shutdown,
            socket_slots: Arc::new(Semaphore::new(DEFAULT_MAX)),
            global_socket_slots: None,
            memory_budget: None,
            dns_pending_slots: Arc::new(Semaphore::new(MAX_DNS_PENDING)),
            global_dns_pending_slots: None,
            egress_policy: EgressPolicy::client_direct(),
            next_generation: AtomicU64::new(1),
            idle: DEFAULT_IDLE,
        }
    }

    /// Share a process-wide socket budget, covering admission through final drop.
    /// DNS sockets consume the same budget as ordinary UDP sockets.
    pub fn with_socket_budget(
        reply_tx: mpsc::Sender<Vec<u8>>,
        socket_slots: Arc<Semaphore>,
    ) -> Self {
        let mut nat = Self::new(reply_tx);
        nat.global_socket_slots = Some(socket_slots);
        nat
    }

    /// Account shared DNS transactions against a process-wide pending budget.
    /// Each permit covers at most 1024 bytes of transaction/table storage.
    pub fn with_resource_budgets(
        reply_tx: mpsc::Sender<Vec<u8>>,
        socket_slots: Arc<Semaphore>,
        dns_pending_slots: Arc<Semaphore>,
    ) -> Self {
        let mut nat = Self::with_socket_budget(reply_tx, socket_slots);
        nat.global_dns_pending_slots = Some(dns_pending_slots);
        nat
    }

    pub fn with_session_sweeper(
        reply_tx: mpsc::Sender<Vec<u8>>,
        socket_slots: Arc<Semaphore>,
        dns_pending_slots: Arc<Semaphore>,
        sweeper: &crate::sweep::SessionSweeper,
        memory_budget: Option<Arc<Semaphore>>,
    ) -> Arc<Self> {
        let mut nat = Self::with_resource_budgets(reply_tx, socket_slots, dns_pending_slots)
            .with_max_sockets(DEFAULT_SESSION_MAX_SOCKETS);
        nat.shared_sweeper = true;
        nat.memory_budget = memory_budget;
        let nat = Arc::new(nat);
        sweeper.register(&nat);
        nat
    }

    pub fn set_egress_policy(&mut self, policy: EgressPolicy) {
        self.egress_policy = policy;
    }

    pub fn with_egress_policy(mut self, policy: EgressPolicy) -> Self {
        self.egress_policy = policy;
        self
    }

    pub fn with_max_sockets(mut self, max: usize) -> Self {
        self.socket_slots = Arc::new(Semaphore::new(max));
        self
    }

    /// Reject new sends and stop receivers after at most a short reply drain.
    /// Dropping the NAT cancels that drain immediately.
    pub fn shutdown(&self) {
        if let Some(task) = self.sweeper.get() {
            task.abort();
        }
        self.shutdown.send_if_modified(|deadline| {
            if deadline.is_some() {
                return false;
            }
            *deadline = Some(Instant::now() + REPLY_DRAIN_TIMEOUT);
            true
        });
    }

    /// Cancel all flows and wait for receiver/socket release, even with a full queue.
    pub async fn shutdown_and_wait(&self) {
        self.shutdown();
        // Remove entries before waiting so cancellation of this future cannot
        // leave sockets retained by entries whose tasks have been aborted.
        self.flows.lock().await.clear();
        self.dns.lock().await.clear();
        let mut receivers = {
            let mut owned = self.receivers.lock().expect("UDP NAT receivers");
            std::mem::replace(&mut *owned, JoinSet::new())
        };
        // Cancelled receivers share one completion deadline, rather than a
        // per-task timeout that multiplies shutdown latency by the flow count.
        if timeout(REPLY_DRAIN_TIMEOUT, async {
            while receivers.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            receivers.abort_all();
            while receivers.join_next().await.is_some() {}
        }
    }

    /// Reject ingress while allowing already-sent datagrams a bounded reply drain.
    /// The reply consumer must remain active while this future runs.
    pub async fn drain_and_wait(&self) {
        self.shutdown();
        let deadline = (*self.shutdown.borrow()).expect("shutdown deadline");
        let mut receivers = {
            let mut owned = self.receivers.lock().expect("UDP NAT receivers");
            std::mem::replace(&mut *owned, JoinSet::new())
        };
        tokio::select! {
            biased;
            _ = sleep_until(deadline) => {},
            _ = async { while receivers.join_next().await.is_some() {} } => {},
        }
        // Remove entries before the final await, preserving cancellation safety.
        self.flows.lock().await.clear();
        self.dns.lock().await.clear();
        receivers.abort_all();
        while receivers.join_next().await.is_some() {}
    }

    pub async fn flow_count(&self) -> usize {
        self.flows.lock().await.len()
    }

    pub async fn dns_share_count(&self) -> usize {
        self.dns.lock().await.len()
    }

    pub async fn handle_ip(&self, ip_packet: &[u8]) -> anyhow::Result<()> {
        if self.shutdown.borrow().is_some() {
            return Ok(());
        }
        self.ensure_sweeper();
        let pkt = match view_udp_v4(ip_packet) {
            Ok(p) => p,
            Err(_) => return Ok(()),
        };
        if !self
            .egress_policy
            .allows(SocketAddrV4::new(pkt.dst, pkt.dst_port))
        {
            return Ok(());
        }
        let key = UdpFlowKey {
            src: pkt.src,
            sport: pkt.src_port,
            dst: pkt.dst,
            dport: pkt.dst_port,
        };
        if should_share_dns(&pkt) {
            return self.send_shared_dns(key, &pkt).await;
        }
        let key = UdpSrcKey {
            src: pkt.src,
            sport: pkt.src_port,
        };
        let (sock, generation, cancel) = {
            let mut flows = self.flows.lock().await;
            if self.shutdown.borrow().is_some() {
                return Ok(());
            }
            if flows
                .get(&key)
                .is_some_and(|flow| flow.last.elapsed() >= self.idle)
            {
                flows.remove(&key);
            }
            if let Some(flow) = flows.get_mut(&key) {
                flow.last.touch();
            } else {
                let Some(sock) = self.bind_socket()? else {
                    return Ok(());
                };
                let (mut flow, receiver) = self.new_flow(sock);
                let receiver = self
                    .receivers
                    .lock()
                    .expect("UDP NAT receivers")
                    .spawn(recv_loop(receiver, key, Arc::downgrade(&self.flows)));
                flow.receiver = Some(receiver);
                flows.insert(key, flow);
            }
            let flow = flows.get_mut(&key).expect("admitted UDP flow");
            flow.peers.insert(pkt.dst, Instant::now());
            (flow.sock.clone(), flow.generation, flow.cancel.subscribe())
        };
        let dest = SocketAddr::from((pkt.dst, pkt.dst_port));
        if let Err(error) = self.send(&sock, cancel, &pkt.payload, dest).await {
            if is_destination_send_error(&error) {
                debug!(%error, %dest, "udp nat send ignored destination error");
            } else {
                warn!(%error, %dest, "udp nat send");
                remove_flow(&self.flows, &key, generation).await;
            }
        }
        Ok(())
    }

    fn bind_socket(&self) -> anyhow::Result<Option<Arc<NatSocket>>> {
        let Ok(local_permit) = self.socket_slots.clone().try_acquire_owned() else {
            fd_pressure::UDP_NAT_MAX_FLOW_DROPS.fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        };
        let global_permit = if let Some(slots) = &self.global_socket_slots {
            match slots.clone().try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    fd_pressure::UDP_NAT_MAX_FLOW_DROPS.fetch_add(1, Ordering::Relaxed);
                    return Ok(None);
                }
            }
        } else {
            None
        };
        let memory_permit = if let Some(budget) = &self.memory_budget {
            match budget
                .clone()
                .try_acquire_many_owned((crate::capacity::UDP_SOCKET_BYTES / 1024) as u32)
            {
                Ok(permit) => Some(permit),
                Err(_) => {
                    fd_pressure::UDP_NAT_MAX_FLOW_DROPS.fetch_add(1, Ordering::Relaxed);
                    return Ok(None);
                }
            }
        } else {
            None
        };
        match bind_udp_socket() {
            Ok(socket) => Ok(Some(Arc::new(NatSocket {
                socket,
                _local_permit: local_permit,
                _global_permit: global_permit,
                _memory_permit: memory_permit,
            }))),
            Err(BindOutcome::Emfile) => Ok(None),
            Err(BindOutcome::Other(error)) => Err(error.into()),
        }
    }

    fn new_flow(&self, sock: Arc<NatSocket>) -> (NatFlow, Receiver) {
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let (cancel, cancelled) = watch::channel(false);
        let last = Arc::new(LastActivity::at(Instant::now()));
        let receiver = Receiver {
            last: last.clone(),
            sock: sock.clone(),
            generation,
            reply_tx: self.reply_tx.clone(),
            shutdown: self.shutdown.subscribe(),
            cancel: cancelled,
            idle: self.idle,
        };
        (
            NatFlow {
                peers: LruMap::new(PEERS_PER_BINDING),
                sock,
                last,
                generation,
                cancel,
                receiver: None,
            },
            receiver,
        )
    }

    async fn send(
        &self,
        sock: &NatSocket,
        mut cancel: watch::Receiver<bool>,
        payload: &[u8],
        dest: SocketAddr,
    ) -> io::Result<()> {
        let mut shutdown = self.shutdown.subscribe();
        if *cancel.borrow() || shutdown.borrow().is_some() {
            return Ok(());
        }
        tokio::select! {
            biased;
            _ = cancel.changed() => Ok(()),
            _ = shutdown.changed() => Ok(()),
            result = sock.send_to(payload, dest) => result.map(|_| ()),
        }
    }

    async fn send_shared_dns(&self, key: UdpFlowKey, pkt: &UdpView<'_>) -> anyhow::Result<()> {
        if !self
            .egress_policy
            .allows(SocketAddrV4::new(pkt.dst, pkt.dst_port))
        {
            return Ok(());
        }
        self.ensure_sweeper();
        let Some(question) = shared_dns_question(&pkt.payload) else {
            return Ok(());
        };
        let id = dns_message_id(&pkt.payload).expect("validated DNS header");
        let dest_key = DnsDest {
            ip: pkt.dst,
            port: pkt.dst_port,
        };
        let (sock, generation, cancel, wire_id) = {
            let mut dns = self.dns.lock().await;
            if self.shutdown.borrow().is_some() {
                return Ok(());
            }
            if dns
                .get(&dest_key)
                .is_some_and(|share| share.flow.last.elapsed() >= self.idle)
            {
                dns.remove(&dest_key);
            }
            let now = Instant::now();
            if let Some(share) = dns.get_mut(&dest_key) {
                share.pending.retain(|_, pending| pending.deadline > now);
                // Never evict a valid request to admit a new one, including at
                // wire-ID exhaustion. Rotation happens only once all finish.
                if share.pending.len() >= MAX_DNS_PENDING_PER_RESOLVER
                    || (share.assigned_ids > u32::from(u16::MAX) && !share.pending.is_empty())
                {
                    return Ok(());
                }
            }
            if !dns.contains_key(&dest_key) && dns.len() >= MAX_DNS_SHARES {
                return Ok(());
            }
            let Ok(local_permit) = self.dns_pending_slots.clone().try_acquire_owned() else {
                return Ok(());
            };
            let global_permit = if let Some(slots) = &self.global_dns_pending_slots {
                match slots.clone().try_acquire_owned() {
                    Ok(permit) => Some(permit),
                    Err(_) => return Ok(()),
                }
            } else {
                None
            };
            let rotate = dns
                .get(&dest_key)
                .is_some_and(|share| share.assigned_ids > u32::from(u16::MAX));
            if rotate || !dns.contains_key(&dest_key) {
                // Bind before retiring the old socket so the OS cannot assign
                // the replacement its still-live predecessor's source port.
                let Some(sock) = self.bind_socket()? else {
                    return Ok(());
                };
                let (mut flow, receiver) = self.new_flow(sock);
                let pending_changed = Arc::new(Notify::new());
                let receiver =
                    self.receivers
                        .lock()
                        .expect("UDP NAT receivers")
                        .spawn(recv_loop_dns(
                            receiver,
                            dest_key,
                            Arc::downgrade(&self.dns),
                            pending_changed.clone(),
                        ));
                flow.receiver = Some(receiver);
                dns.insert(
                    dest_key,
                    DnsShare {
                        flow,
                        pending: HashMap::new(),
                        assigned_ids: 0,
                        used_ids: Box::new([0; 1024]),
                        pending_changed,
                    },
                );
            }
            let share = dns.get_mut(&dest_key).expect("admitted DNS share");
            let wire_id = share.allocate_id();
            share.pending.insert(
                wire_id,
                Box::new(DnsPending {
                    key,
                    original_id: id,
                    question,
                    deadline: now + DNS_PENDING_TTL,
                    _local_permit: local_permit,
                    _global_permit: global_permit,
                }),
            );
            share.flow.last.touch();
            share.pending_changed.notify_one();
            (
                share.flow.sock.clone(),
                share.flow.generation,
                share.flow.cancel.subscribe(),
                wire_id,
            )
        };
        let dest = SocketAddr::from((pkt.dst, pkt.dst_port));
        let mut payload = pkt.payload.to_vec();
        payload[..2].copy_from_slice(&wire_id.to_be_bytes());
        if let Err(error) = self.send(&sock, cancel, &payload, dest).await {
            warn!(%error, %dest, "udp nat dns send");
            let mut dns = self.dns.lock().await;
            if let Some(share) = dns
                .get_mut(&dest_key)
                .filter(|share| share.flow.generation == generation)
            {
                share.pending.remove(&wire_id);
            }
        }
        Ok(())
    }

    // Start once on first use, so construction remains valid outside a runtime.
    fn ensure_sweeper(&self) {
        if self.shared_sweeper {
            return;
        }
        self.sweeper.get_or_init(|| {
            let flows = Arc::downgrade(&self.flows);
            let dns = Arc::downgrade(&self.dns);
            let receivers = Arc::downgrade(&self.receivers);
            let idle = self.idle;
            let period = (idle / 4).clamp(Duration::from_secs(1), Duration::from_secs(15));
            let mut shutdown = self.shutdown.subscribe();
            tokio::spawn(async move {
                if shutdown.borrow().is_some() { return; }
                let mut tick = tokio::time::interval(period);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        biased;
                        _ = shutdown.changed() => break,
                        _ = tick.tick() => {
                            let (Some(flows), Some(dns), Some(receivers)) =
                                (flows.upgrade(), dns.upgrade(), receivers.upgrade()) else { break; };
                            sweep_tables(&flows, &dns, &receivers, idle).await;
                        }
                    }
                }
            }).abort_handle()
        });
    }

    #[cfg(test)]
    async fn sweep(&self) {
        sweep_tables(&self.flows, &self.dns, &self.receivers, self.idle).await;
    }
}

impl crate::sweep::Sweep for UdpNat {
    fn sweep(&self) -> crate::sweep::SweepFuture<'_> {
        Box::pin(async move {
            sweep_tables(&self.flows, &self.dns, &self.receivers, self.idle).await;
        })
    }
}

impl Drop for UdpNat {
    fn drop(&mut self) {
        self.shutdown();
        self.receivers
            .lock()
            .expect("UDP NAT receivers")
            .abort_all();
    }
}

async fn sweep_tables(
    flows: &Flows,
    dns: &DnsShares,
    receivers: &StdMutex<JoinSet<()>>,
    idle: Duration,
) {
    let now = Instant::now();
    flows
        .lock()
        .await
        .retain(|_, flow| now.saturating_duration_since(flow.last.instant()) < idle);
    dns.lock()
        .await
        .retain(|_, share| now.saturating_duration_since(share.flow.last.instant()) < idle);
    let mut receivers = receivers.lock().expect("UDP NAT receivers");
    while receivers.try_join_next().is_some() {}
}

fn is_destination_send_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::PermissionDenied
            | io::ErrorKind::InvalidInput
            | io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
    ) {
        return true;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Networking::WinSock::{
            WSAEACCES, WSAEADDRNOTAVAIL, WSAEHOSTUNREACH, WSAEINVAL, WSAEMSGSIZE, WSAENETUNREACH,
        };
        matches!(
            err.raw_os_error(),
            Some(
                WSAEACCES
                    | WSAEINVAL
                    | WSAEMSGSIZE
                    | WSAEADDRNOTAVAIL
                    | WSAENETUNREACH
                    | WSAEHOSTUNREACH
            )
        )
    }
    #[cfg(unix)]
    matches!(
        err.raw_os_error(),
        Some(
            libc::EACCES
                | libc::EPERM
                | libc::EINVAL
                | libc::EADDRNOTAVAIL
                | libc::ENETUNREACH
                | libc::EHOSTUNREACH
        )
    )
}

#[cfg(all(windows, test))]
#[test]
fn winsock_destination_errors_are_not_resource_exhaustion() {
    for code in [10013, 10022, 10040, 10049, 10051, 10065] {
        assert!(is_destination_send_error(&io::Error::from_raw_os_error(
            code
        )));
    }
    assert!(!is_destination_send_error(&io::Error::from_raw_os_error(
        10055
    )));
}

enum BindOutcome {
    Emfile,
    Other(io::Error),
}

fn bind_udp_socket() -> Result<UdpSocket, BindOutcome> {
    let snap = process_fd_snapshot();
    if snap.under_pressure() {
        warn!(
            open = snap.open,
            soft = snap.soft_limit,
            hard = snap.hard_limit,
            "udp nat bind under fd pressure"
        );
    }
    let std = match std::net::UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(e) if fd_pressure::is_emfile(&e) => {
            fd_pressure::UDP_NAT_EMFILE.fetch_add(1, Ordering::Relaxed);
            warn!(
                error = %e,
                open = snap.open,
                soft = snap.soft_limit,
                hard = snap.hard_limit,
                "udp nat bind: Too many open files"
            );
            return Err(BindOutcome::Emfile);
        }
        Err(e) => return Err(BindOutcome::Other(e)),
    };
    if let Err(e) = std.set_nonblocking(true) {
        return Err(BindOutcome::Other(e));
    }
    match UdpSocket::from_std(std) {
        Ok(s) => Ok(s),
        Err(e) => Err(BindOutcome::Other(e)),
    }
}

fn dns_message_id(payload: &[u8]) -> Option<u16> {
    if payload.len() < 2 {
        return None;
    }
    Some(u16::from_be_bytes([payload[0], payload[1]]))
}

fn should_share_dns(pkt: &UdpView<'_>) -> bool {
    // Explicit DNS service only. Nonstandard ports, larger queries and other
    // unsupported messages retain ordinary five-tuple NAT without rewriting.
    pkt.dst_port == 53 && shared_dns_question(&pkt.payload).is_some()
}

fn shared_dns_question(payload: &[u8]) -> Option<DnsQuestion> {
    // Rewriting needs one temporary request copy. Bound it so a pending permit
    // covers both transaction storage and the send buffer, including EDNS queries
    // that advertise large responses. Larger requests remain ordinary UDP.
    if payload.len() > MAX_SHARED_DNS_QUERY_LEN {
        return None;
    }
    dns_question(payload, false)
}

fn dns_question(payload: &[u8], response: bool) -> Option<DnsQuestion> {
    let header = payload.get(..12)?;
    let flags = u16::from_be_bytes([header[2], header[3]]);
    // Share only standard QUERY with one question. Other opcodes/multi-question
    // protocols remain ordinary UDP; responses must carry QR and the question.
    if (flags & 0x8000 != 0) != response
        || flags & 0x7800 != 0
        || u16::from_be_bytes([header[4], header[5]]) != 1
    {
        return None;
    }
    let mut question = DnsQuestion {
        name: [0; 255],
        name_len: 0,
        qtype: 0,
        qclass: 0,
    };
    let mut at = 12usize;
    let mut end = None;
    // Limit pointer chains as well as expanded bytes: cycles and long chains
    // must terminate in bounded work without heap allocation.
    for _ in 0..128 {
        let label = *payload.get(at)?;
        if label & 0xc0 == 0xc0 {
            let low = *payload.get(at + 1)?;
            end.get_or_insert(at + 2);
            at = usize::from(u16::from_be_bytes([label & 0x3f, low]));
            if at < 12 {
                return None;
            }
            continue;
        }
        if label & 0xc0 != 0 {
            return None;
        }
        let len = usize::from(label);
        let next = at.checked_add(1 + len)?;
        let bytes = payload.get(at..next)?;
        let name_end = question.name_len.checked_add(bytes.len())?;
        let target = question.name.get_mut(question.name_len..name_end)?;
        target.copy_from_slice(bytes);
        // Label lengths remain unchanged; ASCII domain case is insignificant.
        target[1..].make_ascii_lowercase();
        question.name_len = name_end;
        at = next;
        if len == 0 {
            let end = end.unwrap_or(at);
            let tail = payload.get(end..end.checked_add(4)?)?;
            question.qtype = u16::from_be_bytes([tail[0], tail[1]]);
            question.qclass = u16::from_be_bytes([tail[2], tail[3]]);
            return Some(question);
        }
    }
    None
}

async fn recv_loop(mut receiver: Receiver, key: UdpSrcKey, flows: Weak<Flows>) {
    let mut buf = vec![0u8; 65535];
    let mut drain = None;
    loop {
        let deadline = receiver.last.instant() + receiver.idle;
        if let Some(deadline) = *receiver.shutdown.borrow_and_update() {
            drain = Some(deadline);
        }
        let deadline = drain.map_or(deadline, |drain| deadline.min(drain));
        if *receiver.cancel.borrow() {
            break;
        }
        if Instant::now() >= deadline {
            if drain.is_some_and(|end| Instant::now() >= end) {
                break;
            }
            // Activity can advance after the atomic deadline snapshot. Recheck
            // and remove under the table lock, only on this expiry cold path.
            let Some(flows) = flows.upgrade() else { break };
            let mut flows = flows.lock().await;
            if let Some(flow) = flows
                .get(&key)
                .filter(|f| f.generation == receiver.generation)
            {
                if flow.last.elapsed() < receiver.idle {
                    continue;
                }
                flows.remove(&key);
            }
            break;
        }
        tokio::select! {
            biased;
            _ = receiver.cancel.changed() => break,
            _ = receiver.reply_tx.closed() => break,
            _ = receiver.shutdown.changed(), if drain.is_none() => continue,
            _ = sleep_until(deadline) => continue,
            result = receiver.sock.recv_from(&mut buf) => match result {
                Ok((n, from)) => {
                    if !deliver_reply(&key, &receiver, &flows, &buf[..n], from).await {
                        break;
                    }
                }
                Err(error) => {
                    debug!(%error, ?key, "udp nat recv exit");
                    break;
                }
            }
        }
    }
    if let Some(flows) = flows.upgrade() {
        remove_flow(&flows, &key, receiver.generation).await;
    }
}

async fn recv_loop_dns(
    mut receiver: Receiver,
    key: DnsDest,
    dns: Weak<DnsShares>,
    pending_changed: Arc<Notify>,
) {
    let mut buf = vec![0u8; 65535];
    let mut drain = None;
    loop {
        let (deadline, pending_deadline) = {
            let Some(dns) = dns.upgrade() else { break };
            let mut dns = dns.lock().await;
            let Some(share) = dns
                .get_mut(&key)
                .filter(|s| s.flow.generation == receiver.generation)
            else {
                break;
            };
            let now = Instant::now();
            share.pending.retain(|_, pending| pending.deadline > now);
            (
                share.flow.last.instant() + receiver.idle,
                share.pending.values().map(|pending| pending.deadline).min(),
            )
        };
        if let Some(deadline) = *receiver.shutdown.borrow_and_update() {
            drain = Some(deadline);
        }
        let deadline = drain.map_or(deadline, |drain| deadline.min(drain));
        if Instant::now() >= deadline || *receiver.cancel.borrow() {
            break;
        }
        let wake = pending_deadline.map_or(deadline, |pending| deadline.min(pending));
        tokio::select! {
            biased;
            _ = receiver.cancel.changed() => break,
            _ = receiver.reply_tx.closed() => break,
            _ = receiver.shutdown.changed(), if drain.is_none() => continue,
            _ = sleep_until(wake) => continue,
            _ = pending_changed.notified() => continue,
            result = receiver.sock.recv_from(&mut buf) => match result {
                Ok((n, from)) => {
                    if !deliver_dns_reply(&key, &receiver, &dns, &buf[..n], from).await {
                        break;
                    }
                }
                Err(error) => {
                    debug!(%error, "udp nat dns recv exit");
                    break;
                }
            }
        }
    }
    if let Some(dns) = dns.upgrade() {
        remove_dns_share(&dns, &key, receiver.generation).await;
    }
}

async fn remove_flow(flows: &Flows, key: &UdpSrcKey, generation: u64) {
    let mut flows = flows.lock().await;
    if flows
        .get(key)
        .is_some_and(|flow| flow.generation == generation)
    {
        flows.remove(key);
    }
}

async fn remove_dns_share(dns: &DnsShares, key: &DnsDest, generation: u64) {
    let mut dns = dns.lock().await;
    if dns
        .get(key)
        .is_some_and(|share| share.flow.generation == generation)
    {
        dns.remove(key);
    }
}

async fn deliver_reply(
    key: &UdpSrcKey,
    receiver: &Receiver,
    flows: &Weak<Flows>,
    payload: &[u8],
    from: SocketAddr,
) -> bool {
    let SocketAddr::V4(from) = from else {
        return true;
    };
    let Some(flows) = flows.upgrade() else {
        return false;
    };
    let mut flows = flows.lock().await;
    let Some(flow) = flows
        .get_mut(key)
        .filter(|flow| flow.generation == receiver.generation)
    else {
        return false;
    };
    if flow.last.elapsed() >= receiver.idle {
        return false;
    }
    // ADF authorizes an address, not a port. Expired/uncontacted addresses
    // cannot extend either the binding or another peer's lifetime.
    let Some(last) = flow.peers.get_mut(from.ip()) else {
        return true;
    };
    if last.elapsed() >= receiver.idle {
        flow.peers.remove(from.ip());
        return true;
    }
    *last = Instant::now();
    flow.last.touch();
    let reply_key = UdpFlowKey {
        src: key.src,
        sport: key.sport,
        dst: *from.ip(),
        dport: from.port(),
    };
    // Check generation and publish under the same table lock.
    send_l3_reply(&reply_key, &receiver.reply_tx, payload, from)
}

async fn deliver_dns_reply(
    key: &DnsDest,
    receiver: &Receiver,
    dns: &Weak<DnsShares>,
    payload: &[u8],
    from: SocketAddr,
) -> bool {
    let SocketAddr::V4(from) = from else {
        return true;
    };
    if *from.ip() != key.ip || from.port() != key.port {
        return true;
    }
    let Some(id) = dns_message_id(payload) else {
        return true;
    };
    let Some(question) = dns_question(payload, true) else {
        return true;
    };
    let Some(dns) = dns.upgrade() else {
        return false;
    };
    let mut dns = dns.lock().await;
    let Some(share) = dns
        .get_mut(key)
        .filter(|s| s.flow.generation == receiver.generation)
    else {
        return false;
    };
    if share.flow.last.elapsed() >= receiver.idle {
        return false;
    }
    let Some(pending) = share.pending.get(&id) else {
        return true;
    };
    if pending.deadline <= Instant::now() {
        share.pending.remove(&id);
        return true;
    }
    if pending.question != question {
        return true;
    }
    let pending = share
        .pending
        .remove(&id)
        .expect("validated DNS transaction");
    share.flow.last.touch();
    let mut payload = payload.to_vec();
    payload[..2].copy_from_slice(&pending.original_id.to_be_bytes());
    send_l3_reply(&pending.key, &receiver.reply_tx, &payload, from)
}

fn send_l3_reply(
    key: &UdpFlowKey,
    reply_tx: &mpsc::Sender<Vec<u8>>,
    payload: &[u8],
    from: std::net::SocketAddrV4,
) -> bool {
    let reply = UdpV4Packet {
        src: *from.ip(),
        dst: key.src,
        src_port: from.port(),
        dst_port: key.sport,
        payload: payload.to_vec(),
    };
    match build_udp_v4(&reply) {
        Ok(bytes) => match reply_tx.try_send(bytes) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                debug!("udp nat reply queue full; drop datagram");
                true
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        },
        Err(error) => {
            debug!(%error, "udp nat build reply");
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipv4_udp::build_udp_v4;

    fn dns_query(id: u16) -> Vec<u8> {
        let mut q = vec![0u8; 12];
        q[0..2].copy_from_slice(&id.to_be_bytes());
        q[2] = 0x01;
        q[3] = 0x00;
        q[4..6].copy_from_slice(&1u16.to_be_bytes());
        q.extend_from_slice(&[1, b'a', 4, b't', b'e', b's', b't', 0, 0, 1, 0, 1]);
        q
    }

    async fn shared_request(nat: &UdpNat, remote: &UdpSocket, port: u16, payload: &[u8]) {
        // Exercise the actual shared DNS socket on an unprivileged mock port.
        let packet = parse_udp_v4(&request(remote, port, payload)).unwrap();
        let key = UdpFlowKey {
            src: packet.src,
            sport: packet.src_port,
            dst: packet.dst,
            dport: packet.dst_port,
        };
        nat.send_shared_dns(key, &packet.as_view()).await.unwrap();
    }

    async fn dns_received(remote: &UdpSocket) -> (Vec<u8>, SocketAddr) {
        let mut buf = [0; 512];
        let (n, peer) = timeout(Duration::from_secs(1), remote.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        (buf[..n].to_vec(), peer)
    }

    fn dns_response(mut query: Vec<u8>) -> Vec<u8> {
        query[2] |= 0x80;
        query
    }

    #[tokio::test]
    async fn shared_dns_same_id_different_clients_and_questions_survive_reordering() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let nat = UdpNat::new(tx);
        let first = dns_query(0x1234);
        let mut second = first.clone();
        second[13] = b'b';
        shared_request(&nat, &remote, 40001, &first).await;
        shared_request(&nat, &remote, 40002, &second).await;
        let (a, peer_a) = dns_received(&remote).await;
        let (b, peer_b) = dns_received(&remote).await;
        assert_eq!(peer_a, peer_b, "DNS requests should share a socket");
        remote.send_to(&dns_response(b), peer_b).await.unwrap();
        remote.send_to(&dns_response(a), peer_a).await.unwrap();
        for (port, query) in [(40002, second), (40001, first)] {
            let reply = timeout(Duration::from_secs(1), rx.recv())
                .await
                .expect("each concurrent DNS request needs a reply")
                .unwrap();
            let reply = parse_udp_v4(&reply).unwrap();
            assert_eq!(reply.dst_port, port);
            assert_eq!(reply.payload, dns_response(query));
        }
    }

    #[tokio::test]
    async fn shared_dns_same_question_id_and_client_retries_each_receive_their_reply() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let nat = UdpNat::new(tx);
        let query = dns_query(0x1234);
        // The first two reproduce the original audit case. A repeated request
        // from the same client also owns an independent upstream transaction.
        for port in [40001, 40002, 40001] {
            shared_request(&nat, &remote, port, &query).await;
        }
        let mut requests = Vec::new();
        for _ in 0..3 {
            requests.push(dns_received(&remote).await);
        }
        let ids: std::collections::HashSet<_> = requests
            .iter()
            .map(|(query, _)| dns_message_id(query).unwrap())
            .collect();
        assert_eq!(ids.len(), 3);
        for (request, peer) in requests.into_iter().rev() {
            remote.send_to(&dns_response(request), peer).await.unwrap();
        }
        for port in [40001, 40002, 40001] {
            let reply = timeout(Duration::from_secs(1), rx.recv())
                .await
                .unwrap()
                .unwrap();
            let reply = parse_udp_v4(&reply).unwrap();
            assert_eq!(reply.dst_port, port);
            assert_eq!(reply.payload, dns_response(query.clone()));
        }
    }

    #[tokio::test]
    async fn shared_dns_invalid_replies_preserve_pending() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let outsider = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let nat = UdpNat::new(tx);
        shared_request(&nat, &remote, 40001, &dns_query(0x1234)).await;
        let (query, peer) = dns_received(&remote).await;
        let response = dns_response(query.clone());
        outsider.send_to(&response, peer).await.unwrap();
        // macOS does not bind other 127/8 addresses without configuring an
        // alias. Verify the IP guard directly; wrong-port traffic uses UDP above.
        let (key, receiver) = {
            let dns = nat.dns.lock().await;
            let (key, share) = dns.iter().next().unwrap();
            (
                *key,
                Receiver {
                    last: share.flow.last.clone(),
                    sock: share.flow.sock.clone(),
                    generation: share.flow.generation,
                    reply_tx: nat.reply_tx.clone(),
                    shutdown: nat.shutdown.subscribe(),
                    cancel: share.flow.cancel.subscribe(),
                    idle: nat.idle,
                },
            )
        };
        assert!(
            deliver_dns_reply(
                &key,
                &receiver,
                &Arc::downgrade(&nat.dns),
                &response,
                SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), key.port)),
            )
            .await
        );
        let mut wrong_question = response.clone();
        wrong_question[13] = b'b';
        let mut wrong_type = response.clone();
        let len = wrong_type.len();
        wrong_type[len - 3] = 28;
        let mut wrong_class = response.clone();
        wrong_class[len - 1] = 2;
        let mut wrong_opcode = response.clone();
        wrong_opcode[2] |= 0x08;
        let mut wrong_id = response.clone();
        wrong_id[1] ^= 0x80;
        for forged in [
            query,
            wrong_question,
            wrong_type,
            wrong_class,
            wrong_opcode,
            wrong_id,
            response[..response.len() - 1].to_vec(),
        ] {
            remote.send_to(&forged, peer).await.unwrap();
        }
        assert!(timeout(Duration::from_millis(30), rx.recv()).await.is_err());
        assert_eq!(
            nat.dns.lock().await.values().next().unwrap().pending.len(),
            1
        );
        remote.send_to(&response, peer).await.unwrap();
        let reply = timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let reply = parse_udp_v4(&reply).unwrap();
        assert_eq!(reply.dst_port, 40001);
        assert_eq!(dns_message_id(&reply.payload), Some(0x1234));
    }

    #[tokio::test]
    async fn shared_dns_does_not_reuse_completed_wire_ids_or_deliver_duplicate_replies() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let nat = UdpNat::new(tx);
        let query = dns_query(0x1234);
        shared_request(&nat, &remote, 40001, &query).await;
        let (first, peer) = dns_received(&remote).await;
        let first = dns_response(first);
        remote.send_to(&first, peer).await.unwrap();
        timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        shared_request(&nat, &remote, 40002, &query).await;
        let (second, next_peer) = dns_received(&remote).await;
        assert_eq!(peer, next_peer);
        assert_ne!(dns_message_id(&first), dns_message_id(&second));
        remote.send_to(&first, peer).await.unwrap();
        assert!(timeout(Duration::from_millis(30), rx.recv()).await.is_err());
        remote.send_to(&dns_response(second), peer).await.unwrap();
        let reply = timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_udp_v4(&reply).unwrap().dst_port, 40002);
    }

    #[tokio::test]
    async fn shared_dns_old_generation_cannot_consume_replacement_pending() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let nat = UdpNat::new(tx);
        shared_request(&nat, &remote, 40001, &dns_query(1)).await;
        let _ = dns_received(&remote).await;
        let (key, old_receiver) = {
            let dns = nat.dns.lock().await;
            let (key, share) = dns.iter().next().unwrap();
            (
                *key,
                Receiver {
                    last: share.flow.last.clone(),
                    sock: share.flow.sock.clone(),
                    generation: share.flow.generation,
                    reply_tx: nat.reply_tx.clone(),
                    shutdown: nat.shutdown.subscribe(),
                    cancel: share.flow.cancel.subscribe(),
                    idle: nat.idle,
                },
            )
        };
        remove_dns_share(&nat.dns, &key, old_receiver.generation).await;
        shared_request(&nat, &remote, 40002, &dns_query(1)).await;
        let (current, peer) = dns_received(&remote).await;
        assert!(
            !deliver_dns_reply(
                &key,
                &old_receiver,
                &Arc::downgrade(&nat.dns),
                &dns_response(current.clone()),
                remote.local_addr().unwrap(),
            )
            .await
        );
        remove_dns_share(&nat.dns, &key, old_receiver.generation).await;
        assert_eq!(nat.dns.lock().await[&key].pending.len(), 1);
        remote.send_to(&dns_response(current), peer).await.unwrap();
        let reply = timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_udp_v4(&reply).unwrap().dst_port, 40002);
    }

    #[tokio::test]
    async fn dns_like_binary_and_nonstandard_dns_ports_retain_source_endpoint_isolation() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let nat = UdpNat::new(tx);
        for port in [40001, 40002] {
            nat.handle_ip(&request(&remote, port, &dns_query(0x1234)))
                .await
                .unwrap();
        }
        let (a, peer_a) = dns_received(&remote).await;
        let (b, peer_b) = dns_received(&remote).await;
        assert_ne!(peer_a, peer_b);
        assert_eq!(
            a,
            dns_query(0x1234),
            "nonstandard DNS must retain original bytes"
        );
        assert_eq!(a, b);
        assert_eq!(nat.dns_share_count().await, 0);
        for peer in [peer_a, peer_b] {
            remote.send_to(&a, peer).await.unwrap();
        }
        let mut ports = Vec::new();
        for _ in 0..2 {
            let reply = timeout(Duration::from_secs(1), rx.recv())
                .await
                .unwrap()
                .unwrap();
            ports.push(parse_udp_v4(&reply).unwrap().dst_port);
        }
        ports.sort();
        assert_eq!(ports, [40001, 40002]);
        // The old heuristic only inspected these twelve bytes.
        let mut binary = vec![0; 12];
        binary[5] = 1;
        let packet = parse_udp_v4(&request(&remote, 40003, &binary)).unwrap();
        assert!(!should_share_dns(&packet.as_view()));
        let mut packet = packet;
        packet.dst_port = 53;
        assert!(
            !should_share_dns(&packet.as_view()),
            "malformed DNS remains ordinary UDP"
        );
        packet.payload = dns_query(1);
        assert!(should_share_dns(&packet.as_view()));
        packet.payload.resize(MAX_SHARED_DNS_QUERY_LEN + 1, 0);
        assert!(
            !should_share_dns(&packet.as_view()),
            "large queries retain ordinary UDP"
        );
    }

    #[test]
    fn dns_question_parser_bounds_names_and_compression() {
        let query = dns_query(1);
        for len in 0..query.len() {
            assert!(dns_question(&query[..len], false).is_none());
        }
        let expected = dns_question(&query, false).unwrap();
        let mut mixed_case = query.clone();
        mixed_case[13] = b'A';
        mixed_case[15..19].make_ascii_uppercase();
        assert_eq!(dns_question(&mixed_case, false), Some(expected));
        let header = &query[..12];
        for name in [
            vec![0xc0, 12],           // self-pointer
            vec![0xc0, 14, 0xc0, 12], // pointer cycle
            vec![0xff, 0xff],         // out-of-bounds pointer
            vec![0xc0, 1],            // pointer into the header
            vec![0x40, 0],            // reserved label encoding
            vec![1, b'a', 0xc0, 12],  // expands a cycle
        ] {
            let mut malformed = header.to_vec();
            malformed.extend(name);
            malformed.extend([0, 1, 0, 1]);
            assert!(dns_question(&malformed, false).is_none());
        }
        let mut maximum = header.to_vec();
        for len in [63, 63, 63, 61] {
            maximum.push(len);
            maximum.extend(std::iter::repeat_n(b'a', usize::from(len)));
        }
        maximum.extend([0, 0, 1, 0, 1]);
        assert_eq!(dns_question(&maximum, false).unwrap().name_len, 255);
        maximum[204] = 62; // Last label is now missing one byte before its root.
        assert!(dns_question(&maximum, false).is_none());
        assert!(std::mem::size_of::<DnsPending>() < 512);
    }

    #[tokio::test]
    async fn shared_dns_pending_cap_preserves_admitted_requests() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let nat = UdpNat::new(tx);
        let mut first = None;
        for index in 0..MAX_DNS_PENDING_PER_RESOLVER {
            shared_request(&nat, &remote, 40000 + index as u16, &dns_query(1)).await;
            let received = dns_received(&remote).await;
            first.get_or_insert(received);
        }
        shared_request(&nat, &remote, 50000, &dns_query(1)).await;
        assert!(
            timeout(Duration::from_millis(20), dns_received(&remote))
                .await
                .is_err()
        );
        assert_eq!(
            nat.dns.lock().await.values().next().unwrap().pending.len(),
            MAX_DNS_PENDING_PER_RESOLVER
        );
        let (query, peer) = first.unwrap();
        remote.send_to(&dns_response(query), peer).await.unwrap();
        let reply = timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_udp_v4(&reply).unwrap().dst_port, 40000);
        shared_request(&nat, &remote, 50001, &dns_query(1)).await;
        let _ = dns_received(&remote).await;
    }

    #[tokio::test]
    async fn shared_dns_process_budget_releases_on_reply_expiry_failure_and_shutdown() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sockets = Arc::new(Semaphore::new(8));
        let pending = Arc::new(Semaphore::new(1));
        let (tx, mut rx) = mpsc::channel(8);
        let first = UdpNat::with_resource_budgets(tx.clone(), sockets.clone(), pending.clone());
        let second = UdpNat::with_resource_budgets(tx, sockets.clone(), pending.clone());
        shared_request(&first, &remote, 40001, &dns_query(1)).await;
        let (query, peer) = dns_received(&remote).await;
        shared_request(&second, &remote, 40002, &dns_query(1)).await;
        assert_eq!(
            second.dns_share_count().await,
            0,
            "admit before socket/table allocation"
        );
        assert_eq!(pending.available_permits(), 0);
        remote.send_to(&dns_response(query), peer).await.unwrap();
        timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pending.available_permits(), 1);
        shared_request(&second, &remote, 40002, &dns_query(1)).await;
        let (expired, peer) = dns_received(&remote).await;
        {
            let mut dns = second.dns.lock().await;
            let share = dns.values_mut().next().unwrap();
            share.pending.values_mut().next().unwrap().deadline =
                Instant::now() + Duration::from_millis(10);
            share.pending_changed.notify_one();
        }
        timeout(Duration::from_secs(1), async {
            while pending.available_permits() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("expiry must return budget without ingress");
        remote.send_to(&dns_response(expired), peer).await.unwrap();
        assert!(timeout(Duration::from_millis(20), rx.recv()).await.is_err());
        shared_request(&second, &remote, 40003, &dns_query(1)).await;
        let _ = dns_received(&remote).await;
        second.shutdown_and_wait().await;
        assert_eq!(pending.available_permits(), 1);
        // SO_BROADCAST is off: admission succeeds, then local send fails.
        let mut packet = parse_udp_v4(&request(&remote, 40004, &dns_query(1))).unwrap();
        packet.dst = Ipv4Addr::BROADCAST;
        let key = UdpFlowKey {
            src: packet.src,
            sport: packet.src_port,
            dst: packet.dst,
            dport: packet.dst_port,
        };
        first.send_shared_dns(key, &packet.as_view()).await.unwrap();
        assert_eq!(
            pending.available_permits(),
            1,
            "send failure retained pending permit"
        );
        first.shutdown_and_wait().await;
        assert_eq!(sockets.available_permits(), 8);
    }

    #[tokio::test]
    async fn shared_dns_wire_id_exhaustion_preserves_pending_then_rotates_source_port() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let nat = UdpNat::new(tx);
        shared_request(&nat, &remote, 40001, &dns_query(1)).await;
        let (first, peer) = dns_received(&remote).await;
        let last_id = dns_message_id(&first).unwrap().wrapping_add(1);
        {
            let mut dns = nat.dns.lock().await;
            let share = dns.values_mut().next().unwrap();
            share.assigned_ids = u32::from(u16::MAX);
            share.used_ids.fill(u64::MAX);
            share.used_ids[usize::from(last_id) / 64] &= !(1u64 << (last_id % 64));
        }
        shared_request(&nat, &remote, 40002, &dns_query(1)).await;
        let (last, last_peer) = dns_received(&remote).await;
        assert_eq!(last_peer, peer);
        assert_eq!(dns_message_id(&last), Some(last_id));
        shared_request(&nat, &remote, 40003, &dns_query(1)).await;
        assert!(
            timeout(Duration::from_millis(20), dns_received(&remote))
                .await
                .is_err()
        );
        for query in [first, last] {
            remote.send_to(&dns_response(query), peer).await.unwrap();
            timeout(Duration::from_secs(1), rx.recv())
                .await
                .unwrap()
                .unwrap();
        }
        shared_request(&nat, &remote, 40003, &dns_query(1)).await;
        let (next, next_peer) = dns_received(&remote).await;
        assert_ne!(
            next_peer, peer,
            "rotation must bind while the old port is still reserved"
        );
        remote
            .send_to(&dns_response(next), next_peer)
            .await
            .unwrap();
        let reply = timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_udp_v4(&reply).unwrap().dst_port, 40003);
    }

    #[tokio::test]
    async fn graceful_drain_delivers_delayed_reply_and_releases_full_queue_owners() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sockets = Arc::new(Semaphore::new(2));
        let (tx, mut rx) = mpsc::channel(1);
        let nat = UdpNat::with_socket_budget(tx, sockets.clone());
        nat.handle_ip(&request(&remote, 40001, b"probe"))
            .await
            .unwrap();
        let peer = mapped_addr(&remote).await;
        let drain = nat.drain_and_wait();
        let response = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            remote.send_to(b"after input EOF", peer).await.unwrap();
            let reply = timeout(Duration::from_secs(1), rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(parse_udp_v4(&reply).unwrap().payload, b"after input EOF");
            // Fill the queue before a second response. Drain remains bounded.
            nat.reply_tx.try_send(vec![0]).unwrap();
            remote.send_to(b"queue full", peer).await.unwrap();
            nat.handle_ip(&request(&remote, 40002, b"late ingress"))
                .await
                .unwrap();
        };
        timeout(REPLY_DRAIN_TIMEOUT + Duration::from_millis(100), async {
            tokio::join!(drain, response);
        })
        .await
        .unwrap();
        assert_eq!(nat.flow_count().await, 0);
        assert_eq!(sockets.available_permits(), 2);
    }

    fn request(remote: &UdpSocket, port: u16, payload: &[u8]) -> Vec<u8> {
        build_udp_v4(&UdpV4Packet {
            src: Ipv4Addr::new(10, 8, 0, 2),
            dst: match remote.local_addr().unwrap().ip() {
                std::net::IpAddr::V4(ip) => ip,
                _ => unreachable!(),
            },
            src_port: port,
            dst_port: remote.local_addr().unwrap().port(),
            payload: payload.to_vec(),
        })
        .unwrap()
    }

    async fn mapped_addr(remote: &UdpSocket) -> SocketAddr {
        let mut buf = [0; 128];
        timeout(Duration::from_secs(1), remote.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap()
            .1
    }

    #[tokio::test]
    async fn peer_port_change_same_ip_allowed() {
        let contacted = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let changed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        let nat = UdpNat::new(tx);
        nat.handle_ip(&request(&contacted, 40001, b"probe"))
            .await
            .unwrap();
        let mapped = mapped_addr(&contacted).await;
        changed.send_to(b"changed port", mapped).await.unwrap();
        let reply = timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let reply = parse_udp_v4(&reply).unwrap();
        assert_eq!(reply.src_port, changed.local_addr().unwrap().port());
        assert_eq!(reply.payload, b"changed port");
    }

    #[tokio::test]
    async fn fanout_256_peers_uses_one_socket_permit() {
        let budget = Arc::new(Semaphore::new(1));
        let (tx, mut rx) = mpsc::channel(2);
        let nat = UdpNat::with_socket_budget(tx, budget.clone());
        let mut peers = Vec::new();
        let mut mapping = None;
        for n in 0..256u32 {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let ip = Ipv4Addr::from(0x7f010001 + n);
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let ip = {
                let _ = n;
                Ipv4Addr::LOCALHOST
            };
            let peer = UdpSocket::bind((ip, 0)).await.unwrap();
            nat.handle_ip(&request(&peer, 40001, b"probe"))
                .await
                .unwrap();
            let mapped = mapped_addr(&peer).await;
            if let Some(expected) = mapping {
                assert_eq!(mapped, expected);
            } else {
                mapping = Some(mapped);
            }
            peers.push(peer);
        }
        assert_eq!(nat.flow_count().await, 1);
        assert_eq!(budget.available_permits(), 0);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let extra = UdpSocket::bind("127.2.0.1:0").await.unwrap();
            nat.handle_ip(&request(&extra, 40001, b"extra"))
                .await
                .unwrap();
            assert_eq!(mapped_addr(&extra).await, mapping.unwrap());
            peers[0]
                .send_to(b"evicted", mapping.unwrap())
                .await
                .unwrap();
            assert!(timeout(Duration::from_millis(20), rx.recv()).await.is_err());
        }
        peers[255]
            .send_to(b"retained", mapping.unwrap())
            .await
            .unwrap();
        let reply = timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_udp_v4(&reply).unwrap().payload, b"retained");
    }

    #[tokio::test]
    async fn expired_peer_is_filtered_without_retiring_active_binding() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        let nat = UdpNat::new(tx);
        nat.handle_ip(&request(&peer, 40001, b"probe"))
            .await
            .unwrap();
        let mapped = mapped_addr(&peer).await;
        {
            let mut flows = nat.flows.lock().await;
            let flow = flows.values_mut().next().unwrap();
            *flow.peers.get_mut(&Ipv4Addr::LOCALHOST).unwrap() = Instant::now() - nat.idle;
            flow.last.touch();
        }
        peer.send_to(b"expired peer", mapped).await.unwrap();
        assert!(timeout(Duration::from_millis(20), rx.recv()).await.is_err());
        assert_eq!(nat.flow_count().await, 1);
        nat.handle_ip(&request(&peer, 40001, b"recontact"))
            .await
            .unwrap();
        assert_eq!(mapped_addr(&peer).await, mapped);
        peer.send_to(b"fresh", mapped).await.unwrap();
        let reply = timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_udp_v4(&reply).unwrap().payload, b"fresh");
    }

    #[tokio::test]
    async fn same_source_port_to_two_peers_shares_one_socket() {
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let second = UdpSocket::bind("127.0.0.2:0").await.unwrap();
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let budget = Arc::new(Semaphore::new(2));
        let (tx, mut rx) = mpsc::channel(4);
        let nat = UdpNat::with_socket_budget(tx, budget.clone());
        nat.handle_ip(&request(&first, 40001, b"first"))
            .await
            .unwrap();
        let a = mapped_addr(&first).await;
        nat.handle_ip(&request(&second, 40001, b"second"))
            .await
            .unwrap();
        let b = mapped_addr(&second).await;
        assert_eq!(a, b, "destination changed the source mapping");
        assert_eq!(nat.flow_count().await, 1);
        assert_eq!(budget.available_permits(), 1);
        for (peer, payload) in [(&first, b"one"), (&second, b"two")] {
            peer.send_to(payload, a).await.unwrap();
            let reply = timeout(Duration::from_secs(1), rx.recv())
                .await
                .unwrap()
                .unwrap();
            let reply = parse_udp_v4(&reply).unwrap();
            assert_eq!(reply.payload, payload);
            assert_eq!(reply.src_port, peer.local_addr().unwrap().port());
            assert_eq!(reply.dst_port, 40001);
        }
    }

    #[tokio::test]
    #[ignore = "61-second real-time ownership replay; run explicitly for NAT lifecycle changes"]
    async fn real_time_idle_replay_61_seconds() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let budget = Arc::new(Semaphore::new(1));
        let (tx, mut rx) = mpsc::channel(1);
        let nat = UdpNat::with_socket_budget(tx, budget.clone());
        nat.handle_ip(&request(&remote, 40001, b"probe"))
            .await
            .unwrap();
        let mapped = mapped_addr(&remote).await;
        tokio::time::sleep(DEFAULT_IDLE + Duration::from_secs(1)).await;
        assert_eq!(nat.flow_count().await, 0);
        assert_eq!(budget.available_permits(), 1);
        let rebound = UdpSocket::bind(mapped)
            .await
            .expect("expired socket still owns its port");
        remote.send_to(b"late", mapped).await.unwrap();
        let mut bytes = [0; 16];
        let (n, _) = timeout(Duration::from_secs(1), rebound.recv_from(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&bytes[..n], b"late");
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        nat.shutdown_and_wait().await;
    }

    #[tokio::test]
    async fn idle_flows_and_completed_receivers_reaped_without_new_packets() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let budget = Arc::new(Semaphore::new(100));
        let (tx, _rx) = mpsc::channel(1);
        let nat = UdpNat::with_socket_budget(tx, budget.clone());
        for port in 40000..40100 {
            nat.handle_ip(&request(&remote, port, b"probe"))
                .await
                .unwrap();
            mapped_addr(&remote).await;
        }
        assert_eq!(budget.available_permits(), 0);
        tokio::time::pause();
        tokio::time::advance(DEFAULT_IDLE + Duration::from_secs(16)).await;
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(Duration::from_secs(15)).await;
        tokio::task::yield_now().await;
        assert_eq!(nat.flow_count().await, 0);
        assert_eq!(budget.available_permits(), 100);
        assert!(
            nat.receivers.lock().unwrap().is_empty(),
            "completed task records retained without ingress"
        );
    }

    #[tokio::test]
    async fn hit_on_expired_key_rebinds() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, _rx) = mpsc::channel(1);
        let nat = UdpNat::new(tx);
        let packet = request(&remote, 40001, b"probe");
        nat.handle_ip(&packet).await.unwrap();
        let old = mapped_addr(&remote).await;
        for flow in nat.flows.lock().await.values_mut() {
            flow.last = Arc::new(LastActivity::at(Instant::now() - nat.idle));
        }
        nat.handle_ip(&packet).await.unwrap();
        let new = mapped_addr(&remote).await;
        assert_ne!(old, new);
        assert_eq!(nat.flow_count().await, 1);
    }

    #[tokio::test]
    async fn idle_flow_expires_without_another_packet() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, _rx) = mpsc::channel(1);
        let mut nat = UdpNat::new(tx);
        nat.idle = Duration::from_millis(20);
        nat.handle_ip(&request(&remote, 40001, b"probe"))
            .await
            .unwrap();
        let _mapped = mapped_addr(&remote).await;
        let socket = Arc::downgrade(&nat.flows.lock().await.values().next().unwrap().sock);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            nat.flow_count().await,
            0,
            "idle cleanup must run without ingress"
        );
        assert!(
            socket.upgrade().is_none(),
            "idle receiver must release its socket"
        );
    }

    #[tokio::test]
    async fn swept_flow_cannot_deliver_late_reply() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        let mut nat = UdpNat::new(tx);
        nat.idle = Duration::from_millis(20);
        nat.handle_ip(&request(&remote, 40001, b"probe"))
            .await
            .unwrap();
        let mapped = mapped_addr(&remote).await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        nat.handle_ip(&[]).await.unwrap();
        assert_eq!(nat.flow_count().await, 0);
        remote.send_to(b"late", mapped).await.unwrap();
        assert!(
            timeout(Duration::from_millis(40), rx.recv()).await.is_err(),
            "expired mapping delivered a reply"
        );
    }

    #[tokio::test]
    async fn full_reply_queue_does_not_prevent_shutdown() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, _rx) = mpsc::channel(1);
        tx.try_send(vec![0]).unwrap();
        let nat = UdpNat::new(tx);
        nat.handle_ip(&request(&remote, 40001, b"probe"))
            .await
            .unwrap();
        let mapped = mapped_addr(&remote).await;
        let socket = Arc::downgrade(&nat.flows.lock().await.values().next().unwrap().sock);
        remote.send_to(b"blocked", mapped).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        nat.shutdown();
        tokio::time::sleep(REPLY_DRAIN_TIMEOUT + Duration::from_millis(60)).await;
        assert_eq!(nat.flow_count().await, 0, "queue wait hid shutdown");
        assert!(socket.upgrade().is_none());
    }

    #[tokio::test]
    async fn dropping_nat_releases_blocked_receiver_socket() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, _rx) = mpsc::channel(1);
        tx.try_send(vec![0]).unwrap();
        let nat = UdpNat::new(tx);
        nat.handle_ip(&request(&remote, 40001, b"probe"))
            .await
            .unwrap();
        let mapped = mapped_addr(&remote).await;
        let socket = Arc::downgrade(&nat.flows.lock().await.values().next().unwrap().sock);
        remote.send_to(b"blocked", mapped).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(nat);
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            socket.upgrade().is_none(),
            "NAT drop must cancel blocked receivers"
        );
    }

    #[tokio::test]
    async fn idle_dns_share_releases_socket_without_another_packet() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, _rx) = mpsc::channel(1);
        let mut nat = UdpNat::new(tx);
        nat.idle = Duration::from_millis(20);
        shared_request(&nat, &remote, 40001, &dns_query(1)).await;
        let _mapped = mapped_addr(&remote).await;
        let socket = Arc::downgrade(&nat.dns.lock().await.values().next().unwrap().flow.sock);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(nat.dns_share_count().await, 0);
        assert!(socket.upgrade().is_none());
    }

    async fn wait_released(sockets: &[Weak<NatSocket>]) {
        timeout(Duration::from_secs(2), async {
            while sockets.iter().any(|socket| socket.upgrade().is_some()) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cancelled receiver still owns a socket");
    }

    #[tokio::test]
    async fn uncontacted_peer_cannot_deliver_or_extend_flow_lifetime() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        let mut nat = UdpNat::new(tx);
        nat.idle = Duration::from_secs(60);
        nat.handle_ip(&request(&remote, 40001, b"probe"))
            .await
            .unwrap();
        let mapped = mapped_addr(&remote).await;
        let (key, before, receiver) = {
            let flows = nat.flows.lock().await;
            let (key, flow) = flows.iter().next().unwrap();
            (
                *key,
                flow.last.instant(),
                Receiver {
                    last: flow.last.clone(),
                    sock: flow.sock.clone(),
                    generation: flow.generation,
                    reply_tx: nat.reply_tx.clone(),
                    shutdown: nat.shutdown.subscribe(),
                    cancel: flow.cancel.subscribe(),
                    idle: nat.idle,
                },
            )
        };
        // Darwin cannot bind 127.0.0.2 without modifying host interfaces.
        assert!(
            deliver_reply(
                &key,
                &receiver,
                &Arc::downgrade(&nat.flows),
                b"unsolicited",
                "127.0.0.2:12345".parse().unwrap()
            )
            .await
        );
        assert!(rx.try_recv().is_err());
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let outsider = UdpSocket::bind("127.0.0.2:0").await.unwrap();
            outsider.send_to(b"unsolicited", mapped).await.unwrap();
            assert!(timeout(Duration::from_millis(20), rx.recv()).await.is_err());
        }
        assert_eq!(nat.flows.lock().await[&key].last.instant(), before);
        remote.send_to(b"valid", mapped).await.unwrap();
        let reply = timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_udp_v4(&reply).unwrap().payload, b"valid");
    }

    #[tokio::test]
    async fn old_generation_cannot_deliver_or_remove_replacement() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let nat = UdpNat::new(tx);
        let req = request(&remote, 40001, b"probe");
        nat.handle_ip(&req).await.unwrap();
        let old_mapped = mapped_addr(&remote).await;
        let (key, old_receiver) = {
            let flows = nat.flows.lock().await;
            let (key, flow) = flows.iter().next().unwrap();
            (
                *key,
                Receiver {
                    last: flow.last.clone(),
                    sock: flow.sock.clone(),
                    generation: flow.generation,
                    reply_tx: nat.reply_tx.clone(),
                    shutdown: nat.shutdown.subscribe(),
                    cancel: flow.cancel.subscribe(),
                    idle: nat.idle,
                },
            )
        };
        remove_flow(&nat.flows, &key, old_receiver.generation).await;
        nat.handle_ip(&req).await.unwrap();
        let new_mapped = mapped_addr(&remote).await;
        assert_ne!(
            old_mapped, new_mapped,
            "old in-flight owner still reserves its port"
        );
        let generation = nat.flows.lock().await[&key].generation;
        assert_ne!(generation, old_receiver.generation);
        assert!(
            !deliver_reply(
                &key,
                &old_receiver,
                &Arc::downgrade(&nat.flows),
                b"stale",
                remote.local_addr().unwrap()
            )
            .await
        );
        remove_flow(&nat.flows, &key, old_receiver.generation).await;
        assert_eq!(nat.flows.lock().await[&key].generation, generation);
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        remote.send_to(b"current", new_mapped).await.unwrap();
        let reply = timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_udp_v4(&reply).unwrap().payload, b"current");
    }

    #[tokio::test]
    async fn socket_budget_includes_dns_and_draining_owners() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let budget = Arc::new(Semaphore::new(1));
        let (tx, _rx) = mpsc::channel(8);
        let first = UdpNat::with_socket_budget(tx.clone(), budget.clone());
        let second = UdpNat::with_socket_budget(tx, budget.clone());
        first
            .handle_ip(&request(&remote, 40001, b"probe"))
            .await
            .unwrap();
        let _mapped = mapped_addr(&remote).await;
        let (key, generation, in_flight) = {
            let flows = first.flows.lock().await;
            let (key, flow) = flows.iter().next().unwrap();
            (*key, flow.generation, flow.sock.clone())
        };
        remove_flow(&first.flows, &key, generation).await;
        first.shutdown_and_wait().await;
        assert_eq!(
            budget.available_permits(),
            0,
            "permit outlived neither socket owner"
        );
        shared_request(&second, &remote, 40002, &dns_query(7)).await;
        assert_eq!(
            second.dns_share_count().await,
            0,
            "DNS must share socket admission"
        );
        drop(in_flight);
        assert_eq!(budget.available_permits(), 1);
        shared_request(&second, &remote, 40002, &dns_query(7)).await;
        let _mapped = mapped_addr(&remote).await;
        assert_eq!(second.dns_share_count().await, 1);
        assert_eq!(budget.available_permits(), 0);
        second.shutdown_and_wait().await;
        assert_eq!(budget.available_permits(), 1);
    }

    #[tokio::test]
    async fn closed_reply_queue_releases_idle_receivers() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let budget = Arc::new(Semaphore::new(2));
        let (tx, rx) = mpsc::channel(8);
        let nat = UdpNat::with_socket_budget(tx, budget.clone());
        nat.handle_ip(&request(&remote, 40001, b"probe"))
            .await
            .unwrap();
        let _mapped = mapped_addr(&remote).await;
        shared_request(&nat, &remote, 40002, &dns_query(7)).await;
        let _mapped = mapped_addr(&remote).await;
        let sockets = vec![
            Arc::downgrade(&nat.flows.lock().await.values().next().unwrap().sock),
            Arc::downgrade(&nat.dns.lock().await.values().next().unwrap().flow.sock),
        ];
        drop(rx);
        wait_released(&sockets).await;
        assert_eq!(nat.flow_count().await, 0);
        assert_eq!(nat.dns_share_count().await, 0);
        assert_eq!(budget.available_permits(), 2);
    }

    #[tokio::test]
    async fn send_error_releases_flow_and_permit() {
        let (tx, _rx) = mpsc::channel(1);
        let budget = Arc::new(Semaphore::new(1));
        let nat = UdpNat::with_socket_budget(tx, budget.clone());
        // SO_BROADCAST is disabled, so sending a limited broadcast fails locally.
        let packet = build_udp_v4(&UdpV4Packet {
            src: Ipv4Addr::new(10, 8, 0, 2),
            src_port: 40001,
            dst: Ipv4Addr::BROADCAST,
            dst_port: 40002,
            payload: b"probe".to_vec(),
        })
        .unwrap();
        nat.handle_ip(&packet).await.unwrap();
        assert_eq!(nat.flow_count().await, 0);
        timeout(Duration::from_secs(1), async {
            while budget.available_permits() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn hundred_batches_reclaim_tasks_sockets_and_permits() {
        const BATCH: u16 = 100;
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let budget = Arc::new(Semaphore::new(usize::from(BATCH)));
        let (tx, _rx) = mpsc::channel(1);
        let nat = UdpNat::with_socket_budget(tx, budget.clone());
        for _ in 0..100 {
            for port in 40000..40000 + BATCH {
                nat.handle_ip(&request(&remote, port, b"probe"))
                    .await
                    .unwrap();
                let _mapped = mapped_addr(&remote).await;
            }
            assert_eq!(nat.flow_count().await, usize::from(BATCH));
            let sockets = {
                let mut flows = nat.flows.lock().await;
                flows
                    .values_mut()
                    .map(|flow| {
                        flow.last = Arc::new(LastActivity::at(Instant::now() - nat.idle));
                        Arc::downgrade(&flow.sock)
                    })
                    .collect::<Vec<_>>()
            };
            nat.sweep().await;
            wait_released(&sockets).await;
            nat.sweep().await;
            assert_eq!(nat.flow_count().await, 0);
            assert_eq!(budget.available_permits(), usize::from(BATCH));
            assert!(
                nat.receivers.lock().unwrap().is_empty(),
                "completed tasks must be reaped"
            );
        }
    }

    #[tokio::test]
    async fn shutdown_rejects_new_flows_and_waits_for_both_receiver_types() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let budget = Arc::new(Semaphore::new(2));
        let (tx, _rx) = mpsc::channel(1);
        tx.try_send(vec![0]).unwrap();
        let nat = UdpNat::with_socket_budget(tx, budget.clone());
        nat.handle_ip(&request(&remote, 40001, b"probe"))
            .await
            .unwrap();
        let plain = mapped_addr(&remote).await;
        shared_request(&nat, &remote, 40002, &dns_query(7)).await;
        let dns = mapped_addr(&remote).await;
        remote.send_to(b"blocked", plain).await.unwrap();
        remote.send_to(&dns_query(7), dns).await.unwrap();
        timeout(Duration::from_millis(200), nat.shutdown_and_wait())
            .await
            .unwrap();
        assert_eq!(nat.flow_count().await, 0);
        assert_eq!(nat.dns_share_count().await, 0);
        assert_eq!(budget.available_permits(), 2);
        assert!(nat.receivers.lock().unwrap().is_empty());
        nat.handle_ip(&request(&remote, 40003, b"probe"))
            .await
            .unwrap();
        assert_eq!(nat.flow_count().await, 0);
        assert!(
            timeout(Duration::from_millis(20), mapped_addr(&remote))
                .await
                .is_err()
        );
    }

    #[test]
    fn validates_dns_question() {
        assert!(dns_question(&dns_query(0x1111), false).is_some());
        assert!(dns_question(&[0u8; 8], false).is_none());
        let mut resp = dns_query(1);
        resp[2] = 0x81;
        assert!(dns_question(&resp, false).is_none());
    }

    #[tokio::test]
    async fn two_packets_same_flow_reuse_socket() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = echo.recv_from(&mut buf).await else {
                    break;
                };
                let _ = echo.send_to(&buf[..n], peer).await;
            }
        });

        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(8);
        let nat = UdpNat::new(tx);
        let req = |payload: &[u8]| {
            build_udp_v4(&UdpV4Packet {
                src: Ipv4Addr::new(10, 8, 0, 2),
                dst: Ipv4Addr::new(127, 0, 0, 1),
                src_port: 40_000,
                dst_port: addr.port(),
                payload: payload.to_vec(),
            })
            .unwrap()
        };

        nat.handle_ip(&req(b"one")).await.unwrap();
        nat.handle_ip(&req(b"two")).await.unwrap();
        assert_eq!(nat.flow_count().await, 1);

        let a = parse_udp_v4(&rx.recv().await.expect("r1")).unwrap();
        let b = parse_udp_v4(&rx.recv().await.expect("r2")).unwrap();
        let mut got = [a.payload, b.payload];
        got.sort();
        assert_eq!(got, [b"one".to_vec(), b"two".to_vec()]);
    }

    #[tokio::test]
    async fn dns_queries_share_one_socket_and_demux_by_id() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(8);
        let nat = UdpNat::new(tx);
        shared_request(&nat, &echo, 40_001, &dns_query(0x1111)).await;
        shared_request(&nat, &echo, 40_002, &dns_query(0x2222)).await;
        assert_eq!(nat.flow_count().await, 0);
        assert_eq!(nat.dns_share_count().await, 1);
        for _ in 0..2 {
            let (query, peer) = dns_received(&echo).await;
            echo.send_to(&dns_response(query), peer).await.unwrap();
        }

        let a = parse_udp_v4(&rx.recv().await.expect("r1")).unwrap();
        let b = parse_udp_v4(&rx.recv().await.expect("r2")).unwrap();
        let mut got = [(a.dst_port, dns_message_id(&a.payload).unwrap()); 2];
        got[1] = (b.dst_port, dns_message_id(&b.payload).unwrap());
        got.sort();
        assert_eq!(got, [(40_001, 0x1111), (40_002, 0x2222)]);
    }

    #[tokio::test]
    async fn server_egress_policy_blocks_ssrf_ordinary_and_dns() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, _rx) = mpsc::channel(8);
        let nat = UdpNat::new(tx).with_egress_policy(EgressPolicy::server_public_only());
        for (dst, port, payload) in [
            (
                "127.0.0.1",
                remote.local_addr().unwrap().port(),
                b"hi".to_vec(),
            ),
            ("169.254.169.254", 80, b"imds".to_vec()),
            ("10.0.0.1", 53, dns_query(1)),
            ("0.0.0.1", 53, dns_query(2)),
            ("1.1.1.1", 0, b"port0".to_vec()),
        ] {
            let pkt = build_udp_v4(&UdpV4Packet {
                src: Ipv4Addr::new(10, 8, 0, 2),
                dst: dst.parse().unwrap(),
                src_port: 40_001,
                dst_port: port,
                payload,
            })
            .unwrap();
            nat.handle_ip(&pkt).await.unwrap();
        }
        assert_eq!(nat.flow_count().await, 0);
        assert_eq!(nat.dns_share_count().await, 0);
    }

    #[tokio::test]
    async fn destination_send_error_preserves_active_binding() {
        for kind in [
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::InvalidInput,
            io::ErrorKind::AddrNotAvailable,
            io::ErrorKind::NetworkUnreachable,
            io::ErrorKind::HostUnreachable,
        ] {
            assert!(is_destination_send_error(&io::Error::from(kind)));
        }
        assert!(!is_destination_send_error(&io::Error::from(
            io::ErrorKind::BrokenPipe
        )));

        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let nat = UdpNat::new(tx);
        nat.handle_ip(&request(&remote, 40_005, b"first"))
            .await
            .unwrap();
        let mapped = mapped_addr(&remote).await;
        // Send to an unreachable/reserved destination from the same (src, sport).
        let bad_dst = build_udp_v4(&UdpV4Packet {
            src: Ipv4Addr::new(10, 8, 0, 2),
            dst: Ipv4Addr::new(240, 0, 0, 1),
            src_port: 40_005,
            dst_port: 443,
            payload: b"bad".to_vec(),
        })
        .unwrap();
        nat.handle_ip(&bad_dst).await.unwrap();
        assert_eq!(nat.flow_count().await, 1);

        remote.send_to(b"still-alive", mapped).await.unwrap();
        let reply = timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_udp_v4(&reply).unwrap().payload, b"still-alive");
    }

    #[tokio::test]
    async fn max_sockets_and_dns_shares_caps_are_enforced() {
        let (tx, _rx) = mpsc::channel(8);
        let nat = UdpNat::new(tx).with_max_sockets(2);
        for sport in 40_000..40_005 {
            let pkt = build_udp_v4(&UdpV4Packet {
                src: Ipv4Addr::new(10, 8, 0, 2),
                dst: Ipv4Addr::new(127, 0, 0, 1),
                src_port: sport,
                dst_port: 55_000,
                payload: b"x".to_vec(),
            })
            .unwrap();
            nat.handle_ip(&pkt).await.unwrap();
        }
        assert_eq!(nat.flow_count().await, 2);

        let (tx2, _rx2) = mpsc::channel(8);
        let dns_nat = UdpNat::new(tx2);
        for host in 1..=70u8 {
            let pkt = build_udp_v4(&UdpV4Packet {
                src: Ipv4Addr::new(10, 8, 0, 2),
                dst: Ipv4Addr::new(127, 0, 0, 1),
                src_port: 41_000,
                dst_port: 53,
                payload: dns_query(u16::from(host)),
            })
            .unwrap();
            let mut parsed = parse_udp_v4(&pkt).unwrap();
            parsed.dst = Ipv4Addr::new(198, 18, 0, host);
            let key = UdpFlowKey {
                src: parsed.src,
                sport: parsed.src_port,
                dst: parsed.dst,
                dport: 53,
            };
            dns_nat
                .send_shared_dns(key, &parsed.as_view())
                .await
                .unwrap();
        }
        assert_eq!(dns_nat.dns_share_count().await, MAX_DNS_SHARES);
    }
}
