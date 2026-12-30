//! Bounded IPv4 TCP termination, backed by smoltcp's TCP state machine.
//!
//! Each admitted flow has one owner task driving a fixed-size TCP socket.
//! Egress can be a physical socket, an HTTP byte stream, or a bounded deferred choice.
//! ACKs, retransmission, receive windows, reassembly and FIN sequencing belong to
//! smoltcp; only the byte splice and resource lifetime belong to this module.

#[cfg(test)]
use crate::ipv4_tcp::parse_tcp_v4;

use crate::protect::AsNativeSocket;
use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use anyhow::Result;
use rand_core::RngCore;
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as StackInstant;
use smoltcp::wire::{HardwareAddress, IpCidr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::time::{Instant, timeout};
use tracing::debug;

use crate::bind_device::bind_ipv4_ifindex;
use crate::egress::EgressPolicy;
use crate::ipv4_tcp::{
    TCP_ACK, TCP_RST, TCP_SYN, TcpV4Packet, build_tcp_v4, offer_mss, verify_tcp_v4_checksums,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const PEER_SILENCE_TIMEOUT: Duration = Duration::from_secs(120);
const DEFAULT_MAX_FLOWS: usize = 4096;
const DEFAULT_IDLE_SECS: u64 = 1800;
const SWEEP_INTERVAL: Duration = Duration::from_secs(8);
// Fixed user-space storage per flow: 64 MTU-sized ingress packets + 256KiB RX + 256KiB TX
// + two 8KiB splice buffers. Reassembly lives inside RX, not in a second queue.
// The process socket reservation covers these buffers. 32KiB would limit a
// single flow to about 1.5Mbit/s at the incident's 177ms RTT.
const INGRESS_PACKETS: usize = 64;
const TCP_BUFFER: usize = 256 * 1024;
const SPLICE_BUFFER: usize = 64 * 1024;
#[cfg(test)]
const DEFAULT_WINDOW: u16 = 65535;

type Flows = Arc<Mutex<HashMap<FlowKey, Flow>>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub src: Ipv4Addr,
    pub sport: u16,
    pub dst: Ipv4Addr,
    pub dport: u16,
}

struct Flow {
    generation: u64,
    ingress: mpsc::Sender<Inbound>,
    ingress_bytes: Arc<Semaphore>,
    meta: Arc<FlowMeta>,
    task: tokio::task::AbortHandle,
}

impl Drop for Flow {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct FlowMeta {
    last_activity: Mutex<Instant>,
    last_peer_activity: Mutex<Instant>,
    recv_ack: AtomicU32,
}

impl FlowMeta {
    fn touch(&self) {
        *self.last_activity.lock().unwrap() = Instant::now();
    }
}

struct Inbound {
    bytes: Vec<u8>,
    _bytes: OwnedSemaphorePermit,
}

/// A cancelled or panicking task must not leave an admission entry behind.
struct FlowOwner {
    flows: Weak<Mutex<HashMap<FlowKey, Flow>>>,
    key: FlowKey,
    generation: u64,
    // These permits outlive the task's socket and stack (see run_flow call).
    _local: OwnedSemaphorePermit,
    _global: Option<OwnedSemaphorePermit>,
    _socket: Option<OwnedSemaphorePermit>,
    _memory: Option<OwnedSemaphorePermit>,
}

impl Drop for FlowOwner {
    fn drop(&mut self) {
        if let Some(flows) = self.flows.upgrade() {
            let mut flows = flows.lock().unwrap();
            if flows
                .get(&self.key)
                .is_some_and(|f| f.generation == self.generation)
            {
                flows.remove(&self.key);
            }
        }
    }
}

pub type EgressReader = Box<dyn AsyncRead + Send + Unpin>;
pub type EgressWriter = Box<dyn AsyncWrite + Send + Unpin>;
pub type ConnectFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<EgressStream>> + Send + 'a>>;

/// By default the relay waits for remote admission before acknowledging SYN.
/// A pipelined opener permits the local handshake immediately and checks
/// remote admission on the first read, allowing the first write to overlap it.
pub trait TunnelOpener: Send + Sync {
    fn connect(&self, destination: SocketAddrV4) -> ConnectFuture<'_>;

    fn connect_pipelined(&self, _destination: SocketAddrV4) -> Option<ConnectFuture<'_>> {
        None
    }
}

pub struct EgressStream {
    reader: EgressReader,
    writer: EgressWriter,
    abort: Option<Box<dyn FnOnce() + Send>>,
}
impl EgressStream {
    pub fn new(
        reader: EgressReader,
        writer: EgressWriter,
        abort: Option<Box<dyn FnOnce() + Send>>,
    ) -> Self {
        Self {
            reader,
            writer,
            abort,
        }
    }
    fn from_tcp(stream: TcpStream) -> Self {
        stream.set_nodelay(true).ok();
        enable_tcp_keepalive(&stream);
        let (reader, writer) = stream.into_split();
        Self::new(Box::new(reader), Box::new(writer), None)
    }
}
impl Drop for EgressStream {
    fn drop(&mut self) {
        if let Some(abort) = self.abort.take() {
            abort();
        }
    }
}

/// Select an exit after a bounded client-first prefix. No socket is opened
/// before this callback; returned Deferred routes are rejected.
pub trait DeferredRoute: Send + Sync {
    fn choose(&self, destination: SocketAddrV4, peek: &[u8]) -> std::io::Result<Egress>;
}
const PEEK_BYTES: usize = 2 * 1024;
const PEEK_WAIT: Duration = Duration::from_millis(300);
fn peek_ready(bytes: &[u8]) -> bool {
    bytes.len() >= PEEK_BYTES
        || bytes.first().is_some_and(|b| *b != 0x16)
        || (bytes.len() >= 5
            && bytes.len() >= 5 + usize::from(u16::from_be_bytes([bytes[3], bytes[4]])))
}

#[derive(Clone, Default)]
pub enum Egress {
    #[default]
    System,
    /// Bind to this ifindex before connect (DIRECT / physical iface).
    Bound {
        ifindex: u32,
    },
    /// Bypass VPN capture before connecting a DIRECT socket.
    Protected(Arc<dyn crate::SocketProtector>),
    Tunnel(Arc<dyn TunnelOpener>),
    Deferred(Arc<dyn DeferredRoute>),
}
impl std::fmt::Debug for Egress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::System => f.write_str("System"),
            Self::Bound { ifindex } => f.debug_struct("Bound").field("ifindex", ifindex).finish(),
            Self::Protected(_) => f.write_str("Protected"),
            Self::Tunnel(_) => f.write_str("Tunnel"),
            Self::Deferred(_) => f.write_str("Deferred"),
        }
    }
}

/// Count socket/stream opens separately from subsequent byte-stream errors.
/// A pipelined request can be rejected by the remote peer on first read.
#[derive(Debug, Default, serde::Serialize)]
pub struct TcpEgressCounters {
    pub open_attempts: AtomicU64,
    pub open_errors: AtomicU64,
    pub open_timeouts: AtomicU64,
    pub read_errors: AtomicU64,
    pub write_errors: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
}

#[derive(Debug, Default, serde::Serialize)]
pub struct TcpPathCounters {
    pub direct: TcpEgressCounters,
    pub tunnel: TcpEgressCounters,
    pub deferred_rejected: AtomicU64,
}

impl TcpPathCounters {
    fn begin(&self, egress: &Egress) -> Option<&TcpEgressCounters> {
        let path = match egress {
            Egress::Tunnel(_) => &self.tunnel,
            Egress::Deferred(_) => return None,
            _ => &self.direct,
        };
        path.open_attempts.fetch_add(1, Ordering::Relaxed);
        Some(path)
    }
}

fn count_open_failure(path: Option<&TcpEgressCounters>, timeout: bool) {
    if let Some(path) = path {
        path.open_errors.fetch_add(1, Ordering::Relaxed);
        if timeout {
            path.open_timeouts.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub struct TcpRelay {
    counters: Option<Arc<TcpPathCounters>>,
    flows: Flows,
    reply_tx: mpsc::Sender<Vec<u8>>,
    local_budget: Arc<Semaphore>,
    flow_limit: std::sync::atomic::AtomicUsize,
    local_capacity: usize,
    ingress_drops: AtomicU64,
    admission_drops: AtomicU64,
    idle_timeout: Duration,
    egress: Egress,
    egress_policy: EgressPolicy,
    shutdown: watch::Sender<bool>,
    connection_budget: Option<Arc<Semaphore>>,
    socket_budget: Option<Arc<Semaphore>>,
    memory_budget: Option<Arc<Semaphore>>,
    generation: AtomicU64,
}

fn idle_timeout_from_env() -> Duration {
    match std::env::var("DODO_TCP_IDLE_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
    {
        Some(0) => Duration::from_secs(u64::MAX / 4),
        Some(n) => Duration::from_secs(n),
        None => Duration::from_secs(DEFAULT_IDLE_SECS),
    }
}

impl TcpRelay {
    pub fn ingress_drops(&self) -> u64 {
        self.ingress_drops.load(Ordering::Relaxed)
    }
    pub fn with_path_counters(mut self, counters: Arc<TcpPathCounters>) -> Self {
        self.counters = Some(counters);
        self
    }

    pub fn admission_drops(&self) -> u64 {
        self.admission_drops.load(Ordering::Relaxed)
    }
    pub fn active_flows(&self) -> usize {
        self.local_capacity
            .saturating_sub(self.local_budget.available_permits())
    }
    pub fn contains(&self, key: &FlowKey) -> bool {
        self.flows
            .lock()
            .expect("tcp relay flows")
            .get(key)
            .is_some_and(|flow| !flow.task.is_finished())
    }

    pub fn new(reply_tx: mpsc::Sender<Vec<u8>>) -> Self {
        Self::with_limits(reply_tx, DEFAULT_MAX_FLOWS, idle_timeout_from_env())
    }

    /// Shared permits cover pending connects, the TCP stack and the egress socket.
    pub fn with_connection_budget(reply_tx: mpsc::Sender<Vec<u8>>, budget: Arc<Semaphore>) -> Self {
        let mut relay = Self::with_limits(
            reply_tx,
            DEFAULT_MAX_FLOWS,
            Duration::from_secs(u64::MAX / 4),
        );
        relay.connection_budget = Some(budget);
        relay
    }

    pub fn with_session_sweeper(
        reply_tx: mpsc::Sender<Vec<u8>>,
        budget: Arc<Semaphore>,
        socket_budget: Arc<Semaphore>,
        memory_budget: Option<Arc<Semaphore>>,
        sweeper: &crate::sweep::SessionSweeper,
    ) -> Arc<Self> {
        let mut relay =
            Self::with_maintenance(reply_tx, DEFAULT_MAX_FLOWS, idle_timeout_from_env(), false);
        relay.connection_budget = Some(budget);
        relay.socket_budget = Some(socket_budget);
        relay.memory_budget = memory_budget;
        let relay = Arc::new(relay);
        sweeper.register(&relay);
        relay
    }

    pub fn set_egress_policy(&mut self, policy: EgressPolicy) {
        self.egress_policy = policy;
    }

    pub fn with_egress_policy(mut self, policy: EgressPolicy) -> Self {
        self.egress_policy = policy;
        self
    }

    pub fn with_egress(reply_tx: mpsc::Sender<Vec<u8>>, egress: Egress) -> Self {
        let mut relay = Self::with_limits(reply_tx, DEFAULT_MAX_FLOWS, idle_timeout_from_env());
        relay.egress = egress;
        relay
    }

    /// Replace the byte opener while retaining this relay's admission budgets.
    pub fn using_egress(mut self, egress: Egress) -> Self {
        self.egress = egress;
        self
    }
    pub fn with_egress_and_limit(
        reply_tx: mpsc::Sender<Vec<u8>>,
        egress: Egress,
        limit: usize,
    ) -> Self {
        let mut relay = Self::with_limits(reply_tx, limit, idle_timeout_from_env());
        relay.egress = egress;
        relay
    }
    pub fn with_flow_budget(mut self, budget: Arc<Semaphore>) -> Self {
        self.connection_budget = Some(budget);
        self
    }
    pub fn set_flow_limit(&self, limit: usize) {
        self.flow_limit.store(limit, Ordering::Relaxed);
    }

    /// An optional process-wide socket allowance shared with UDP. This is
    /// additional to the TCP-specific allowance and covers pending dials too.
    pub fn with_shared_socket_budget(mut self, budget: Arc<Semaphore>) -> Self {
        self.socket_budget = Some(budget);
        self
    }

    pub fn with_limits(
        reply_tx: mpsc::Sender<Vec<u8>>,
        max_flows: usize,
        idle_timeout: Duration,
    ) -> Self {
        Self::with_maintenance(reply_tx, max_flows, idle_timeout, true)
    }

    fn with_maintenance(
        reply_tx: mpsc::Sender<Vec<u8>>,
        max_flows: usize,
        idle_timeout: Duration,
        autonomous: bool,
    ) -> Self {
        let flows = Arc::new(Mutex::new(HashMap::new()));
        let (shutdown, rx) = watch::channel(false);
        if autonomous {
            spawn_idle_sweeper(flows.clone(), reply_tx.clone(), idle_timeout, rx);
        }
        Self {
            flows,
            reply_tx,
            local_budget: Arc::new(Semaphore::new(max_flows)),
            flow_limit: std::sync::atomic::AtomicUsize::new(max_flows),
            local_capacity: max_flows,
            ingress_drops: AtomicU64::new(0),
            counters: None,
            admission_drops: AtomicU64::new(0),
            idle_timeout,
            egress: Egress::System,
            egress_policy: EgressPolicy::client_direct(),
            shutdown,
            connection_budget: None,
            socket_budget: None,
            memory_budget: None,
            generation: AtomicU64::new(1),
        }
    }

    /// Includes pending, established and draining TCP states.
    pub async fn flow_count(&self) -> usize {
        self.flows.lock().unwrap().len()
    }

    pub async fn sweep_idle(&self) {
        sweep_idle_flows(&self.flows, &self.reply_tx, self.idle_timeout);
    }

    /// Bounded admission only: no connect, socket write or reply-channel wait on
    /// the caller. A full ingress queue drops the packet without acknowledging
    /// it; the peer's TCP retransmission recovers it after this flow progresses.
    pub async fn handle_ip(&self, ip_packet: &[u8]) -> Result<()> {
        self.try_handle(ip_packet)
    }

    pub fn try_handle(&self, ip_packet: &[u8]) -> Result<()> {
        self.try_handle_with_reset(ip_packet, |_| None)
    }

    /// A TUN may outlive its relay table across a network change. Let the
    /// caller reset orphaned segments without racing a separate owner lookup
    /// or treating a full ingress queue as a missing flow.
    pub fn try_handle_with_reset(
        &self,
        ip_packet: &[u8],
        reset_unowned: fn(&[u8]) -> Option<Vec<u8>>,
    ) -> Result<()> {
        let Ok(pkt) = crate::ipv4_tcp::view_tcp_v4(ip_packet) else {
            return Ok(());
        };
        if pkt.src.is_unspecified()
            || pkt.src.is_multicast()
            || pkt.src.is_broadcast()
            || !self
                .egress_policy
                .allows(SocketAddrV4::new(pkt.dst, pkt.dst_port))
        {
            return Ok(());
        }
        let key = FlowKey {
            src: pkt.src,
            sport: pkt.src_port,
            dst: pkt.dst,
            dport: pkt.dst_port,
        };
        let mut flows = self.flows.lock().unwrap();
        if let Some(flow) = flows.get(&key) {
            if let Ok(bytes) = flow
                .ingress_bytes
                .clone()
                .try_acquire_many_owned(ip_packet.len() as u32)
            {
                if flow
                    .ingress
                    .try_send(Inbound {
                        bytes: ip_packet.to_vec(),
                        _bytes: bytes,
                    })
                    .is_ok()
                {
                    flow.meta.touch();
                } else {
                    self.ingress_drops.fetch_add(1, Ordering::Relaxed);
                }
            } else {
                self.ingress_drops.fetch_add(1, Ordering::Relaxed);
            }
            return Ok(());
        }
        if pkt.flags & (TCP_SYN | TCP_ACK | TCP_RST) != TCP_SYN {
            drop(flows);
            if pkt.flags & TCP_RST == 0
                && let Some(rst) = reset_unowned(ip_packet)
            {
                let _ = self.reply_tx.try_send(rst);
            }
            return Ok(());
        }
        if !verify_tcp_v4_checksums(ip_packet) {
            return Ok(());
        }
        if self
            .local_capacity
            .saturating_sub(self.local_budget.available_permits())
            >= self.flow_limit.load(Ordering::Relaxed)
        {
            self.admission_drops.fetch_add(1, Ordering::Relaxed);
            send_rst_packet(&self.reply_tx, key, pkt.seq.wrapping_add(1));
            return Ok(());
        }
        // Reserve before spawning/dialling. Removing an entry cannot release a
        // slot while its aborted task still owns a socket or buffers.
        let Ok(local) = self.local_budget.clone().try_acquire_owned() else {
            self.admission_drops.fetch_add(1, Ordering::Relaxed);
            send_rst_packet(&self.reply_tx, key, pkt.seq.wrapping_add(1));
            return Ok(());
        };
        let global = if let Some(budget) = &self.connection_budget {
            match budget.clone().try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    self.admission_drops.fetch_add(1, Ordering::Relaxed);
                    send_rst_packet(&self.reply_tx, key, pkt.seq.wrapping_add(1));
                    return Ok(());
                }
            }
        } else {
            None
        };
        let socket_permit = if let Some(budget) = &self.socket_budget {
            match budget.clone().try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    self.admission_drops.fetch_add(1, Ordering::Relaxed);
                    send_rst_packet(&self.reply_tx, key, pkt.seq.wrapping_add(1));
                    return Ok(());
                }
            }
        } else {
            None
        };
        let memory_permit = if let Some(budget) = &self.memory_budget {
            match budget
                .clone()
                .try_acquire_many_owned((crate::capacity::OUTBOUND_SOCKET_BYTES / 1024) as u32)
            {
                Ok(permit) => Some(permit),
                Err(_) => {
                    self.admission_drops.fetch_add(1, Ordering::Relaxed);
                    send_rst_packet(&self.reply_tx, key, pkt.seq.wrapping_add(1));
                    return Ok(());
                }
            }
        } else {
            None
        };
        let ingress_bytes = Arc::new(Semaphore::new(
            INGRESS_PACKETS * (offer_mss() as usize + 40),
        ));
        let Ok(bytes) = ingress_bytes
            .clone()
            .try_acquire_many_owned(ip_packet.len() as u32)
        else {
            return Ok(());
        };
        let (ingress, rx) = mpsc::channel(INGRESS_PACKETS);
        ingress
            .try_send(Inbound {
                bytes: ip_packet.to_vec(),
                _bytes: bytes,
            })
            .ok();
        let meta = Arc::new(FlowMeta {
            last_activity: Mutex::new(Instant::now()),
            last_peer_activity: Mutex::new(Instant::now()),
            recv_ack: AtomicU32::new(pkt.seq.wrapping_add(1)),
        });
        let generation = self.generation.fetch_add(1, Ordering::Relaxed);
        let owner = FlowOwner {
            flows: Arc::downgrade(&self.flows),
            key,
            generation,
            _local: local,
            _global: global,
            _socket: socket_permit,
            _memory: memory_permit,
        };
        let egress = self.egress.clone();
        let reply_tx = self.reply_tx.clone();
        let lifetime = self.shutdown.subscribe();
        let worker_meta = meta.clone();
        let counters = self.counters.clone();
        // Holding the map lock installs ownership before the actor can clean up.
        let worker = tokio::spawn(async move {
            let _owner = owner;
            if let Err(error) =
                run_flow(key, egress, rx, reply_tx, worker_meta, lifetime, counters).await
            {
                debug!(?key, %error, "TCP relay flow ended");
            }
        });
        flows.insert(
            key,
            Flow {
                generation,
                ingress,
                ingress_bytes,
                meta,
                task: worker.abort_handle(),
            },
        );
        Ok(())
    }
}

impl crate::sweep::Sweep for TcpRelay {
    fn sweep(&self) -> crate::sweep::SweepFuture<'_> {
        Box::pin(async move {
            self.sweep_idle().await;
        })
    }
}

impl Drop for TcpRelay {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        self.flows.lock().unwrap().clear();
    }
}

fn spawn_idle_sweeper(
    flows: Flows,
    reply_tx: mpsc::Sender<Vec<u8>>,
    idle_timeout: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    runtime.spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = tokio::time::sleep(SWEEP_INTERVAL) => {
                    sweep_idle_flows(&flows, &reply_tx, idle_timeout);
                }
            }
        }
    });
}

fn sweep_idle_flows(flows: &Flows, reply_tx: &mpsc::Sender<Vec<u8>>, idle_timeout: Duration) {
    let now = Instant::now();
    flows.lock().unwrap().retain(|key, flow| {
        if now.duration_since(*flow.meta.last_activity.lock().unwrap()) < idle_timeout {
            return true;
        }
        send_rst_packet(reply_tx, *key, flow.meta.recv_ack.load(Ordering::Relaxed));
        false
    });
}

fn send_rst_packet(reply_tx: &mpsc::Sender<Vec<u8>>, key: FlowKey, ack: u32) {
    if let Ok(bytes) = build_tcp_v4(&TcpV4Packet {
        src: key.dst,
        dst: key.src,
        src_port: key.dport,
        dst_port: key.sport,
        seq: 0,
        ack,
        flags: TCP_RST | TCP_ACK,
        window: 0,
        payload: Vec::new(),
    }) {
        let _ = reply_tx.try_send(bytes);
    }
}

async fn connect_egress(dest: SocketAddr, egress: Egress) -> std::io::Result<EgressStream> {
    match egress {
        Egress::Deferred(_) => Err(std::io::ErrorKind::InvalidInput.into()),
        Egress::System => TcpStream::connect(dest).await.map(EgressStream::from_tcp),
        Egress::Bound { ifindex } => {
            let sock = TcpSocket::new_v4()?;
            bind_ipv4_ifindex(sock.as_native_socket(), ifindex)?;
            sock.connect(dest).await.map(EgressStream::from_tcp)
        }
        Egress::Protected(protector) => {
            let sock = TcpSocket::new_v4()?;
            protector.protect(sock.as_native_socket())?;
            sock.connect(dest).await.map(EgressStream::from_tcp)
        }
        Egress::Tunnel(opener) => match dest {
            SocketAddr::V4(destination) => opener.connect(destination).await,
            SocketAddr::V6(_) => Err(std::io::Error::from(std::io::ErrorKind::InvalidInput)),
        },
    }
}

/// A device can only promise transmission when it already owns a reply slot.
/// smoltcp consequently retains unacknowledged bytes and retries egress after
/// channel pressure. There is no hidden, unbounded packet-output queue.
struct IpDevice {
    inbound: VecDeque<Inbound>,
    replies: mpsc::Sender<Vec<u8>>,
    meta: Arc<FlowMeta>,
    blocked: bool,
    // Keep the awaited permit until smoltcp uses it. Dropping it before the
    // next try_reserve hands it to another queued actor and can livelock all
    // actors sharing a saturated reply channel.
    reserved: Option<mpsc::OwnedPermit<Vec<u8>>>,
    mtu: usize,
}

struct RxToken(Inbound, Arc<FlowMeta>);
struct TxToken {
    slot: mpsc::OwnedPermit<Vec<u8>>,
    meta: Arc<FlowMeta>,
}

impl Device for IpDevice {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken;

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        // The ingress batch limit is a polling detail, not a limited
        // receive window. smoltcp otherwise clamps the advertised TCP window
        // to one MSS. RX storage and reserved reply slots bound memory.
        caps.max_burst_size = None;
        caps
    }

    fn receive(&mut self, now: StackInstant) -> Option<(RxToken, TxToken)> {
        self.inbound.front()?;
        let tx = self.transmit(now)?;
        Some((
            RxToken(self.inbound.pop_front().unwrap(), self.meta.clone()),
            tx,
        ))
    }

    fn transmit(&mut self, _: StackInstant) -> Option<TxToken> {
        if let Some(slot) = self.reserved.take() {
            return Some(TxToken {
                slot,
                meta: self.meta.clone(),
            });
        }
        match self.replies.clone().try_reserve_owned() {
            Ok(slot) => Some(TxToken {
                slot,
                meta: self.meta.clone(),
            }),
            Err(_) => {
                self.blocked = true;
                None
            }
        }
    }
}

impl phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        *self.1.last_peer_activity.lock().unwrap() = Instant::now();
        f(&self.0.bytes)
    }
}

impl phy::TxToken for TxToken {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut bytes = vec![0; len];
        let result = f(&mut bytes);
        if bytes.len() >= 40 && bytes[9] == 6 {
            self.meta.recv_ack.store(
                u32::from_be_bytes(bytes[28..32].try_into().unwrap()),
                Ordering::Relaxed,
            );
        }
        self.slot.send(bytes);
        result
    }
}

fn stack_now(origin: Instant) -> StackInstant {
    StackInstant::from_millis(origin.elapsed().as_millis().min(i64::MAX as u128) as i64)
}

async fn run_flow(
    key: FlowKey,
    egress: Egress,
    mut ingress: mpsc::Receiver<Inbound>,
    replies: mpsc::Sender<Vec<u8>>,
    meta: Arc<FlowMeta>,
    mut shutdown: watch::Receiver<bool>,
    counters: Option<Arc<TcpPathCounters>>,
) -> Result<()> {
    let mut path = counters.as_ref().and_then(|c| c.begin(&egress));
    let dest = SocketAddr::from((key.dst, key.dport));
    let deferred = match &egress {
        Egress::Deferred(route) => Some(route.clone()),
        _ => None,
    };
    let pipelined = match (&egress, dest) {
        (Egress::Tunnel(opener), SocketAddr::V4(v4)) => opener.connect_pipelined(v4),
        _ => None,
    };
    let mut stream = if deferred.is_some() || pipelined.is_some() {
        None
    } else {
        let connect = tokio::select! {
            biased;
            _ = shutdown.changed() => return Ok(()),
            result = timeout(CONNECT_TIMEOUT, connect_egress(dest, egress.clone())) => result,
        };
        match connect {
            Ok(Ok(stream)) => Some(stream),
            failure => {
                count_open_failure(path, failure.is_err());
                if let Ok(Err(error)) = &failure {
                    if crate::fd_pressure::is_emfile(error) {
                        crate::fd_pressure::TCP_CONNECT_EMFILE.fetch_add(1, Ordering::Relaxed);
                    }
                    debug!(%dest, %error, "TCP egress connect failed");
                }
                send_rst_packet(&replies, key, meta.recv_ack.load(Ordering::Relaxed));
                return Ok(());
            }
        }
    };
    let origin = Instant::now();
    let mut device = IpDevice {
        inbound: ingress.recv().await.into_iter().collect(),
        replies: replies.clone(),
        meta: meta.clone(),
        blocked: false,
        reserved: None,
        mtu: (offer_mss() as usize + 40).min(u16::MAX as usize),
    };
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = rand_core::OsRng.next_u64();
    let mut iface = Interface::new(config, &mut device, StackInstant::ZERO);
    iface.update_ip_addrs(|addrs| {
        addrs.push(IpCidr::new(key.dst.into(), 32)).unwrap();
    });
    iface.routes_mut().add_default_ipv4_route(key.src).unwrap();
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
        tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
    );
    socket.set_ack_delay(None);
    socket.set_nagle_enabled(false);
    // smoltcp's timeout is measured from the last received packet. Enabling
    // that timeout would abort fresh data immediately after a long idle spell.
    // The owner below starts the peer-silence deadline when bytes/FIN first
    // become outstanding, and leaves ordinary established idleness alone.
    socket.set_congestion_control(tcp::CongestionControl::Reno);
    socket.listen((key.dst, key.dport))?;
    let mut sockets = SocketSet::new(vec![]);
    let handle = sockets.add(socket);
    if let Some(pipelined_fut) = pipelined {
        // Complete the local SYN -> SYN-ACK immediately while opening the
        // pipelined tunnel stream so the client's first payload (e.g. TLS
        // ClientHello) can be pipelined in the same RTT.
        iface.poll(StackInstant::ZERO, &mut device, &mut sockets);
        let connect = tokio::select! {
            biased;
            _ = shutdown.changed() => return Ok(()),
            result = timeout(CONNECT_TIMEOUT, pipelined_fut) => result,
        };
        match connect {
            Ok(Ok(opened)) => stream = Some(opened),
            failure => {
                count_open_failure(path, failure.is_err());
                if let Ok(Err(error)) = &failure {
                    debug!(%dest, %error, "pipelined TCP tunnel connect failed");
                }
                sockets.get_mut::<tcp::Socket>(handle).abort();
                iface.poll(stack_now(origin), &mut device, &mut sockets);
                return Ok(());
            }
        }
    }
    let mut from_target = vec![0u8; SPLICE_BUFFER];
    let mut to_target = vec![0u8; SPLICE_BUFFER];
    let (mut write_start, mut write_end) = (0, 0);
    let mut target_eof = false;
    let mut target_write_closed = false;
    let mut need_flush = false;
    let mut established = false;
    let mut outstanding_since = None;
    let mut previous_state = tcp::State::Listen;
    let mut poll_needed = true;
    loop {
        while device.inbound.len() < INGRESS_PACKETS {
            let Ok(packet) = ingress.try_recv() else {
                break;
            };
            device.inbound.push_back(packet);
            poll_needed = true;
        }
        let now = stack_now(origin);
        if poll_needed {
            device.blocked = false;
            iface.poll(now, &mut device, &mut sockets);
            poll_needed = false;
        }
        let mut socket_changed = false;
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        if previous_state == tcp::State::SynReceived && socket.state() == tcp::State::Listen {
            // A passive listener normally reopens after a valid handshake RST.
            // This socket belongs to one flow and its already-open egress only.
            return Ok(());
        }
        if !established
            && !device.blocked
            && device.inbound.is_empty()
            && socket.state() == tcp::State::Listen
        {
            // Initial SYN was consumed and rejected by smoltcp; avoid waiting 30s.
            return Ok(());
        }
        established |= !matches!(socket.state(), tcp::State::Listen | tcp::State::SynReceived);
        if !established && origin.elapsed() >= HANDSHAKE_TIMEOUT {
            socket.abort();
            socket_changed = true;
        }
        if stream.is_none() {
            if socket.state() == tcp::State::Closed {
                return Ok(());
            }
            if socket.can_recv() && write_end < PEEK_BYTES {
                write_end += socket.recv_slice(&mut to_target[write_end..PEEK_BYTES])?;
                socket_changed = true;
            }
            if peek_ready(&to_target[..write_end])
                || origin.elapsed() >= PEEK_WAIT
                || (established && !socket.may_recv())
            {
                let chosen = deferred.as_ref().expect("deferred route").choose(
                    SocketAddrV4::new(key.dst, key.dport),
                    &to_target[..write_end],
                );
                if let Some(counters) = &counters {
                    match &chosen {
                        Ok(route) => path = counters.begin(route),
                        Err(_) => {
                            counters.deferred_rejected.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                let connected = tokio::select! {
                    _ = shutdown.changed() => return Ok(()),
                    result = timeout(CONNECT_TIMEOUT, async {
                        connect_egress(dest, chosen?).await
                    }) => result,
                };
                match connected {
                    Ok(Ok(opened)) => stream = Some(opened),
                    failure => {
                        count_open_failure(path, failure.is_err());
                        socket.abort();
                        iface.poll(stack_now(origin), &mut device, &mut sockets);
                        return Ok(());
                    }
                }
            } else {
                // Keep acknowledging/reassembling locally while waiting for a
                // complete TLS record, the 2 KiB bound, or the 300 ms deadline.
                if socket_changed {
                    iface.poll(now, &mut device, &mut sockets);
                }
                drop(device.reserved.take());
                let delay = iface
                    .poll_delay(now, &sockets)
                    .map(|d| Duration::from_millis(d.total_millis()))
                    .unwrap_or(PEEK_WAIT)
                    .max(Duration::from_millis(1))
                    .min(PEEK_WAIT.saturating_sub(origin.elapsed()));
                tokio::select! {
                    _ = shutdown.changed() => return Ok(()),
                    packet = ingress.recv(), if device.inbound.is_empty() => {
                        let Some(packet) = packet else { return Ok(()); };
                        device.inbound.push_back(packet);
                poll_needed = true;
                    }
                    capacity = replies.clone().reserve_owned(), if device.blocked => {
                        match capacity {
                            Ok(slot) => { device.reserved = Some(slot); poll_needed = true; },
                            Err(_) => return Ok(()),
                        }
                    }
                    _ = tokio::time::sleep(delay) => { poll_needed = true; },
                }
                continue;
            }
        }
        // Never release receive space for more bytes than the bounded writer
        // can retain. The stack advertises zero as its RX storage fills.
        if write_start == write_end && socket.can_recv() {
            write_start = 0;
            write_end = socket.recv_slice(&mut to_target)?;
            socket_changed = true;
        }
        let close_write =
            established && !socket.may_recv() && write_start == write_end && !target_write_closed;
        if target_eof && socket.may_send() {
            socket.close();
            socket_changed = true;
        }
        let outstanding = socket.send_queue() > 0
            || matches!(
                socket.state(),
                tcp::State::FinWait1 | tcp::State::Closing | tcp::State::LastAck
            );
        let mut owner_deadline = None;
        if outstanding {
            let since = *outstanding_since.get_or_insert_with(Instant::now);
            let last_peer = *meta.last_peer_activity.lock().unwrap();
            let deadline = since.max(last_peer) + PEER_SILENCE_TIMEOUT;
            if Instant::now() >= deadline {
                socket.abort();
                socket_changed = true;
            } else {
                owner_deadline = Some(deadline);
            }
        } else {
            outstanding_since = None;
        }
        if !established {
            owner_deadline = Some(origin + HANDSHAKE_TIMEOUT);
        }
        previous_state = socket.state();
        if socket_changed {
            iface.poll(now, &mut device, &mut sockets);
        }
        // An idle stack must not hold capacity needed by other flows.
        drop(device.reserved.take());
        let socket = sockets.get::<tcp::Socket>(handle);
        if socket.state() == tcp::State::Closed && !device.blocked {
            if target_eof && target_write_closed {
                stream.as_mut().unwrap().abort = None;
            }
            return Ok(());
        }
        if replies.is_closed() {
            return Ok(());
        }
        let read_limit = if !target_eof && socket.can_send() {
            (socket.send_capacity() - socket.send_queue()).min(SPLICE_BUFFER)
        } else {
            0
        };
        let mut delay = iface
            .poll_delay(now, &sockets)
            .map(|delay| Duration::from_millis(delay.total_millis()))
            .unwrap_or(Duration::from_secs(1))
            .max(Duration::from_millis(1));
        if let Some(deadline) = owner_deadline {
            delay = delay.min(deadline.saturating_duration_since(Instant::now()));
        }
        let opened = stream.as_mut().expect("connected egress");
        let (reader, writer) = (&mut opened.reader, &mut opened.writer);
        if close_write {
            tokio::select! {
                biased;
                _ = shutdown.changed() => return Ok(()),
                result = writer.shutdown() => { result?; target_write_closed = true; need_flush = false; }
            }
        }
        tokio::select! {
            _ = shutdown.changed() => return Ok(()),
            packet = ingress.recv(), if device.inbound.is_empty() => {
                let Some(packet) = packet else { return Ok(()); };
                device.inbound.push_back(packet);
                poll_needed = true;
            }
            result = async {
                if write_start < write_end {
                    writer.write(&to_target[write_start..write_end]).await.map(Some)
                } else {
                    writer.flush().await.map(|()| None)
                }
            }, if write_start < write_end || need_flush => {
                match result {
                    Ok(Some(0)) | Err(_) => {
                        if let Some(c) = path { c.write_errors.fetch_add(1, Ordering::Relaxed); }
                        sockets.get_mut::<tcp::Socket>(handle).abort();
                        // Stop the byte splice, then give the TCP stack one
                        // egress turn for its reset before resources are freed.
                        iface.poll(stack_now(origin), &mut device, &mut sockets);
                        return Ok(());
                    }
                    Ok(Some(n)) => {
                        if let Some(c) = path { c.bytes_up.fetch_add(n as u64, Ordering::Relaxed); }
                        write_start += n; need_flush = true; meta.touch();
                    }
                    Ok(None) => { need_flush = false; }
                }
            }
            result = reader.read(&mut from_target[..read_limit]), if read_limit > 0 => {
                match result {
                    Ok(0) => { target_eof = true; poll_needed = true; },
                    Ok(n) => {
                        if let Some(c) = path { c.bytes_down.fetch_add(n as u64, Ordering::Relaxed); }
                        let accepted = sockets.get_mut::<tcp::Socket>(handle).send_slice(&from_target[..n])?;
                        debug_assert_eq!(accepted, n);
                        poll_needed = true;
                        meta.touch();
                    }
                    Err(_) => {
                        if let Some(c) = path { c.read_errors.fetch_add(1, Ordering::Relaxed); }
                        sockets.get_mut::<tcp::Socket>(handle).abort();
                        iface.poll(stack_now(origin), &mut device, &mut sockets);
                        return Ok(());
                    }
                }
            }
            capacity = replies.clone().reserve_owned(), if device.blocked => {
                match capacity {
                    Ok(slot) => { device.reserved = Some(slot); poll_needed = true; },
                    Err(_) => return Ok(()),
                }
            }
            _ = tokio::time::sleep(delay) => { poll_needed = true; }
        }
    }
}

#[cfg(windows)]
fn enable_tcp_keepalive(stream: &TcpStream) {
    use windows_sys::Win32::Networking::WinSock::{
        SIO_KEEPALIVE_VALS, SO_KEEPALIVE, SOCKET_ERROR, SOL_SOCKET, WSAIoctl, setsockopt,
        tcp_keepalive,
    };
    let socket = stream.as_native_socket() as _;
    let settings = tcp_keepalive {
        onoff: 1,
        keepalivetime: 120_000,
        keepaliveinterval: 10_000,
    };
    let mut bytes = 0;
    // Best effort, as on Unix. Both calls are synchronous.
    unsafe {
        if setsockopt(
            socket,
            SOL_SOCKET,
            SO_KEEPALIVE,
            (&raw const settings.onoff).cast(),
            size_of::<u32>() as i32,
        ) != SOCKET_ERROR
        {
            WSAIoctl(
                socket,
                SIO_KEEPALIVE_VALS,
                (&raw const settings).cast(),
                size_of::<tcp_keepalive>() as u32,
                std::ptr::null_mut(),
                0,
                &mut bytes,
                std::ptr::null_mut(),
                None,
            );
        }
    }
}

#[cfg(unix)]
fn enable_tcp_keepalive(stream: &TcpStream) {
    let fd = stream.as_native_socket();
    unsafe {
        let on: libc::c_int = 1;
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            &on as *const _ as *const libc::c_void,
            std::mem::size_of_val(&on) as libc::socklen_t,
        );
        // Kernel probes do not refresh `last_activity`; idle sweep still owns teardown.
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            let idle: libc::c_int = 120;
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPALIVE,
                &idle as *const _ as *const libc::c_void,
                std::mem::size_of_val(&idle) as libc::socklen_t,
            );
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let idle: libc::c_int = 120;
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPIDLE,
                &idle as *const _ as *const libc::c_void,
                std::mem::size_of_val(&idle) as libc::socklen_t,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipv4_tcp::TCP_PSH;
    use crate::ipv4_tcp::parse_tcp_options;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn tunnel_opener_failure_resets_syn_without_syn_ack() {
        struct Refused;
        impl TunnelOpener for Refused {
            fn connect(&self, _: std::net::SocketAddrV4) -> ConnectFuture<'_> {
                Box::pin(async { Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)) })
            }
        }
        let (tx, mut replies) = mpsc::channel(8);
        let relay = TcpRelay::with_egress(tx, Egress::Tunnel(Arc::new(Refused)));
        let syn = build_tcp_v4(&TcpV4Packet {
            src: Ipv4Addr::new(10, 0, 0, 2),
            dst: Ipv4Addr::LOCALHOST,
            src_port: 40123,
            dst_port: 443,
            seq: 42,
            ack: 0,
            flags: TCP_SYN,
            window: 65535,
            payload: Vec::new(),
        })
        .unwrap();
        relay.try_handle(&syn).unwrap();
        let response = tokio::time::timeout(Duration::from_secs(1), replies.recv())
            .await
            .unwrap()
            .unwrap();
        let response = parse_tcp_v4(&response).unwrap();
        assert_eq!(response.flags, TCP_RST | TCP_ACK);
        assert_eq!(response.ack, 43);
        assert!(replies.try_recv().is_err());
    }

    #[tokio::test]
    async fn retransmitted_syn_keeps_pending_connection_when_global_budget_is_full() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slots = Arc::new(Semaphore::new(1));
        let (tx, mut replies) = mpsc::channel(8);
        let relay = TcpRelay::with_connection_budget(tx, slots.clone());
        let syn = build_tcp_v4(&TcpV4Packet {
            src: Ipv4Addr::new(10, 0, 0, 2),
            dst: Ipv4Addr::LOCALHOST,
            src_port: 40000,
            dst_port: listener.local_addr().unwrap().port(),
            seq: 1,
            ack: 0,
            flags: TCP_SYN,
            window: 65535,
            payload: vec![],
        })
        .unwrap();
        // On this current-thread runtime the connect worker has not run yet.
        relay.handle_ip(&syn).await.unwrap();
        assert_eq!(slots.available_permits(), 0);
        relay.handle_ip(&syn).await.unwrap();
        let (_socket, _) = listener.accept().await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(1), replies.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            parse_tcp_v4(&reply).unwrap().flags,
            TCP_SYN | TCP_ACK,
            "retransmission must not reset the already-admitted pending flow"
        );
        assert!(replies.try_recv().is_err());
    }

    #[tokio::test]
    async fn shared_connection_budget_protects_existing_peer_and_releases_on_drop() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let (tx, mut replies) = mpsc::channel(8);
        let a = TcpRelay::with_connection_budget(tx.clone(), slots.clone());
        let b = TcpRelay::with_connection_budget(tx, slots.clone());
        let mut syn = TcpV4Packet {
            src: Ipv4Addr::new(10, 0, 0, 2),
            dst: Ipv4Addr::LOCALHOST,
            src_port: 40000,
            dst_port: listener.local_addr().unwrap().port(),
            seq: 1,
            ack: 0,
            flags: TCP_SYN,
            window: 65535,
            payload: vec![],
        };
        a.handle_ip(&build_tcp_v4(&syn).unwrap()).await.unwrap();
        let (mut socket, _) = listener.accept().await.unwrap();
        assert_eq!(
            parse_tcp_v4(&replies.recv().await.unwrap()).unwrap().flags,
            TCP_SYN | TCP_ACK
        );
        syn.src_port += 1;
        b.handle_ip(&build_tcp_v4(&syn).unwrap()).await.unwrap();
        assert_eq!(
            parse_tcp_v4(&replies.recv().await.unwrap()).unwrap().flags,
            TCP_RST | TCP_ACK
        );
        assert_eq!(a.flow_count().await, 1);
        drop(a);
        tokio::time::timeout(Duration::from_secs(1), async {
            let mut buf = [0; 1];
            assert_eq!(socket.read(&mut buf).await.unwrap(), 0);
            while slots.available_permits() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("disconnect must release the actual socket and budget");
        b.handle_ip(&build_tcp_v4(&syn).unwrap()).await.unwrap();
        let (_socket, _) = listener.accept().await.unwrap();
        assert_eq!(
            parse_tcp_v4(&replies.recv().await.unwrap()).unwrap().flags,
            TCP_SYN | TCP_ACK
        );
    }

    #[derive(Default)]
    struct RecordingProtector {
        calls: Mutex<Vec<crate::NativeSocket>>,
        deny: bool,
    }

    impl crate::SocketProtector for RecordingProtector {
        fn protect(&self, fd: crate::NativeSocket) -> std::io::Result<()> {
            #[cfg(windows)]
            {
                use windows_sys::Win32::Networking::WinSock::{
                    SO_TYPE, SOCK_STREAM, SOL_SOCKET, getsockopt,
                };
                let mut ty = 0i32;
                let mut len = size_of::<i32>() as i32;
                assert_eq!(
                    unsafe {
                        getsockopt(fd as _, SOL_SOCKET, SO_TYPE, (&raw mut ty).cast(), &mut len)
                    },
                    0
                );
                assert_eq!(ty, SOCK_STREAM);
            }
            #[cfg(unix)]
            {
                // Duplicate the live socket to inspect it without taking ownership.
                let borrowed = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) };
                let socket = std::net::TcpStream::from(borrowed.try_clone_to_owned()?);
                assert_eq!(
                    socket.peer_addr().unwrap_err().kind(),
                    std::io::ErrorKind::NotConnected
                );
            }
            self.calls.lock().unwrap().push(fd);
            if self.deny {
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn protected_socket_echoes_after_one_pre_connect_callback() {
        let protector = Arc::new(RecordingProtector::default());
        timeout(
            Duration::from_secs(5),
            echo_localhost(Egress::Protected(protector.clone())),
        )
        .await
        .unwrap();
        let calls = protector.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        #[cfg(unix)]
        assert!(calls[0] >= 0);
    }

    #[tokio::test]
    async fn protection_denied_resets_syn_and_releases_permits() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let protector = Arc::new(RecordingProtector {
            deny: true,
            ..Default::default()
        });
        let flows = Arc::new(Semaphore::new(1));
        let sockets = Arc::new(Semaphore::new(1));
        let (tx, mut replies) = mpsc::channel(8);
        let stats = Arc::new(TcpPathCounters::default());
        let relay = TcpRelay::with_egress_and_limit(tx, Egress::Protected(protector.clone()), 1)
            .with_path_counters(stats.clone())
            .with_flow_budget(flows.clone())
            .with_shared_socket_budget(sockets.clone());
        let syn = build_tcp_v4(&TcpV4Packet {
            src: Ipv4Addr::new(10, 0, 0, 2),
            dst: Ipv4Addr::LOCALHOST,
            src_port: 40123,
            dst_port: listener.local_addr().unwrap().port(),
            seq: 42,
            ack: 0,
            flags: TCP_SYN,
            window: DEFAULT_WINDOW,
            payload: Vec::new(),
        })
        .unwrap();
        relay.try_handle(&syn).unwrap();
        let reply = timeout(Duration::from_secs(1), replies.recv())
            .await
            .unwrap()
            .unwrap();
        let rst = parse_tcp_v4(&reply).unwrap();
        assert_eq!((rst.flags, rst.ack), (TCP_RST | TCP_ACK, 43));
        assert_eq!(protector.calls.lock().unwrap().len(), 1);
        assert_eq!(stats.direct.open_errors.load(Ordering::Relaxed), 1);
        assert_eq!(stats.tunnel.open_errors.load(Ordering::Relaxed), 0);
        assert_eq!(relay.active_flows(), 0);
        assert_eq!(relay.local_budget.available_permits(), 1);
        assert_eq!(flows.available_permits(), 1);
        assert_eq!(sockets.available_permits(), 1);
        assert!(
            timeout(Duration::from_millis(25), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn syn_data_echo_localhost() {
        echo_localhost(Egress::System).await;
    }

    async fn echo_localhost(egress: Egress) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
        });

        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(8);
        let stats = Arc::new(TcpPathCounters::default());
        let relay = TcpRelay::with_egress(tx, egress).with_path_counters(stats.clone());

        let client_ip = Ipv4Addr::new(10, 0, 0, 2);
        let server_ip = Ipv4Addr::new(127, 0, 0, 1);
        let sport = 40_000u16;
        let dport = addr.port();

        let syn = TcpV4Packet {
            src: client_ip,
            dst: server_ip,
            src_port: sport,
            dst_port: dport,
            seq: 1000,
            ack: 0,
            flags: TCP_SYN,
            window: DEFAULT_WINDOW,
            payload: Vec::new(),
        };
        let syn_ip = build_tcp_v4(&syn).unwrap();
        relay.handle_ip(&syn_ip).await.unwrap();

        let syn_ack_ip = rx.recv().await.expect("SYN-ACK");
        let syn_ack = parse_tcp_v4(&syn_ack_ip).unwrap();
        assert_eq!(syn_ack.flags & (TCP_SYN | TCP_ACK), TCP_SYN | TCP_ACK);
        assert_eq!(syn_ack.ack, 1001);
        if std::env::var("DODO_TCP_WSCALE").is_err()
            && std::env::var("DODO_TCP_MSS").is_err()
            && std::env::var("DODO_TUN_MTU").is_err()
        {
            let opts = parse_tcp_options(&syn_ack_ip).unwrap();
            assert_eq!(opts.mss, Some(1340));
            // The client did not offer window scaling, so the handshake
            // must not negotiate it even though our receive buffer is larger.
            assert_eq!(opts.wscale, None);
        }

        let ack = TcpV4Packet {
            src: client_ip,
            dst: server_ip,
            src_port: sport,
            dst_port: dport,
            seq: 1001,
            ack: syn_ack.seq.wrapping_add(1),
            flags: TCP_ACK,
            window: DEFAULT_WINDOW,
            payload: Vec::new(),
        };
        relay.handle_ip(&build_tcp_v4(&ack).unwrap()).await.unwrap();

        let data = TcpV4Packet {
            src: client_ip,
            dst: server_ip,
            src_port: sport,
            dst_port: dport,
            seq: 1001,
            ack: syn_ack.seq.wrapping_add(1),
            flags: TCP_ACK | TCP_PSH,
            window: DEFAULT_WINDOW,
            payload: b"ping-tcp".to_vec(),
        };
        relay
            .handle_ip(&build_tcp_v4(&data).unwrap())
            .await
            .unwrap();

        // May get empty ACK first, then data echo
        let mut got_payload = None;
        for _ in 0..5 {
            let reply = timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("timeout")
                .expect("channel");
            let p = parse_tcp_v4(&reply).unwrap();
            if !p.payload.is_empty() {
                got_payload = Some(p.payload);
                break;
            }
        }
        assert_eq!(got_payload.as_deref(), Some(b"ping-tcp".as_slice()));
        assert_eq!(stats.direct.bytes_up.load(Ordering::Relaxed), 8);
        assert_eq!(stats.direct.bytes_down.load(Ordering::Relaxed), 8);
    }

    #[tokio::test]
    async fn retransmitted_segment_is_forwarded_once() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let remote = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut first = [0u8; 4];
            timeout(Duration::from_secs(2), sock.read_exact(&mut first))
                .await
                .expect("first payload timeout")
                .expect("first payload");
            let mut observed = first.to_vec();
            let mut extra = [0u8; 4];
            if let Ok(Ok(n)) = timeout(Duration::from_millis(100), sock.read(&mut extra)).await {
                observed.extend_from_slice(&extra[..n]);
            }
            observed
        });

        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(8);
        let relay = TcpRelay::new(tx);
        let client_ip = Ipv4Addr::new(10, 0, 0, 2);
        let server_ip = Ipv4Addr::new(127, 0, 0, 1);
        let sport = 40_003u16;

        let syn = TcpV4Packet {
            src: client_ip,
            dst: server_ip,
            src_port: sport,
            dst_port: addr.port(),
            seq: 1000,
            ack: 0,
            flags: TCP_SYN,
            window: DEFAULT_WINDOW,
            payload: Vec::new(),
        };
        relay.handle_ip(&build_tcp_v4(&syn).unwrap()).await.unwrap();
        let syn_ack = parse_tcp_v4(
            &timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("SYN-ACK timeout")
                .expect("SYN-ACK"),
        )
        .unwrap();

        let data = TcpV4Packet {
            src: client_ip,
            dst: server_ip,
            src_port: sport,
            dst_port: addr.port(),
            seq: 1001,
            ack: syn_ack.seq.wrapping_add(1),
            flags: TCP_ACK | TCP_PSH,
            window: DEFAULT_WINDOW,
            payload: b"PING".to_vec(),
        };
        let segment = build_tcp_v4(&data).unwrap();
        relay.handle_ip(&segment).await.unwrap();
        relay.handle_ip(&segment).await.unwrap();

        let observed = remote.await.unwrap();
        assert_eq!(observed, b"PING");
    }

    #[tokio::test]
    async fn partially_retransmitted_segment_only_forwards_new_suffix() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let remote = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut first = [0u8; 4];
            timeout(Duration::from_secs(2), sock.read_exact(&mut first))
                .await
                .expect("first payload timeout")
                .expect("first payload");
            let mut observed = first.to_vec();
            let mut extra = [0u8; 6];
            while observed.len() < first.len() + extra.len() {
                match timeout(Duration::from_millis(100), sock.read(&mut extra)).await {
                    Ok(Ok(0)) | Err(_) => break,
                    Ok(Ok(n)) => observed.extend_from_slice(&extra[..n]),
                    Ok(Err(e)) => panic!("remote read: {e}"),
                }
            }
            observed
        });

        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(8);
        let relay = TcpRelay::new(tx);
        let client_ip = Ipv4Addr::new(10, 0, 0, 2);
        let server_ip = Ipv4Addr::new(127, 0, 0, 1);
        let sport = 40_004u16;

        let syn = TcpV4Packet {
            src: client_ip,
            dst: server_ip,
            src_port: sport,
            dst_port: addr.port(),
            seq: 1000,
            ack: 0,
            flags: TCP_SYN,
            window: DEFAULT_WINDOW,
            payload: Vec::new(),
        };
        relay.handle_ip(&build_tcp_v4(&syn).unwrap()).await.unwrap();
        let syn_ack = parse_tcp_v4(
            &timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("SYN-ACK timeout")
                .expect("SYN-ACK"),
        )
        .unwrap();

        let segment = |seq, payload: &[u8]| {
            build_tcp_v4(&TcpV4Packet {
                src: client_ip,
                dst: server_ip,
                src_port: sport,
                dst_port: addr.port(),
                seq,
                ack: syn_ack.seq.wrapping_add(1),
                flags: TCP_ACK | TCP_PSH,
                window: DEFAULT_WINDOW,
                payload: payload.to_vec(),
            })
            .unwrap()
        };
        relay.handle_ip(&segment(1001, b"PING")).await.unwrap();
        relay.handle_ip(&segment(1003, b"NGPONG")).await.unwrap();

        let observed = remote.await.unwrap();
        assert_eq!(observed, b"PINGPONG");
    }

    #[tokio::test]
    async fn old_retransmission_does_not_regress_ack() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(sock);
        });

        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(8);
        let relay = TcpRelay::new(tx);
        let client_ip = Ipv4Addr::new(10, 0, 0, 2);
        let server_ip = Ipv4Addr::new(127, 0, 0, 1);
        let sport = 40_005u16;

        let syn = TcpV4Packet {
            src: client_ip,
            dst: server_ip,
            src_port: sport,
            dst_port: addr.port(),
            seq: 1000,
            ack: 0,
            flags: TCP_SYN,
            window: DEFAULT_WINDOW,
            payload: Vec::new(),
        };
        relay.handle_ip(&build_tcp_v4(&syn).unwrap()).await.unwrap();
        let syn_ack = parse_tcp_v4(
            &timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("SYN-ACK timeout")
                .expect("SYN-ACK"),
        )
        .unwrap();
        let segment = |seq, payload: &[u8]| {
            build_tcp_v4(&TcpV4Packet {
                src: client_ip,
                dst: server_ip,
                src_port: sport,
                dst_port: addr.port(),
                seq,
                ack: syn_ack.seq.wrapping_add(1),
                flags: TCP_ACK | TCP_PSH,
                window: DEFAULT_WINDOW,
                payload: payload.to_vec(),
            })
            .unwrap()
        };

        relay.handle_ip(&segment(1001, b"PING")).await.unwrap();
        let _ = timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("first ACK timeout")
            .expect("first ACK");
        relay.handle_ip(&segment(1005, b"PONG")).await.unwrap();
        let second_ack = parse_tcp_v4(
            &timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("second ACK timeout")
                .expect("second ACK"),
        )
        .unwrap();
        assert_eq!(second_ack.ack, 1009);

        relay.handle_ip(&segment(1001, b"PING")).await.unwrap();
        let retransmit_ack = parse_tcp_v4(
            &timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("retransmit ACK timeout")
                .expect("retransmit ACK"),
        )
        .unwrap();
        assert_eq!(retransmit_ack.ack, 1009);
    }

    #[tokio::test]
    async fn idle_timeout_clears_flow() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.unwrap();
            // Hold connection open until drop.
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(8);
        let relay = TcpRelay::with_limits(tx, 256, Duration::from_millis(50));

        let syn = TcpV4Packet {
            src: Ipv4Addr::new(10, 0, 0, 2),
            dst: Ipv4Addr::new(127, 0, 0, 1),
            src_port: 40_001,
            dst_port: addr.port(),
            seq: 1000,
            ack: 0,
            flags: TCP_SYN,
            window: DEFAULT_WINDOW,
            payload: Vec::new(),
        };
        relay.handle_ip(&build_tcp_v4(&syn).unwrap()).await.unwrap();
        let _ = rx.recv().await.expect("SYN-ACK");
        assert_eq!(relay.flow_count().await, 1);
        let key = FlowKey {
            src: syn.src,
            dst: syn.dst,
            sport: syn.src_port,
            dport: syn.dst_port,
        };
        assert!(relay.contains(&key));

        tokio::time::sleep(Duration::from_millis(80)).await;
        relay.sweep_idle().await;
        assert_eq!(relay.flow_count().await, 0);
        assert!(!relay.contains(&key));
        let rst = parse_tcp_v4(&rx.recv().await.expect("idle RST")).unwrap();
        assert_ne!(rst.flags & TCP_RST, 0);
        assert_ne!(rst.flags & TCP_ACK, 0);
    }

    #[tokio::test]
    async fn max_flows_rejects_with_rst() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let _ = sock;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                });
            }
        });

        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(16);
        let relay = TcpRelay::with_limits(tx, 1, Duration::from_secs(60));

        let mk_syn = |sport: u16| TcpV4Packet {
            src: Ipv4Addr::new(10, 0, 0, 2),
            dst: Ipv4Addr::new(127, 0, 0, 1),
            src_port: sport,
            dst_port: addr.port(),
            seq: 1000,
            ack: 0,
            flags: TCP_SYN,
            window: DEFAULT_WINDOW,
            payload: Vec::new(),
        };

        relay
            .handle_ip(&build_tcp_v4(&mk_syn(40_010)).unwrap())
            .await
            .unwrap();
        let first = parse_tcp_v4(&rx.recv().await.expect("first")).unwrap();
        assert_eq!(first.flags & (TCP_SYN | TCP_ACK), TCP_SYN | TCP_ACK);
        assert_eq!(relay.flow_count().await, 1);

        relay
            .handle_ip(&build_tcp_v4(&mk_syn(40_011)).unwrap())
            .await
            .unwrap();
        let second = parse_tcp_v4(&rx.recv().await.expect("RST")).unwrap();
        assert_ne!(second.flags & TCP_RST, 0);
        assert_eq!(relay.flow_count().await, 1);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn syn_bound_lo0_localhost() {
        let ifindex = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
        assert_ne!(ifindex, 0, "lo0 ifindex");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
        });

        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(8);
        let relay = TcpRelay::with_egress(tx, Egress::Bound { ifindex });

        let syn = TcpV4Packet {
            src: Ipv4Addr::new(10, 0, 0, 2),
            dst: Ipv4Addr::new(127, 0, 0, 1),
            src_port: 40_002,
            dst_port: addr.port(),
            seq: 1000,
            ack: 0,
            flags: TCP_SYN,
            window: DEFAULT_WINDOW,
            payload: Vec::new(),
        };
        relay.handle_ip(&build_tcp_v4(&syn).unwrap()).await.unwrap();
        let syn_ack = parse_tcp_v4(&rx.recv().await.expect("SYN-ACK")).unwrap();
        assert_eq!(syn_ack.flags & (TCP_SYN | TCP_ACK), TCP_SYN | TCP_ACK);
    }

    #[tokio::test]
    async fn bad_checksum_syn_is_rejected_before_flow_admission() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let relay = TcpRelay::new(tx);
        let mut bad_syn = build_tcp_v4(&TcpV4Packet {
            src: Ipv4Addr::new(10, 0, 0, 2),
            dst: Ipv4Addr::LOCALHOST,
            src_port: 41_111,
            dst_port: addr.port(),
            seq: 1,
            ack: 0,
            flags: TCP_SYN,
            window: DEFAULT_WINDOW,
            payload: Vec::new(),
        })
        .unwrap();
        bad_syn[36] ^= 0xff; // corrupt TCP checksum
        relay.try_handle(&bad_syn).unwrap();
        assert_eq!(relay.flow_count().await, 0);
        assert!(rx.try_recv().is_err());

        // Also corrupt IPv4 header checksum.
        let mut bad_ip = build_tcp_v4(&TcpV4Packet {
            src: Ipv4Addr::new(10, 0, 0, 2),
            dst: Ipv4Addr::LOCALHOST,
            src_port: 41_112,
            dst_port: addr.port(),
            seq: 1,
            ack: 0,
            flags: TCP_SYN,
            window: DEFAULT_WINDOW,
            payload: Vec::new(),
        })
        .unwrap();
        bad_ip[10] ^= 0x01;
        relay.try_handle(&bad_ip).unwrap();
        assert_eq!(relay.flow_count().await, 0);
        assert!(
            timeout(Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn server_egress_policy_blocks_ssrf_targets() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (tx, _rx) = mpsc::channel(8);
        let relay = TcpRelay::new(tx).with_egress_policy(EgressPolicy::server_public_only());
        for (dst, port) in [
            ("127.0.0.1", listener.local_addr().unwrap().port()),
            ("169.254.169.254", 80),
            ("10.0.0.1", 80),
            ("0.0.0.1", 80),
            ("1.1.1.1", 0),
        ] {
            let syn = build_tcp_v4(&TcpV4Packet {
                src: Ipv4Addr::new(10, 8, 0, 2),
                dst: dst.parse().unwrap(),
                src_port: 42_000,
                dst_port: port,
                seq: 1,
                ack: 0,
                flags: TCP_SYN,
                window: DEFAULT_WINDOW,
                payload: Vec::new(),
            })
            .unwrap();
            relay.try_handle(&syn).unwrap();
        }
        assert_eq!(relay.flow_count().await, 0);
    }
}
