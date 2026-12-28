//! DIRECT IPv4 UDP: endpoint-independent mapping, endpoint-restricted filtering.
//!
//! The TUN dispatcher owns this table and serializes admission. Each original
//! source endpoint gets one physical-interface-bound socket across destinations.
//! Each endpoint actor has bounded ingress and never owns the TUN or table;
//! dropping the pump cancels both its socket sender and receiver.

use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::ops::Deref;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dodo_core::ipv4_udp::{UdpV4Packet, build_udp_v4};
use tokio::net::UdpSocket;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::Instant;
use tracing::debug;

const MAX_ENDPOINTS: usize = 1024;
const MAX_PEERS: usize = 256;
const SEND_PACKETS: usize = 16;
const SEND_BYTES: usize = 64 * 1024;
const IDLE: Duration = Duration::from_secs(120);
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(8);

struct Activity {
    last: Instant,
    peers: HashMap<SocketAddrV4, Instant>,
    closed: bool,
}

struct Endpoint {
    // The permit belongs to the socket, including actor cancellation/draining.
    // Removing the table entry cannot make a still-open socket unaccounted for.
    _socket: Arc<BoundSocket>,
    activity: Arc<Mutex<Activity>>,
    receiver: AbortHandle,
    send: mpsc::Sender<Datagram>,
    send_bytes: Arc<Semaphore>,
    send_slots: Arc<Semaphore>,
}

struct BoundSocket {
    socket: UdpSocket,
    _local: OwnedSemaphorePermit,
    _shared: Option<OwnedSemaphorePermit>,
}

impl Deref for BoundSocket {
    type Target = UdpSocket;

    fn deref(&self) -> &Self::Target {
        &self.socket
    }
}

struct Datagram {
    remote: SocketAddrV4,
    payload: Vec<u8>,
    // Remains charged while the actor is blocked in send_to, too.
    _bytes: OwnedSemaphorePermit,
    _packet: OwnedSemaphorePermit,
}

struct CloseActivity(Arc<Mutex<Activity>>);

impl Drop for CloseActivity {
    fn drop(&mut self) {
        self.0.lock().expect("DIRECT UDP activity").closed = true;
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.activity.lock().expect("DIRECT UDP activity").closed = true;
        self.receiver.abort();
    }
}

#[derive(Debug, Default, serde::Serialize)]
pub struct DirectUdpCounters {
    pub sockets_opened: AtomicU64,
    pub admission_errors: AtomicU64,
    pub send_errors: AtomicU64,
    pub receive_errors: AtomicU64,
    pub reply_drops: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
}

pub struct DirectUdp {
    counters: Arc<DirectUdpCounters>,
    protector: Option<Arc<dyn dodo_core::SocketProtector>>,
    ifindex: u32,
    endpoints: HashMap<SocketAddrV4, Endpoint>,
    receivers: JoinSet<()>,
    replies: mpsc::Sender<Vec<u8>>,
    max_endpoints: usize,
    max_peers: usize,
    idle: Duration,
    local_budget: Arc<Semaphore>,
    socket_budget: Option<Arc<Semaphore>>,
}

impl DirectUdp {
    pub fn new(ifindex: u32, replies: mpsc::Sender<Vec<u8>>) -> Self {
        Self {
            ifindex,
            counters: Default::default(),
            protector: None,
            endpoints: HashMap::new(),
            receivers: JoinSet::new(),
            replies,
            max_endpoints: MAX_ENDPOINTS,
            max_peers: MAX_PEERS,
            idle: IDLE,
            local_budget: Arc::new(Semaphore::new(MAX_ENDPOINTS)),
            socket_budget: None,
        }
    }

    pub fn protected(
        protector: Arc<dyn dodo_core::SocketProtector>,
        replies: mpsc::Sender<Vec<u8>>,
    ) -> Self {
        Self {
            protector: Some(protector),
            ..Self::new(0, replies)
        }
    }
    pub(crate) fn with_counters(mut self, counters: Arc<DirectUdpCounters>) -> Self {
        self.counters = counters;
        self
    }
    pub fn with_shared_socket_budget(mut self, budget: Arc<Semaphore>) -> Self {
        self.socket_budget = Some(budget);
        self
    }

    /// Admission only. Socket readiness never holds up the shared TUN reader.
    /// UDP overload drops this datagram, preserving existing endpoint mappings.
    pub fn try_send(&mut self, packet: &UdpV4Packet) -> io::Result<()> {
        self.try_send_view(&packet.as_view())
    }

    pub fn try_send_view(&mut self, packet: &dodo_core::UdpView<'_>) -> io::Result<()> {
        let result = self.admit(packet);
        if result.is_err() {
            self.counters
                .admission_errors
                .fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    fn admit(&mut self, packet: &dodo_core::UdpView<'_>) -> io::Result<()> {
        let source = SocketAddrV4::new(packet.src, packet.src_port);
        let remote = SocketAddrV4::new(packet.dst, packet.dst_port);
        // Reclaim idle/failed entries on admission too, without evicting live ones.
        let stale = self.endpoints.get(&source).is_some_and(|endpoint| {
            let activity = endpoint.activity.lock().expect("DIRECT UDP activity");
            activity.closed || activity.last.elapsed() >= self.idle
        });
        if stale {
            self.endpoints.remove(&source);
        }
        if !self.endpoints.contains_key(&source) {
            self.sweep();
            if self.endpoints.len() >= self.max_endpoints {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "DIRECT UDP endpoint cap",
                ));
            }
            let local =
                self.local_budget.clone().try_acquire_owned().map_err(|_| {
                    io::Error::new(io::ErrorKind::WouldBlock, "DIRECT UDP socket cap")
                })?;
            let shared = self
                .socket_budget
                .as_ref()
                .map(|budget| {
                    budget.clone().try_acquire_owned().map_err(|_| {
                        io::Error::new(io::ErrorKind::WouldBlock, "DIRECT shared socket cap")
                    })
                })
                .transpose()?;
            // Never fall back to an unbound socket: split-default would recapture it.
            let socket = Arc::new(BoundSocket {
                socket: if let Some(p) = &self.protector {
                    use dodo_core::AsNativeSocket;
                    let raw = std::net::UdpSocket::bind(
                        crate::direct_bind::udp_source("0.0.0.0:0", true).as_ref(),
                    )?;
                    p.protect(raw.as_native_socket())?;
                    raw.set_nonblocking(true)?;
                    tokio::net::UdpSocket::from_std(raw)?
                } else {
                    crate::direct_bind::bound_udp_socket(self.ifindex)?
                },
                _local: local,
                _shared: shared,
            });
            let activity = Arc::new(Mutex::new(Activity {
                last: Instant::now(),
                peers: HashMap::new(),
                closed: false,
            }));
            let (send, mut pending) = mpsc::channel::<Datagram>(SEND_PACKETS);
            let send_bytes = Arc::new(Semaphore::new(SEND_BYTES));
            let send_slots = Arc::new(Semaphore::new(SEND_PACKETS));
            let sender_socket = socket.clone();
            let receiver_socket = socket.clone();
            let receiver_activity = activity.clone();
            let replies = self.replies.clone();
            let idle = self.idle;
            self.counters.sockets_opened.fetch_add(1, Ordering::Relaxed);
            let counters = self.counters.clone();
            let closed = CloseActivity(activity.clone());
            let receiver = self.receivers.spawn(async move {
                let _closed = closed;
                let sent = counters.clone();
                let sender = async move {
                    while let Some(datagram) = pending.recv().await {
                        let n = sender_socket
                            .send_to(&datagram.payload, datagram.remote)
                            .await?;
                        sent.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    Ok::<(), io::Error>(())
                };
                let receiver = receive(receiver_socket, source, receiver_activity, replies, idle, &counters);
                // Socket send backpressure is isolated to this endpoint; the
                // receive direction can still make progress while it waits.
                tokio::select! {
                    result = sender => {
                        if let Err(error) = result { counters.send_errors.fetch_add(1, Ordering::Relaxed); debug!(%error, "DIRECT UDP sender stopped"); }
                    }
                    _ = receiver => {}
                }
            });
            self.endpoints.insert(
                source,
                Endpoint {
                    _socket: socket,
                    activity,
                    receiver,
                    send,
                    send_bytes,
                    send_slots,
                },
            );
        }
        let endpoint = self
            .endpoints
            .get(&source)
            .expect("admitted DIRECT UDP endpoint");
        let bytes = endpoint
            .send_bytes
            .clone()
            .try_acquire_many_owned(packet.payload.len().max(1) as u32)
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "DIRECT UDP send byte cap"))?;
        let packet_slot = endpoint
            .send_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "DIRECT UDP send packet cap"))?;
        // Reserve the packet slot before publishing a new peer or refreshing
        // activity. A dropped datagram must not allow unsolicited responses.
        let slot = endpoint.send.try_reserve().map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => {
                io::Error::new(io::ErrorKind::WouldBlock, "DIRECT UDP send queue full")
            }
            mpsc::error::TrySendError::Closed(_) => {
                io::Error::new(io::ErrorKind::BrokenPipe, "DIRECT UDP endpoint stopped")
            }
        })?;
        {
            let now = Instant::now();
            let mut activity = endpoint.activity.lock().expect("DIRECT UDP activity");
            activity
                .peers
                .retain(|_, last| now.duration_since(*last) < self.idle);
            if !activity.peers.contains_key(&remote) && activity.peers.len() >= self.max_peers {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "DIRECT UDP peer cap",
                ));
            }
            // Publish before sending so an immediate response can be attributed.
            activity.peers.insert(remote, now);
            activity.last = now;
        }
        slot.send(Datagram {
            remote,
            payload: packet.payload.to_vec(),
            _bytes: bytes,
            _packet: packet_slot,
        });
        Ok(())
    }

    pub fn sweep(&mut self) {
        let now = Instant::now();
        self.endpoints.retain(|_, endpoint| {
            let activity = endpoint.activity.lock().expect("DIRECT UDP activity");
            !activity.closed && now.duration_since(activity.last) < self.idle
        });
        while self.receivers.try_join_next().is_some() {}
    }
}

async fn receive(
    socket: Arc<BoundSocket>,
    source: SocketAddrV4,
    activity: Arc<Mutex<Activity>>,
    replies: mpsc::Sender<Vec<u8>>,
    idle: Duration,
    counters: &DirectUdpCounters,
) {
    let mut buf = vec![0; 65535];
    loop {
        let (n, from) = match socket.recv_from(&mut buf).await {
            Ok(result) => result,
            Err(error) => {
                counters.receive_errors.fetch_add(1, Ordering::Relaxed);
                debug!(%error, "DIRECT UDP receiver stopped");
                activity.lock().expect("DIRECT UDP activity").closed = true;
                return;
            }
        };
        let SocketAddr::V4(from) = from else { continue };
        {
            let now = Instant::now();
            let mut activity = activity.lock().expect("DIRECT UDP activity");
            if activity.closed {
                return;
            }
            let Some(last) = activity.peers.get_mut(&from) else {
                continue;
            };
            if now.duration_since(*last) >= idle {
                continue;
            }
            *last = now;
            activity.last = now;
        }
        let packet = UdpV4Packet {
            src: *from.ip(),
            src_port: from.port(),
            dst: *source.ip(),
            dst_port: source.port(),
            payload: buf[..n].to_vec(),
        };
        if let Ok(bytes) = build_udp_v4(&packet) {
            // A full TUN reply queue drops UDP instead of retaining unbounded work.
            match replies.try_send(bytes) {
                Ok(()) => {
                    counters.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    counters.reply_drops.fetch_add(1, Ordering::Relaxed);
                    debug!("DIRECT UDP reply queue full");
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    activity.lock().expect("DIRECT UDP activity").closed = true;
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use dodo_core::ipv4_udp::parse_udp_v4;
    use std::net::Ipv4Addr;
    use tokio::time::timeout;

    pub(crate) fn loopback_index() -> u32 {
        crate::direct_bind::ifindex_of(if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        })
        .unwrap()
    }

    fn relay() -> (DirectUdp, mpsc::Receiver<Vec<u8>>) {
        let (tx, rx) = mpsc::channel(8);
        (DirectUdp::new(loopback_index(), tx), rx)
    }

    fn request(port: u16, remote: &UdpSocket) -> UdpV4Packet {
        UdpV4Packet {
            src: Ipv4Addr::new(10, 8, 0, 2),
            src_port: port,
            dst: Ipv4Addr::LOCALHOST,
            dst_port: remote.local_addr().unwrap().port(),
            payload: b"probe".to_vec(),
        }
    }

    async fn recv(remote: &UdpSocket) -> SocketAddr {
        let mut buf = [0; 64];
        let (n, from) = timeout(Duration::from_secs(2), remote.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"probe");
        from
    }

    async fn reply(rx: &mut mpsc::Receiver<Vec<u8>>) -> UdpV4Packet {
        let bytes = timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        parse_udp_v4(&bytes).unwrap()
    }

    async fn advance(seconds: u64) {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(seconds)).await;
        tokio::time::resume();
    }

    #[tokio::test]
    async fn send_admission_has_packet_and_byte_caps_without_evicting_endpoint() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let outsider = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (mut relay, _rx) = relay();
        // The current-thread test fills ingress before its actor can run.
        for _ in 0..SEND_PACKETS {
            relay.try_send(&request(40001, &remote)).unwrap();
        }
        let rejected = request(40001, &outsider);
        assert_eq!(
            relay.try_send(&rejected).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(relay.endpoints.len(), 1);
        assert_eq!(relay.receivers.len(), 1);
        let endpoint = relay.endpoints.values().next().unwrap();
        assert_eq!(endpoint.send_slots.available_permits(), 0);
        assert_eq!(endpoint.activity.lock().unwrap().peers.len(), 1);
        assert!(
            !endpoint
                .activity
                .lock()
                .unwrap()
                .peers
                .contains_key(&SocketAddrV4::new(
                    Ipv4Addr::LOCALHOST,
                    outsider.local_addr().unwrap().port(),
                ))
        );
        let mut mapped = None;
        for _ in 0..SEND_PACKETS {
            let from = recv(&remote).await;
            assert_eq!(*mapped.get_or_insert(from), from);
        }
        // Existing mappings continue after overload; no actor per packet exists.
        relay.try_send(&request(40001, &remote)).unwrap();
        assert_eq!(Some(recv(&remote).await), mapped);
        // Check the independent byte ceiling before scheduling the actor; this
        // does not depend on the platform's maximum outbound UDP datagram size.
        let mut large = request(40001, &remote);
        large.payload = vec![9; 60_000];
        relay.try_send(&large).unwrap();
        large.payload.resize(6_000, 9);
        assert_eq!(
            relay.try_send(&large).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            relay
                .endpoints
                .values()
                .next()
                .unwrap()
                .send_bytes
                .available_permits(),
            SEND_BYTES - 60_000
        );
    }

    #[tokio::test]
    async fn shared_socket_permit_survives_map_removal_until_actor_releases_socket() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let slots = Arc::new(Semaphore::new(1));
        let (tx, _rx) = mpsc::channel(1);
        let mut relay =
            DirectUdp::new(loopback_index(), tx.clone()).with_shared_socket_budget(slots.clone());
        relay.try_send(&request(40001, &remote)).unwrap();
        let mapped = recv(&remote).await;
        let endpoint = relay.endpoints.values().next().unwrap();
        let weak = Arc::downgrade(&endpoint._socket);
        let send_bytes = endpoint.send_bytes.clone();
        let send_slots = endpoint.send_slots.clone();
        let local = relay.local_budget.clone();
        // Queue work and cancel it before yielding. The old actor still holds
        // its socket even though the table is empty and the next pump exists.
        for _ in 0..SEND_PACKETS {
            relay.try_send(&request(40001, &remote)).unwrap();
        }
        assert_eq!(send_slots.available_permits(), 0);
        relay.endpoints.clear();
        assert!(weak.upgrade().is_some());
        assert_eq!(slots.available_permits(), 0);
        assert_eq!(local.available_permits(), MAX_ENDPOINTS - 1);
        let mut replacement =
            DirectUdp::new(loopback_index(), tx).with_shared_socket_budget(slots.clone());
        assert_eq!(
            replacement
                .try_send(&request(40002, &remote))
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(replacement.endpoints.is_empty());
        assert!(replacement.receivers.is_empty());
        relay.receivers.shutdown().await;
        assert!(weak.upgrade().is_none());
        assert_eq!(slots.available_permits(), 1);
        assert_eq!(local.available_permits(), MAX_ENDPOINTS);
        assert_eq!(send_slots.available_permits(), SEND_PACKETS);
        assert_eq!(send_bytes.available_permits(), SEND_BYTES);
        // The actual FD is gone as well as its table entry and accounting.
        drop(std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, mapped.port())).unwrap());
        replacement.try_send(&request(40002, &remote)).unwrap();
        recv(&remote).await;
        drop(replacement);
        timeout(Duration::from_secs(2), async {
            while slots.available_permits() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cancelled UDP actor retained a shared socket permit");
    }

    #[tokio::test]
    async fn stun_and_peer_share_endpoint_and_filter_uncontacted_sender() {
        let stun = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let outsider = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (mut relay, mut rx) = relay();
        relay.try_send(&request(40001, &stun)).unwrap();
        let mapped = recv(&stun).await;
        // Reply immediately, before another send can populate any state.
        stun.send_to(b"stun", mapped).await.unwrap();
        assert_eq!(reply(&mut rx).await.payload, b"stun");
        relay.try_send(&request(40001, &peer)).unwrap();
        assert_eq!(recv(&peer).await, mapped);
        outsider.send_to(b"unsolicited", mapped).await.unwrap();
        assert!(timeout(Duration::from_millis(50), rx.recv()).await.is_err());
        for remote in [&peer, &stun] {
            remote.send_to(b"accepted", mapped).await.unwrap();
            let packet = reply(&mut rx).await;
            assert_eq!(packet.src_port, remote.local_addr().unwrap().port());
            assert_eq!(packet.dst_port, 40001);
            assert_eq!(packet.payload, b"accepted");
        }
        assert_eq!(relay.counters.bytes_up.load(Ordering::Relaxed), 10);
        assert_eq!(relay.counters.bytes_down.load(Ordering::Relaxed), 20);
    }

    #[tokio::test]
    async fn endpoint_and_peer_caps_preserve_existing_mappings() {
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (mut relay, mut rx) = relay();
        relay.max_endpoints = 1;
        relay.max_peers = 1;
        relay.try_send(&request(40001, &first)).unwrap();
        let mapped = recv(&first).await;
        assert_eq!(
            relay.try_send(&request(40002, &first)).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            relay.try_send(&request(40001, &second)).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        relay.try_send(&request(40001, &first)).unwrap();
        assert_eq!(recv(&first).await, mapped);
        first.send_to(b"live", mapped).await.unwrap();
        assert_eq!(reply(&mut rx).await.dst_port, 40001);
        assert_eq!(relay.endpoints.len(), 1);
    }

    #[tokio::test]
    async fn incoming_activity_extends_idle_then_sweep_closes_socket() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (mut relay, mut rx) = relay();
        relay.try_send(&request(40001, &remote)).unwrap();
        let mapped = recv(&remote).await;
        let weak = Arc::downgrade(&relay.endpoints.values().next().unwrap()._socket);
        advance(90).await;
        remote.send_to(b"keepalive", mapped).await.unwrap();
        reply(&mut rx).await;
        advance(90).await;
        relay.sweep();
        assert_eq!(
            relay.endpoints.len(),
            1,
            "incoming traffic must refresh idleness"
        );
        advance(31).await;
        relay.sweep();
        assert!(relay.endpoints.is_empty());
        relay.receivers.shutdown().await;
        assert!(weak.upgrade().is_none());
        relay.try_send(&request(40002, &remote)).unwrap();
        recv(&remote).await;
    }

    #[tokio::test]
    async fn expired_peer_is_filtered_even_when_another_peer_keeps_socket_alive() {
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (mut relay, mut rx) = relay();
        relay.max_peers = 2;
        relay.try_send(&request(40001, &first)).unwrap();
        let mapped = recv(&first).await;
        advance(90).await;
        relay.try_send(&request(40001, &second)).unwrap();
        assert_eq!(recv(&second).await, mapped);
        advance(31).await;
        first.send_to(b"expired", mapped).await.unwrap();
        assert!(timeout(Duration::from_millis(50), rx.recv()).await.is_err());
        second.send_to(b"live", mapped).await.unwrap();
        assert_eq!(reply(&mut rx).await.payload, b"live");
        relay.max_peers = 1;
        relay.try_send(&request(40001, &second)).unwrap();
        assert_eq!(recv(&second).await, mapped);
        assert_eq!(
            relay
                .endpoints
                .values()
                .next()
                .unwrap()
                .activity
                .lock()
                .unwrap()
                .peers
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn drop_cancels_receivers_even_with_full_reply_queue() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        let mut relay = DirectUdp::new(loopback_index(), tx);
        relay.try_send(&request(40001, &remote)).unwrap();
        let mapped = recv(&remote).await;
        let weak = Arc::downgrade(&relay.endpoints.values().next().unwrap()._socket);
        remote.send_to(b"first", mapped).await.unwrap();
        remote.send_to(b"overflow", mapped).await.unwrap();
        timeout(Duration::from_secs(2), async {
            while rx.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        drop(relay);
        timeout(Duration::from_secs(2), async {
            while weak.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("DIRECT UDP socket survived relay drop");
        assert_eq!(reply(&mut rx).await.payload, b"first");
        assert!(rx.recv().await.is_none());
        // A replacement pump gets a fresh table and bound socket.
        let (mut replacement, _) = self::relay();
        replacement.try_send(&request(40001, &remote)).unwrap();
        recv(&remote).await;
    }

    #[tokio::test]
    async fn invalid_interface_never_falls_back_to_unbound_egress() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, _) = mpsc::channel(1);
        let slots = Arc::new(Semaphore::new(1));
        let mut relay = DirectUdp::new(0, tx).with_shared_socket_budget(slots.clone());
        assert!(relay.try_send(&request(40001, &remote)).is_err());
        assert_eq!(relay.counters.admission_errors.load(Ordering::Relaxed), 1);
        assert!(relay.endpoints.is_empty());
        assert!(relay.receivers.is_empty());
        assert_eq!(slots.available_permits(), 1);
        assert_eq!(relay.local_budget.available_permits(), MAX_ENDPOINTS);
        assert!(
            timeout(Duration::from_millis(50), recv(&remote))
                .await
                .is_err()
        );
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn every_endpoint_socket_has_ip_bound_if() {
        use dodo_core::AsNativeSocket;
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (mut relay, _) = relay();
        for port in [40001, 40002] {
            relay.try_send(&request(port, &remote)).unwrap();
        }
        for endpoint in relay.endpoints.values() {
            let mut actual: u32 = 0;
            let mut len = std::mem::size_of_val(&actual) as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    endpoint._socket.as_native_socket(),
                    libc::IPPROTO_IP,
                    25,
                    (&mut actual as *mut u32).cast(),
                    &mut len,
                )
            };
            assert_eq!(rc, 0);
            assert_eq!(actual, loopback_index());
        }
    }
}
