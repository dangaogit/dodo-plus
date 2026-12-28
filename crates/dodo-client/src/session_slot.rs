//! Transport lifetime is independent of the TUN reader and DIRECT relays.
use dodo_core::lru::LruMap;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::flow_mux::FlowMux;
use crate::packet_queue::PacketSender;

const MAX_FAKE_UDP_ENTRIES: usize = 4096;
const FAKE_DNS_TTL: Duration = Duration::from_secs(60);
const FLOW_IDLE: Duration = Duration::from_secs(120);

pub fn is_fake_ip(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 198 && (b & 0xfe) == 18
}

/// Always expressed in the outgoing direction, after TUN source normalization.
/// Echo requests use the identifier in place of a UDP source port.
#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq)]
pub(crate) struct DatagramFlow {
    pub local: Ipv4Addr,
    pub remote: Ipv4Addr,
    pub local_port: u16,
    pub remote_port: u16,
    pub protocol: u8,
}

/// A DNS answer selects an address for a *new* flow. Existing flows keep
/// their endpoint across a DNS refresh, including replies still in flight.
#[derive(Default)]
pub struct FakeUdpMap {
    inner: Mutex<FakeUdpInner>,
}

struct FakeUdpInner {
    answers: LruMap<Ipv4Addr, (Ipv4Addr, Instant)>,
    outgoing: LruMap<DatagramFlow, (DatagramFlow, Instant)>,
    incoming: HashMap<DatagramFlow, DatagramFlow>,
    next_port: u16,
    full_until: Option<Instant>,
}

impl Default for FakeUdpInner {
    fn default() -> Self {
        Self {
            answers: LruMap::new(MAX_FAKE_UDP_ENTRIES),
            outgoing: LruMap::new(MAX_FAKE_UDP_ENTRIES),
            incoming: HashMap::new(),
            next_port: 49152,
            full_until: None,
        }
    }
}

impl FakeUdpInner {
    fn answer(&mut self, fake: Ipv4Addr) -> Option<Ipv4Addr> {
        let &(real, at) = self.answers.get(&fake)?;
        (at.elapsed() < FAKE_DNS_TTL).then_some(real)
    }

    fn active(&mut self, flow: DatagramFlow) -> Option<DatagramFlow> {
        let (wire, seen) = self.outgoing.get_mut(&flow)?;
        if seen.elapsed() < FLOW_IDLE {
            *seen = Instant::now();
            return Some(*wire);
        }
        self.incoming.remove(wire);
        self.outgoing.remove(&flow);
        None
    }
}

impl FakeUdpMap {
    pub fn insert(&self, fake: Ipv4Addr, real: Ipv4Addr) {
        if is_fake_ip(fake) && !is_fake_ip(real) {
            self.inner
                .lock()
                .unwrap()
                .answers
                .insert(fake, (real, Instant::now()));
        }
    }

    pub fn lookup_real(&self, fake: Ipv4Addr) -> Option<Ipv4Addr> {
        self.inner.lock().unwrap().answer(fake)
    }

    /// Track numeric destinations too. A single UDP socket can contact
    /// multiple names and the numeric address of the same CDN endpoint.
    pub(crate) fn outbound(&self, flow: DatagramFlow) -> Option<DatagramFlow> {
        let mut m = self.inner.lock().unwrap();
        if let Some(wire) = m.active(flow) {
            return Some(wire);
        }
        let mut wire = flow;
        if is_fake_ip(flow.remote) {
            wire.remote = m.answer(flow.remote)?;
        }
        // Never let a new mapping steal an active reply tuple. Bound scans
        // under pressure if every slot is in use.
        if m.outgoing.len() == MAX_FAKE_UDP_ENTRIES {
            let now = Instant::now();
            if m.full_until.is_some_and(|deadline| deadline > now) {
                return None;
            }
            let Some((_, (expired, _))) = m
                .outgoing
                .pop_where(|_, (_, seen)| now.duration_since(*seen) >= FLOW_IDLE)
            else {
                m.full_until = Some(now + Duration::from_secs(1));
                return None;
            };
            m.incoming.remove(&expired);
        }
        // Preserve the source port except when the wire tuple would alias
        // another flow. The ephemeral range is larger than the whole table.
        while m.incoming.contains_key(&wire) {
            wire.local_port = m.next_port;
            m.next_port = m.next_port.checked_add(1).unwrap_or(49152);
        }
        m.outgoing.insert(flow, (wire, Instant::now()));
        m.incoming.insert(wire, flow);
        Some(wire)
    }

    pub(crate) fn inbound(&self, wire: DatagramFlow) -> Option<DatagramFlow> {
        let mut m = self.inner.lock().unwrap();
        let flow = *m.incoming.get(&wire)?;
        m.active(flow)?;
        Some(flow)
    }

    pub fn clear(&self) {
        *self.inner.lock().unwrap() = FakeUdpInner::default();
    }
}

pub struct ActiveSession {
    pub conn: Option<dodo_transport::Connection>,
    pub tcp_connect: bool,
    pub connect_host: bool,
    pub udp_datagram: bool,
    pub(crate) traffic: crate::tun_pump::TrafficCounters,
    pub main_tx: PacketSender,
    pub mux: Option<Arc<FlowMux>>,
    pub data_tx: Option<PacketSender>,
    pub fake_zone: Option<Arc<dodo_dns_stub::Zone>>,
    pub fake_udp: Option<Arc<FakeUdpMap>>,
    additional_data_senders: Vec<PacketSender>,
    shared_udp: bool,
    worker: Mutex<Option<JoinHandle<()>>>,
    cancelled: watch::Sender<bool>,
}

impl ActiveSession {
    pub fn new(
        main_tx: PacketSender,
        mux: Option<Arc<FlowMux>>,
        data_tx: Option<PacketSender>,
        worker: Option<JoinHandle<()>>,
        conn: Option<dodo_transport::Connection>,
    ) -> Self {
        Self {
            conn,
            tcp_connect: false,
            connect_host: false,
            udp_datagram: false,
            traffic: Default::default(),
            main_tx,
            mux,
            data_tx,
            fake_zone: None,
            fake_udp: None,
            additional_data_senders: Vec::new(),
            shared_udp: false,
            worker: Mutex::new(worker),
            cancelled: watch::channel(false).0,
        }
    }
    pub fn with_udp_datagram(mut self, enabled: bool) -> Self {
        self.udp_datagram = enabled;
        self
    }
    pub fn with_tcp_connect(mut self, enabled: bool) -> Self {
        self.tcp_connect = enabled;
        self
    }
    pub fn with_connect_host(mut self, enabled: bool) -> Self {
        self.connect_host = enabled;
        self
    }
    pub fn with_fake_zone(mut self, zone: Option<Arc<dodo_dns_stub::Zone>>) -> Self {
        self.fake_zone = zone;
        self
    }
    pub fn with_fake_udp(mut self, fake_udp: Option<Arc<FakeUdpMap>>) -> Self {
        self.fake_udp = fake_udp;
        self
    }
    pub fn with_traffic(mut self, traffic: crate::tun_pump::TrafficCounters) -> Self {
        self.traffic = traffic;
        self
    }
    pub(crate) fn with_data_senders(mut self, senders: Vec<PacketSender>) -> Self {
        let mut senders = senders.into_iter();
        self.data_tx = senders.next();
        self.additional_data_senders = senders.collect();
        self
    }
    pub(crate) fn with_shared_udp(mut self, enabled: bool) -> Self {
        self.shared_udp = enabled;
        self
    }
    pub(crate) fn packet_sender(&self, packet: &[u8]) -> &PacketSender {
        let Some(first) = &self.data_tx else {
            return &self.main_tx;
        };
        let endpoint = match dodo_core::view_udp_v4(packet) {
            Ok(udp) if udp.dst_port == 53 => return &self.main_tx,
            // Keep an internal UDP endpoint on the same NAT across destinations.
            // Slot indices are stable even when a physical connection is repaired.
            Ok(udp) => udp.src.to_bits().wrapping_add(u32::from(udp.src_port)),
            Err(_) if self.shared_udp => return &self.main_tx,
            Err(_) => 0,
        };
        match endpoint as usize % (1 + self.additional_data_senders.len()) {
            0 => first,
            slot => &self.additional_data_senders[slot - 1],
        }
    }
    fn stop(&self) {
        self.cancelled.send_replace(true);
        if let Some(worker) = self.worker.lock().expect("session worker").take() {
            worker.abort();
        }
    }
}

impl Drop for ActiveSession {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Clone)]
pub struct SessionSlot {
    tx: watch::Sender<Option<Arc<ActiveSession>>>,
}

impl Default for SessionSlot {
    fn default() -> Self {
        Self {
            tx: watch::channel(None).0,
        }
    }
}

impl SessionSlot {
    pub fn same_capture(&self, other: &Self) -> bool {
        self.tx.same_channel(&other.tx)
    }
    pub fn snapshot(&self) -> Option<Arc<ActiveSession>> {
        self.tx.borrow().clone()
    }
    pub fn install(&self, session: ActiveSession) {
        if let Some(old) = self.tx.send_replace(Some(Arc::new(session))) {
            old.stop();
        }
    }
    pub fn clear(&self) {
        if let Some(old) = self.tx.send_replace(None) {
            old.stop();
        }
    }
}

/// Cancelling the pump must stop transport tasks even when a control handle survives.
pub(crate) struct StopOnDrop(pub SessionSlot, pub watch::Sender<bool>);
impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.clear();
        self.1.send_replace(true);
    }
}

fn resolve_connect_kind(
    session: &ActiveSession,
    destination: std::net::SocketAddrV4,
) -> std::io::Result<dodo_transport::StreamKind> {
    let ip = *destination.ip();
    // DNS identity is only a hint for routing a real address. Shared IPs
    // cannot establish which host an application intended to dial.
    if !is_fake_ip(ip) {
        return Ok(dodo_transport::StreamKind::Connect(destination));
    }
    let target = session
        .fake_zone
        .as_ref()
        .filter(|_| session.connect_host)
        .and_then(|zone| zone.reverse_lookup_fake_ip(ip))
        .and_then(|host| dodo_transport::ConnectHost::new(host, destination.port()).ok())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "unresolved fake-ip destination",
            )
        })?;
    Ok(dodo_transport::StreamKind::ConnectHost(target))
}

impl dodo_core::tcp_relay::TunnelOpener for SessionSlot {
    fn connect(
        &self,
        destination: std::net::SocketAddrV4,
    ) -> dodo_core::tcp_relay::ConnectFuture<'_> {
        Box::pin(async move {
            let session = self.snapshot().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotConnected, "tunnel holding")
            })?;
            let conn = session
                .conn
                .as_ref()
                .ok_or(std::io::ErrorKind::NotConnected)?;
            let kind = resolve_connect_kind(&session, destination)?;
            let mut cancelled = session.cancelled.subscribe();
            if *cancelled.borrow() {
                return Err(std::io::ErrorKind::ConnectionReset.into());
            }
            let (send, recv) = tokio::select! {
                _ = cancelled.changed() => return Err(std::io::ErrorKind::ConnectionReset.into()),
                opened = conn.open_stream(kind) => opened.map_err(|e| std::io::Error::other(e.to_string()))?,
            };
            let (reader, writer) =
                crate::connect_io::halves_counted(send, recv, cancelled, session.traffic.clone());
            Ok(dodo_core::tcp_relay::EgressStream::new(
                reader, writer, None,
            ))
        })
    }

    fn connect_pipelined(
        &self,
        destination: std::net::SocketAddrV4,
    ) -> Option<dodo_core::tcp_relay::ConnectFuture<'_>> {
        let session = self.snapshot()?;
        if !session.connect_host {
            return None;
        }
        let conn = session.conn.as_ref()?;
        if conn.protocol() == "dodo/0" {
            return None;
        }
        Some(Box::pin(async move {
            let conn = session
                .conn
                .as_ref()
                .ok_or(std::io::ErrorKind::NotConnected)?;
            let kind = resolve_connect_kind(&session, destination)?;
            let mut cancelled = session.cancelled.subscribe();
            if *cancelled.borrow() {
                return Err(std::io::ErrorKind::ConnectionReset.into());
            }
            let (send, recv) = tokio::select! {
                _ = cancelled.changed() => return Err(std::io::ErrorKind::ConnectionReset.into()),
                opened = conn.open_connect_pipelined(kind) => opened.map_err(|e| std::io::Error::other(e.to_string()))?,
            };
            let (reader, writer) =
                crate::connect_io::halves_counted(send, recv, cancelled, session.traffic.clone());
            Ok(dodo_core::tcp_relay::EgressStream::new(
                reader, writer, None,
            ))
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dodo_transport::{ConnectHost, StreamKind};
    use std::net::SocketAddrV4;

    #[test]
    fn connect_host_requires_negotiated_synthetic_address() {
        let (tx, _rx) =
            crate::packet_queue::channel(1, Arc::new(tokio::sync::Semaphore::new(1024)), "test");
        let zone = Arc::new(dodo_dns_stub::Zone::with_fake_ip_base(
            "198.18.0.0".parse().unwrap(),
        ));
        let fake = SocketAddrV4::new(zone.lookup_a("a.example").unwrap(), 443);
        let session = ActiveSession::new(tx, None, None, None, None).with_fake_zone(Some(zone));
        assert!(resolve_connect_kind(&session, fake).is_err());
        let session = session.with_connect_host(true);
        assert_eq!(
            resolve_connect_kind(&session, fake).unwrap(),
            StreamKind::ConnectHost(ConnectHost::new("a.example", 443).unwrap())
        );
        assert!(resolve_connect_kind(&session, "198.19.0.1:443".parse().unwrap()).is_err());
        let numeric = "203.0.113.55:443".parse().unwrap();
        assert_eq!(
            resolve_connect_kind(&session, numeric).unwrap(),
            StreamKind::Connect(numeric)
        );
    }

    #[test]
    fn fake_ip_full_table_preserves_active_flows() {
        let map = FakeUdpMap::default();
        let first = DatagramFlow {
            local: Ipv4Addr::new(10, 8, 0, 2),
            remote: Ipv4Addr::new(198, 18, 0, 2),
            local_port: 1,
            remote_port: 443,
            protocol: 17,
        };
        map.insert(first.remote, Ipv4Addr::new(203, 0, 113, 55));
        let wire = map.outbound(first).unwrap();
        for local_port in 2..=MAX_FAKE_UDP_ENTRIES as u16 {
            map.outbound(DatagramFlow {
                local_port,
                ..first
            })
            .unwrap();
        }
        assert!(
            map.outbound(DatagramFlow {
                local_port: 65535,
                ..first
            })
            .is_none()
        );
        assert_eq!(map.inbound(wire), Some(first));
    }

    #[test]
    fn fake_ip_expiry_limits_new_flows_and_preserves_active_peers() {
        let map = FakeUdpMap::default();
        let flow = DatagramFlow {
            local: "10.8.0.2".parse().unwrap(),
            remote: "198.18.0.2".parse().unwrap(),
            local_port: 40001,
            remote_port: 443,
            protocol: 17,
        };
        let next = DatagramFlow {
            local_port: 40002,
            ..flow
        };
        let real = "203.0.113.55".parse().unwrap();
        map.insert(flow.remote, flow.remote);
        assert_eq!(map.outbound(flow), None);
        map.insert(flow.remote, real);
        let wire = map.outbound(flow).unwrap();
        map.inner
            .lock()
            .unwrap()
            .answers
            .get_mut(&flow.remote)
            .unwrap()
            .1 -= FAKE_DNS_TTL;
        assert_eq!(map.lookup_real(flow.remote), None);
        assert_eq!(map.outbound(next), None);
        let refreshed = "203.0.113.56".parse().unwrap();
        map.insert(flow.remote, refreshed);
        assert_eq!(map.outbound(next).unwrap().remote, refreshed);
        assert_eq!(map.outbound(flow).unwrap().remote, real);
        map.inner.lock().unwrap().outgoing.get_mut(&flow).unwrap().1 -= FLOW_IDLE;
        assert_eq!(map.inbound(wire), None);
        assert_eq!(map.outbound(flow).unwrap().remote, refreshed);
        map.clear();
        assert_eq!(map.outbound(flow), None);
    }
}
