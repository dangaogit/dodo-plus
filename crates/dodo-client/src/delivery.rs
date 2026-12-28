//! Userspace Delivery: classify L3 then TUNNEL / DIRECT / REJECT.

#[cfg(test)]
use dodo_core::ipv4_tcp::parse_tcp_v4;

use dodo_core::lru::LruMap;
use dodo_core::tcp_relay::FlowKey;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use dodo_core::classify::{Delivery, classify_geo, ipv4_l3_dest};
use dodo_core::ipv4_icmp::echo_reply_v4;
use dodo_core::ipv4_tcp::{TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN, TcpV4Packet, build_tcp_v4};
use dodo_core::{Config, DnsIdent, GeoDb, Mode, RuleEngine};

const FLOW_CAP: usize = 4096;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
struct FlowId {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    proto: u8,
}

#[derive(Clone, Copy, Debug)]
struct FlowClass {
    delivery: Delivery,
    last_seen: u64,
    closing_since: Option<u64>,
}

struct ClassifyState {
    geo: Option<Arc<GeoDb>>,
    config: Config,
    engine: RuleEngine,
    server_peer: Option<IpAddr>,
}

/// One consistent config/engine/peer snapshot per synchronous classification.
#[derive(Clone)]
pub struct DeliveryHandle {
    state: Arc<RwLock<ClassifyState>>,
    pub ident: Arc<Mutex<DnsIdent>>,
    flows: Arc<Mutex<LruMap<FlowId, FlowClass>>>,
    epoch: Instant,
    pub flow_cache_evictions: Arc<AtomicU64>,
    pub classify_no_domain: Arc<AtomicU64>,
}

impl DeliveryHandle {
    pub fn from_parts(cfg: Config, engine: RuleEngine, geo: Option<Arc<GeoDb>>) -> Self {
        Self {
            state: Arc::new(RwLock::new(ClassifyState {
                config: cfg,
                engine,
                server_peer: None,
                geo,
            })),
            ident: Arc::new(Mutex::new(DnsIdent::new())),
            flows: Arc::new(Mutex::new(LruMap::new(FLOW_CAP))),
            epoch: Instant::now(),
            flow_cache_evictions: Arc::new(AtomicU64::new(0)),
            classify_no_domain: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn geo(&self) -> Option<Arc<GeoDb>> {
        self.state.read().unwrap().geo.clone()
    }
    pub fn set_geo(&self, geo: Arc<GeoDb>) {
        self.state.write().unwrap().geo = Some(geo);
        self.flows.lock().unwrap().clear();
    }
    pub fn set_mode(&self, mode: Mode) {
        let mut state = self.state.write().expect("delivery state");
        state.engine.set_mode(mode);
        state.config.mode = mode;
        drop(state);
        self.flows.lock().expect("delivery flows").clear();
    }

    pub fn replace(&self, cfg: Config, engine: RuleEngine) {
        let mut state = self.state.write().expect("delivery state");
        state.config = cfg;
        state.engine = engine;
        drop(state);
        self.flows.lock().expect("delivery flows").clear();
    }

    pub fn set_server_peer(&self, peer: Option<IpAddr>) {
        self.state.write().expect("delivery state").server_peer = peer;
    }

    /// Forget routing hints without destroying established relay owners.
    pub(crate) fn reset_decisions(&self) {
        *self.ident.lock().expect("dns ident") = DnsIdent::new();
        self.flows.lock().expect("delivery flows").clear();
    }

    pub fn remember(&self, name: &str, ips: &[Ipv4Addr]) {
        self.ident.lock().expect("dns ident").remember(name, ips);
    }

    pub fn name_for(&self, ip: Ipv4Addr) -> Option<String> {
        self.ident
            .lock()
            .expect("dns ident")
            .name_for(ip)
            .map(str::to_string)
    }

    pub fn should_peek_sni(&self, packet: &[u8]) -> bool {
        let Ok(tcp) = dodo_core::view_tcp_v4(packet) else {
            return false;
        };
        let state = self.state.read().expect("delivery state");
        tcp.flags & (TCP_SYN | TCP_ACK | TCP_RST) == TCP_SYN
            && matches!(tcp.dst_port, 443 | 80)
            && state.config.mode == Mode::Rule
            && state.engine.has_domain_rules()
            && self.name_for(tcp.dst).is_none()
            && !dodo_core::classify::is_reserved_dest(IpAddr::V4(tcp.dst), state.server_peer)
    }
    pub fn classify(&self, dest: IpAddr, domain: Option<&str>) -> Delivery {
        let state = self.state.read().expect("delivery state");
        classify_geo(
            &state.config,
            &state.engine,
            dest,
            domain,
            state.server_peer,
            state.geo.as_deref(),
        )
    }
}

/// What the pump should do with one L3 packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L3Action {
    Tunnel,
    DirectIcmp,
    DirectUdp,
    DirectTcp,
    TcpPending,
    Reject,
    RejectV6,
    Ignore,
}

/// `DODO_CAPTURE_GLOBAL_ONLY=1` restores pre-U1 Capture (global mode only).
pub fn capture_global_only() -> bool {
    env_flag("DODO_CAPTURE_GLOBAL_ONLY")
}

pub fn want_capture(
    mode: Mode,
    connected: bool,
    has_tun: bool,
    no_helper: bool,
    no_tun_pump: bool,
) -> bool {
    if no_helper || no_tun_pump || !connected || !has_tun {
        return false;
    }
    if capture_global_only() {
        return mode == Mode::Global;
    }
    mode != Mode::Off
}

fn flow_id(packet: &[u8]) -> Option<FlowId> {
    let dst = ipv4_l3_dest(packet)?;
    if packet.len() < 20 {
        return None;
    }
    let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let proto = packet[9];
    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    match proto {
        6 | 17 if packet.len() >= ihl + 4 => Some(FlowId {
            src,
            dst,
            sport: u16::from_be_bytes([packet[ihl], packet[ihl + 1]]),
            dport: u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]),
            proto,
        }),
        1 => Some(FlowId {
            src,
            dst,
            sport: 0,
            dport: 0,
            proto: 1,
        }),
        _ => Some(FlowId {
            src,
            dst,
            sport: 0,
            dport: 0,
            proto,
        }),
    }
}

/// Consult actual TCP owners only when the classification cache misses.
/// The pump supplies a borrowed adapter, avoiding ownership cycles.
pub trait FlowOwners {
    fn owner(&self, key: &FlowKey) -> Option<Delivery>;
}

fn tcp_lifecycle(packet: &[u8]) -> Option<(u8, bool)> {
    let p = dodo_core::ipv4_tcp::view_tcp_v4(packet).ok()?;
    Some((p.flags, p.payload.is_empty()))
}

fn retire(class: &mut FlowClass, tcp: Option<(u8, bool)>, now: u64) -> bool {
    class.last_seen = now;
    let Some((flags, empty)) = tcp else {
        return false;
    };
    if flags & TCP_RST != 0 {
        return true;
    }
    if let Some(since) = class.closing_since {
        if now.saturating_sub(since) >= 30 || (flags == TCP_ACK && empty) {
            return true;
        }
    }
    if flags & TCP_FIN != 0 {
        class.closing_since.get_or_insert(now);
    }
    false
}

pub fn classify_l3(handle: &DeliveryHandle, packet: &[u8]) -> Delivery {
    classify_l3_with_owners(handle, packet, None)
}

pub fn classify_l3_with_owners(
    handle: &DeliveryHandle,
    packet: &[u8],
    owners: Option<&dyn FlowOwners>,
) -> Delivery {
    let Some(dest_v4) = ipv4_l3_dest(packet) else {
        return Delivery::Direct;
    };
    let id = flow_id(packet);
    let now = handle.epoch.elapsed().as_secs();
    let tcp = tcp_lifecycle(packet);
    if let Some(id) = id {
        let mut flows = handle.flows.lock().expect("delivery flows");
        if let Some(f) = flows.get_mut(&id) {
            let delivery = f.delivery;
            let remove = retire(f, tcp, now);
            if remove {
                flows.remove(&id);
            }
            return delivery;
        } else if id.proto == 6 && tcp.is_some_and(|(flags, _)| flags & TCP_SYN == 0) {
            drop(flows);
            if let Some(owner) = owners.and_then(|o| {
                o.owner(&FlowKey {
                    src: id.src,
                    dst: id.dst,
                    sport: id.sport,
                    dport: id.dport,
                })
            }) {
                cache_class(handle, id, owner, tcp, now);
                return owner;
            }
        }
    }

    let dest = IpAddr::V4(dest_v4);
    let dns_name = handle.name_for(dest_v4);
    if dns_name.is_none()
        && tcp.is_some_and(|(flags, _)| flags & TCP_SYN != 0 && flags & TCP_ACK == 0)
    {
        handle.classify_no_domain.fetch_add(1, Ordering::Relaxed);
    }
    let delivery = handle.classify(dest, dns_name.as_deref());
    if let Some(id) = id {
        cache_class(handle, id, delivery, tcp, now);
    }
    delivery
}

fn cache_class(
    handle: &DeliveryHandle,
    id: FlowId,
    delivery: Delivery,
    tcp: Option<(u8, bool)>,
    now: u64,
) {
    let mut class = FlowClass {
        delivery,
        last_seen: now,
        closing_since: None,
    };
    if retire(&mut class, tcp, now) {
        return;
    }
    let mut flows = handle.flows.lock().expect("delivery flows");
    if flows.len() == FLOW_CAP && flows.peek(&id).is_none() {
        flows.pop_where(|key, entry| {
            entry.closing_since.is_some()
                || now.saturating_sub(entry.last_seen) >= if key.proto == 6 { 300 } else { 120 }
        });
    }
    if flows.insert(id, class).is_some() {
        handle.flow_cache_evictions.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn l3_action(handle: &DeliveryHandle, packet: &[u8]) -> L3Action {
    l3_action_with_owners(handle, packet, None)
}

pub fn l3_action_with_owners(
    handle: &DeliveryHandle,
    packet: &[u8],
    owners: Option<&dyn FlowOwners>,
) -> L3Action {
    if packet.first().is_some_and(|v| v >> 4 == 6) {
        return L3Action::RejectV6;
    }
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return L3Action::Ignore;
    }
    if let Some(dest) = ipv4_l3_dest(packet) {
        if dest.is_multicast() || dest.is_broadcast() {
            return L3Action::Ignore;
        }
    }
    match classify_l3_with_owners(handle, packet, owners) {
        Delivery::Tunnel => L3Action::Tunnel,
        Delivery::Reject => L3Action::Reject,
        Delivery::Direct => match packet.get(9).copied() {
            Some(1) => L3Action::DirectIcmp,
            Some(17) => L3Action::DirectUdp,
            Some(6) => L3Action::DirectTcp,
            _ => L3Action::Reject,
        },
    }
}

pub fn direct_icmp_reply(packet: &[u8]) -> Option<Vec<u8>> {
    echo_reply_v4(packet).ok().flatten()
}

/// RST the TCP flow toward the tun client. Bind/relay failure must not fall through to Tunnel.
pub fn rst_tcp(packet: &[u8]) -> Option<Vec<u8>> {
    let pkt = dodo_core::ipv4_tcp::view_tcp_v4(packet).ok()?;
    let rst = TcpV4Packet {
        src: pkt.dst,
        dst: pkt.src,
        src_port: pkt.dst_port,
        dst_port: pkt.src_port,
        seq: 0,
        ack: pkt.seq.wrapping_add(1),
        flags: TCP_RST | TCP_ACK,
        window: 0,
        payload: Vec::new(),
    };
    build_tcp_v4(&rst).ok()
}

fn env_flag(name: &str) -> bool {
    std::env::var(name)
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use dodo_core::ipv4_icmp::{
        ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, IcmpEchoV4Packet, build_icmp_echo_v4,
        parse_icmp_echo_v4,
    };

    fn handle() -> DeliveryHandle {
        let cfg = Config::example();
        let engine = RuleEngine::from_config(&cfg).unwrap();
        DeliveryHandle::from_parts(cfg, engine, None)
    }

    fn icmp_echo(dst: Ipv4Addr) -> Vec<u8> {
        build_icmp_echo_v4(&IcmpEchoV4Packet {
            src: Ipv4Addr::new(10, 8, 0, 2),
            dst,
            icmp_type: ICMP_ECHO_REQUEST,
            code: 0,
            identifier: 1,
            sequence: 1,
            payload: b"ping".to_vec(),
        })
        .unwrap()
    }

    fn tcp_packet(flags: u8) -> Vec<u8> {
        build_tcp_v4(&TcpV4Packet {
            src: Ipv4Addr::new(10, 8, 0, 2),
            dst: Ipv4Addr::new(8, 8, 8, 8),
            src_port: 40000,
            dst_port: 443,
            seq: 1,
            ack: 1,
            flags,
            window: 65535,
            payload: Vec::new(),
        })
        .unwrap()
    }

    struct TunnelOwner;
    impl FlowOwners for TunnelOwner {
        fn owner(&self, _: &dodo_core::tcp_relay::FlowKey) -> Option<Delivery> {
            Some(Delivery::Tunnel)
        }
    }

    #[test]
    fn flow_cache_overflow_keeps_pinned_delivery() {
        let h = handle();
        h.set_mode(Mode::Global);
        let syn = tcp_packet(TCP_SYN);
        assert_eq!(classify_l3(&h, &syn), Delivery::Tunnel);
        for port in 0..5000 {
            let packet = dodo_core::build_udp_v4(&dodo_core::UdpV4Packet {
                src: Ipv4Addr::new(10, 8, 0, 2),
                dst: Ipv4Addr::new(8, 8, 4, 4),
                src_port: port,
                dst_port: 12345,
                payload: vec![],
            })
            .unwrap();
            classify_l3(&h, &packet);
        }
        assert_eq!(h.flows.lock().unwrap().len(), FLOW_CAP);
        assert!(h.flow_cache_evictions.load(Ordering::Relaxed) > 0);
        assert!(
            h.flows
                .lock()
                .unwrap()
                .peek(&flow_id(&syn).unwrap())
                .is_none()
        );
        // Simulate changed classification inputs after eviction, without
        // clearing the other 4096 entries. The owner must win.
        h.set_mode(Mode::Off);
        assert_eq!(
            l3_action_with_owners(&h, &tcp_packet(TCP_ACK), Some(&TunnelOwner)),
            L3Action::Tunnel
        );
        h.set_mode(Mode::Off);
        let mut new_syn = parse_tcp_v4(&syn).unwrap();
        new_syn.src_port = 40001;
        let new_syn = build_tcp_v4(&new_syn).unwrap();
        assert_eq!(
            l3_action_with_owners(&h, &new_syn, Some(&TunnelOwner)),
            L3Action::DirectTcp
        );
    }

    #[test]
    fn rst_removes_flow_entry() {
        let h = handle();
        classify_l3(&h, &tcp_packet(TCP_SYN));
        classify_l3(&h, &tcp_packet(TCP_RST));
        assert!(h.flows.lock().unwrap().is_empty());
    }

    #[test]
    fn fin_ack_removes_after_linger() {
        let h = handle();
        classify_l3(&h, &tcp_packet(TCP_SYN));
        classify_l3(&h, &tcp_packet(TCP_FIN | TCP_ACK));
        assert_eq!(h.flows.lock().unwrap().len(), 1);
        classify_l3(&h, &tcp_packet(TCP_ACK));
        assert!(h.flows.lock().unwrap().is_empty());
    }

    #[test]
    fn closing_entry_expires_after_linger_and_is_preferred_for_eviction() {
        let h = handle();
        let fin = tcp_packet(TCP_FIN | TCP_ACK);
        classify_l3(&h, &fin);
        let id = flow_id(&fin).unwrap();
        {
            let mut flows = h.flows.lock().unwrap();
            let class = flows.get_mut(&id).unwrap();
            assert!(!retire(class, Some((TCP_FIN | TCP_ACK, true)), 29));
            assert!(retire(class, Some((TCP_FIN | TCP_ACK, true)), 30));
        }
        // Fill the cache without touching the closing entry, then overflow.
        for port in 0..4096 {
            cache_class(
                &h,
                FlowId {
                    sport: port,
                    proto: 17,
                    ..id
                },
                Delivery::Direct,
                None,
                0,
            );
        }
        assert!(h.flows.lock().unwrap().peek(&id).is_none());
        assert_eq!(h.flows.lock().unwrap().len(), FLOW_CAP);
        assert_eq!(h.flow_cache_evictions.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn multicast_mdns_is_ignored() {
        let h = handle();
        let pkt = dodo_core::build_udp_v4(&dodo_core::UdpV4Packet {
            src: Ipv4Addr::new(10, 8, 0, 2),
            dst: Ipv4Addr::new(224, 0, 0, 251),
            src_port: 5353,
            dst_port: 5353,
            payload: b"mdns".to_vec(),
        })
        .unwrap();
        assert_eq!(l3_action(&h, &pkt), L3Action::Ignore);
    }

    #[test]
    fn reserved_icmp_is_direct() {
        let h = handle();
        let pkt = icmp_echo(Ipv4Addr::new(10, 1, 2, 3));
        assert_eq!(l3_action(&h, &pkt), L3Action::DirectIcmp);
        let reply = direct_icmp_reply(&pkt).expect("echo reply");
        let parsed = parse_icmp_echo_v4(&reply).unwrap();
        assert_eq!(parsed.icmp_type, ICMP_ECHO_REPLY);
        assert_eq!(parsed.src, Ipv4Addr::new(10, 1, 2, 3));
    }

    #[test]
    fn global_public_is_tunnel() {
        let h = handle();
        h.set_mode(Mode::Global);
        let pkt = icmp_echo(Ipv4Addr::new(8, 8, 8, 8));
        assert_eq!(l3_action(&h, &pkt), L3Action::Tunnel);
    }

    #[test]
    fn dns_ident_applies_domain_suffix() {
        let h = handle();
        h.remember("www.example.com", &[Ipv4Addr::new(1, 2, 3, 4)]);
        let pkt = icmp_echo(Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(l3_action(&h, &pkt), L3Action::Tunnel);
    }

    #[test]
    fn legacy_packet_path_keeps_first_packet_route_without_dns_mapping() {
        let mut cfg = Config::example();
        cfg.default_outbound = Some("DIRECT".into());
        let engine = RuleEngine::from_config(&cfg).unwrap();
        let h = DeliveryHandle::from_parts(cfg, engine, None);
        let mut packet = parse_tcp_v4(&tcp_packet(TCP_SYN)).unwrap();
        // Domain and IP choices must differ so this test detects rerouting.
        assert_eq!(
            h.classify(IpAddr::V4(packet.dst), Some("example.com")),
            Delivery::Tunnel
        );
        for flags in [TCP_SYN, TCP_ACK, TCP_ACK | 8] {
            packet.flags = flags;
            if flags & 8 != 0 {
                packet.payload = example_com_hello();
            }
            assert_eq!(
                classify_l3(&h, &build_tcp_v4(&packet).unwrap()),
                Delivery::Direct
            );
        }
    }

    #[test]
    fn syn_then_hello_cannot_switch_an_established_path() {
        let mut cfg = Config::example();
        cfg.default_outbound = Some("DIRECT".into());
        let engine = RuleEngine::from_config(&cfg).unwrap();
        let h = DeliveryHandle::from_parts(cfg, engine, None);
        let mut packet = parse_tcp_v4(&tcp_packet(TCP_SYN)).unwrap();
        assert_eq!(
            classify_l3(&h, &build_tcp_v4(&packet).unwrap()),
            Delivery::Direct
        );
        packet.flags = TCP_ACK | 8;
        packet.payload = example_com_hello();
        assert_eq!(
            classify_l3(&h, &build_tcp_v4(&packet).unwrap()),
            Delivery::Direct
        );
    }

    #[test]
    fn classify_no_domain_counts_new_syn_not_cached_retransmissions() {
        let h = handle();
        let syn = tcp_packet(TCP_SYN);
        classify_l3(&h, &syn);
        classify_l3(&h, &syn);
        assert_eq!(h.classify_no_domain.load(Ordering::Relaxed), 1);
        h.set_mode(Mode::Rule);
        h.remember("example.com", &[Ipv4Addr::new(8, 8, 8, 8)]);
        classify_l3(&h, &syn);
        assert_eq!(h.classify_no_domain.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn want_capture_rule_when_connected() {
        assert!(want_capture(Mode::Rule, true, true, false, false));
        assert!(want_capture(Mode::Global, true, true, false, false));
        assert!(!want_capture(Mode::Off, true, true, false, false));
        assert!(!want_capture(Mode::Rule, true, true, false, true));
        assert!(!want_capture(Mode::Rule, false, true, false, false));
    }

    fn example_com_hello() -> Vec<u8> {
        let sni = b"example.com";
        let mut ext_body = Vec::new();
        ext_body.extend_from_slice(&((1 + 2 + sni.len()) as u16).to_be_bytes());
        ext_body.push(0);
        ext_body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        ext_body.extend_from_slice(sni);
        let mut ext = Vec::new();
        ext.extend_from_slice(&0u16.to_be_bytes());
        ext.extend_from_slice(&(ext_body.len() as u16).to_be_bytes());
        ext.extend_from_slice(&ext_body);
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x00, 0x2f]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let hs_len = body.len();
        let mut hs = vec![0x01, 0, 0, 0];
        hs[1] = ((hs_len >> 16) & 0xff) as u8;
        hs[2] = ((hs_len >> 8) & 0xff) as u8;
        hs[3] = (hs_len & 0xff) as u8;
        hs.extend_from_slice(&body);
        let rec_len = hs.len();
        let mut rec = vec![0x16, 0x03, 0x01, 0, 0];
        rec[3] = ((rec_len >> 8) & 0xff) as u8;
        rec[4] = (rec_len & 0xff) as u8;
        rec.extend_from_slice(&hs);
        rec
    }
}

/// Delay only the exit choice; the relay still owns and pins the TCP flow.
pub(crate) struct SniRoute {
    pub protector: Option<Arc<dyn dodo_core::SocketProtector>>,
    pub delivery: DeliveryHandle,
    pub tunnel: crate::session_slot::SessionSlot,
    pub ifindex: Option<u32>,
}
impl dodo_core::tcp_relay::DeferredRoute for SniRoute {
    fn choose(
        &self,
        dst: std::net::SocketAddrV4,
        peek: &[u8],
    ) -> std::io::Result<dodo_core::TcpEgress> {
        let domain = dodo_core::client_hello_sni(peek);
        match self
            .delivery
            .classify(IpAddr::V4(*dst.ip()), domain.as_deref())
        {
            Delivery::Direct => self
                .protector
                .clone()
                .map(dodo_core::TcpEgress::Protected)
                .or_else(|| {
                    self.ifindex
                        .map(|ifindex| dodo_core::TcpEgress::Bound { ifindex })
                })
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::NotConnected,
                        "DIRECT interface unavailable",
                    )
                }),
            Delivery::Tunnel => Ok(dodo_core::TcpEgress::Tunnel(Arc::new(self.tunnel.clone()))),
            Delivery::Reject => Err(std::io::ErrorKind::PermissionDenied.into()),
        }
    }
}
