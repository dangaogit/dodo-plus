//! Passive, bounded session diagnostics. Never send probes or change routing.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use crate::{health::HealthCounters, tun_pump::TrafficCounters};

/// Count what the OS handed to the VPN before DNS interception and routing.
/// SYN retransmissions count separately. No addresses or payloads are retained.
#[derive(Default, serde::Serialize)]
pub(crate) struct TunIngress {
    virtual_dns_udp: AtomicU64,
    virtual_dns_tcp_syn: AtomicU64,
    other_dns_v4: AtomicU64,
    web_tcp_syn: AtomicU64,
    other_tcp_syn: AtomicU64,
    udp_443: AtomicU64,
    ipv6_packets: AtomicU64,
}

impl TunIngress {
    pub(crate) fn observe(&self, packet: &[u8], dns: std::net::Ipv4Addr) {
        let counter = match packet.first().map(|b| b >> 4) {
            Some(6) => &self.ipv6_packets,
            Some(4) if packet.get(9) == Some(&6) => {
                let Ok(p) = dodo_core::view_tcp_v4(packet) else {
                    return;
                };
                if p.flags & (dodo_core::TCP_SYN | dodo_core::TCP_ACK) != dodo_core::TCP_SYN {
                    return;
                }
                match p.dst_port {
                    53 if p.dst == dns => &self.virtual_dns_tcp_syn,
                    53 => &self.other_dns_v4,
                    80 | 443 => &self.web_tcp_syn,
                    _ => &self.other_tcp_syn,
                }
            }
            Some(4) if packet.get(9) == Some(&17) => {
                let Ok(p) = dodo_core::view_udp_v4(packet) else {
                    return;
                };
                match p.dst_port {
                    53 if p.dst == dns => &self.virtual_dns_udp,
                    53 => &self.other_dns_v4,
                    443 => &self.udp_443,
                    _ => return,
                }
            }
            _ => return,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn ingress_separates_web_attempts_from_dns_and_acknowledgements() {
    use dodo_core::{TCP_ACK, TCP_SYN, TcpV4Packet, UdpV4Packet, build_tcp_v4, build_udp_v4};
    use std::net::Ipv4Addr;
    let ingress = TunIngress::default();
    let peer = Ipv4Addr::new(10, 8, 0, 1);
    let src = Ipv4Addr::new(10, 8, 0, 2);
    let dst = Ipv4Addr::new(192, 0, 2, 1);
    for (dst_port, flags) in [(443, TCP_SYN), (80, TCP_SYN), (443, TCP_ACK), (53, TCP_SYN)] {
        let packet = build_tcp_v4(&TcpV4Packet {
            src,
            dst,
            src_port: 55555,
            dst_port,
            seq: 1,
            ack: 0,
            flags,
            window: 4096,
            payload: vec![],
        })
        .unwrap();
        ingress.observe(&packet, peer);
    }
    for dst_port in [443, 53] {
        let packet = build_udp_v4(&UdpV4Packet {
            src,
            dst,
            src_port: 55555,
            dst_port,
            payload: vec![1],
        })
        .unwrap();
        ingress.observe(&packet, peer);
    }
    ingress.observe(&[], peer);
    ingress.observe(&[0x60; 40], peer);
    assert_eq!(ingress.web_tcp_syn.load(Ordering::Relaxed), 2);
    assert_eq!(ingress.udp_443.load(Ordering::Relaxed), 1);
    assert_eq!(ingress.other_dns_v4.load(Ordering::Relaxed), 2);
    assert_eq!(ingress.ipv6_packets.load(Ordering::Relaxed), 1);
}

/// Best-effort observation of the sole TUN reader, including awaited DIRECT work.
pub struct ReaderProgress {
    epoch: Instant,
    stage: AtomicU64,
    since_ms: AtomicU64,
    pub packets: AtomicU64,
    pub(crate) ingress: TunIngress,
}

impl Default for ReaderProgress {
    fn default() -> Self {
        Self {
            epoch: Instant::now(),
            stage: AtomicU64::new(0),
            since_ms: AtomicU64::new(0),
            packets: AtomicU64::new(0),
            ingress: Default::default(),
        }
    }
}

impl ReaderProgress {
    pub fn mark(&self, stage: u64) {
        self.since_ms
            .store(self.epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
        self.stage.store(stage, Ordering::Relaxed);
    }

    fn snapshot(&self) -> (&'static str, u64, u64) {
        let stage = match self.stage.load(Ordering::Relaxed) {
            1 => "read_tun",
            2 => "dispatch",
            3 => "direct_tcp",
            4 => "direct_udp",
            _ => "not_started",
        };
        (
            stage,
            (self.epoch.elapsed().as_millis() as u64)
                .saturating_sub(self.since_ms.load(Ordering::Relaxed)),
            self.packets.load(Ordering::Relaxed),
        )
    }
}

pub(crate) fn h3_datagram_sample(stats: dodo_transport::H3DatagramStats) -> serde_json::Value {
    serde_json::json!({
        "original_attempts": stats.original_attempts,
        "originals_admitted": stats.originals_admitted,
        "originals_blocked": stats.originals_blocked,
        "burst_queued": stats.burst_queued,
        "burst_recovered": stats.burst_recovered,
        "burst_expired": stats.burst_expired,
        "burst_cancelled": stats.burst_cancelled,
        "burst_full": stats.burst_full,
        "pressure_buffer": stats.pressure_buffer,
        "pressure_pacing": stats.pressure_pacing,
        "last_pressure_unix_ms": stats.last_pressure_unix_ms,
        "last_pressure_bytes": stats.last_pressure_bytes,
        "originals_too_large": stats.originals_too_large,
        "protected_originals": stats.protected_originals,
        "primary_fragments": stats.primary_fragments,
        "copy_frames": stats.copy_frames,
        "logical_received": stats.logical_received,
    })
}

pub fn log_snapshot(
    reason: &'static str,
    session_gen: u64,
    conn: &dodo_transport::Connection,
    health: &HealthCounters,
    traffic: &TrafficCounters,
) {
    if let dodo_transport::Connection::Quic(quic) = conn {
        if let Some(error) = quic.close_reason() {
            crate::flight_recorder::record(
                "quic_close",
                serde_json::json!({"reason":reason,"session_gen":session_gen,
                "connection_id":conn.stable_id(),"error_kind":format!("{error:?}"),"error":error.to_string()}),
            );
        }
    }
    if reason == "flight_sample" {
        let (up, down) = traffic.snapshot();
        let (reader_stage, reader_stage_ms, tun_packets) = health.reader.snapshot();
        let stats = conn.quic_stats();
        let mut sample = serde_json::json!({"session_gen":session_gen,"connection_id":conn.stable_id(),
            "peer":conn.remote_address(),"transport":conn.mode(),"up":up,"down":down,"datapath":health.snapshot(true),
            "reader_stage":reader_stage,"reader_stage_ms":reader_stage_ms,"tun_packets":tun_packets,
            "quic":stats.map(|s|serde_json::json!({"udp_tx":s.udp_tx.datagrams,"udp_rx":s.udp_rx.datagrams,
                "udp_tx_bytes":s.udp_tx.bytes,"udp_rx_bytes":s.udp_rx.bytes,"rtt_us":s.path.rtt.as_micros() as u64,
                "cwnd":s.path.cwnd,"mtu":s.path.current_mtu,"lost_packets":s.path.lost_packets,"lost_bytes":s.path.lost_bytes,
                "sent_packets":s.path.sent_packets,"congestion_events":s.path.congestion_events,
                "mtu_probes_sent":s.path.sent_plpmtud_probes,"mtu_probes_lost":s.path.lost_plpmtud_probes,"mtu_black_holes":s.path.black_holes_detected,
                "frames_tx":format!("{:?}",s.frame_tx),"frames_rx":format!("{:?}",s.frame_rx)}))});
        if let Some(stats) = conn.h3_datagram_stats() {
            sample["h3_datagram"] = h3_datagram_sample(stats);
        }
        crate::flight_recorder::record("session_sample", sample);
        return;
    }
    if let Some(stats) = conn.h3_datagram_stats() {
        crate::flight_recorder::record(
            "h3_datagram_snapshot",
            serde_json::json!({"reason":reason,"session_gen":session_gen,
                "connection_id":conn.stable_id(),"h3_datagram":h3_datagram_sample(stats)}),
        );
    }
    let Some(stats) = conn.quic_stats() else {
        let (up, down) = traffic.snapshot();
        tracing::info!(reason, session_gen, connection_id = conn.stable_id(), transport = "tls_tcp", up, down, datapath = ?health.snapshot(true), "[DODO-DIAG] session snapshot");
        return;
    };
    let (up, down) = traffic.snapshot();
    let (reader_stage, reader_stage_ms, tun_packets) = health.reader.snapshot();
    // Read raw occupancy even on close, before teardown masks it in get_status.
    let datapath = health.snapshot(true);
    tracing::info!(
        reason, session_gen, connection_id = conn.stable_id(), peer = %conn.remote_address(),
        rtt_ms = stats.path.rtt.as_millis() as u64, cwnd = stats.path.cwnd,
        mtu = stats.path.current_mtu, lost_packets = stats.path.lost_packets,
        congestion_events = stats.path.congestion_events,
        udp_tx = stats.udp_tx.datagrams, udp_rx = stats.udp_rx.datagrams,
        udp_tx_bytes = stats.udp_tx.bytes, udp_rx_bytes = stats.udp_rx.bytes,
        stream_tx = stats.frame_tx.stream, stream_rx = stats.frame_rx.stream,
        acks_rx = stats.frame_rx.acks,
        data_blocked = stats.frame_tx.data_blocked,
        stream_data_blocked = stats.frame_tx.stream_data_blocked,
        streams_blocked_bidi = stats.frame_tx.streams_blocked_bidi,
        max_streams_bidi_rx = stats.frame_rx.max_streams_bidi,
        up, down, reader_stage, reader_stage_ms, tun_packets, ?datapath,
        "[DODO-DIAG] session snapshot"
    );
}
