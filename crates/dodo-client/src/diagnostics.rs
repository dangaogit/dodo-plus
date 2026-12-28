//! Passive, bounded session diagnostics. Never send probes or change routing.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use crate::{health::HealthCounters, tun_pump::TrafficCounters};

/// Best-effort observation of the sole TUN reader, including awaited DIRECT work.
pub struct ReaderProgress {
    epoch: Instant,
    stage: AtomicU64,
    since_ms: AtomicU64,
    pub packets: AtomicU64,
}

impl Default for ReaderProgress {
    fn default() -> Self {
        Self {
            epoch: Instant::now(),
            stage: AtomicU64::new(0),
            since_ms: AtomicU64::new(0),
            packets: AtomicU64::new(0),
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
