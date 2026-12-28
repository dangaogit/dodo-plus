//! Quinn transport knobs shared by client and server (P1-2).

/// Default stream receive window: 4 MiB (report P1-2).
pub const DEFAULT_STREAM_WINDOW: u32 = 4 * 1024 * 1024;
/// Connection receive window: 4 streams worth.
pub const DEFAULT_CONN_WINDOW: u32 = DEFAULT_STREAM_WINDOW.saturating_mul(4);
/// Enough for ping + session + pump + per-flow TCP streams.
pub const DEFAULT_MAX_BIDI: u32 = crate::capacity::MAX_BIDI;

/// `DODO_QUIC_STREAM_WINDOW` bytes, default 4 MiB. Floor 64 KiB.
pub fn quic_stream_window_bytes() -> u32 {
    std::env::var("DODO_QUIC_STREAM_WINDOW")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&n| n >= 64 * 1024)
        .unwrap_or(DEFAULT_STREAM_WINDOW)
}

pub fn quic_conn_window_bytes() -> u32 {
    quic_stream_window_bytes().saturating_mul(4)
}

/// Apply P1-2 windows + bidi cap. Caller still sets idle / keep-alive.
#[cfg(feature = "quic")]
pub fn apply_quic_speed_limits(t: &mut quinn::TransportConfig) {
    apply_transport_limits(
        t,
        quic_max_bidi_streams(),
        quic_stream_window_bytes(),
        quic_conn_window_bytes(),
    );
}

#[cfg(feature = "quic")]
pub fn apply_transport_limits(
    t: &mut quinn::TransportConfig,
    bidi: u32,
    stream_window: u32,
    connection_window: u32,
) {
    use quinn::VarInt;
    // Loss on a long-RTT path is a poor estimate of the available bandwidth.
    // Use the same controller for requests and replies; each QUIC sender has
    // its own congestion window. Keep the previous controller selectable.
    if !std::env::var("DODO_QUIC_CONGESTION").is_ok_and(|name| name.eq_ignore_ascii_case("cubic")) {
        let mut bbr = quinn::congestion::BbrConfig::default();
        // IW32 (~38.4 KiB) accelerates cold-start and short-flow TTFB on long-RTT paths.
        bbr.initial_window(32 * 1200);
        t.congestion_controller_factory(std::sync::Arc::new(bbr));
    }
    t.stream_receive_window(VarInt::from_u32(stream_window));
    t.receive_window(VarInt::from_u32(connection_window));
    t.send_window(u64::from(connection_window.max(stream_window)));
    // Tolerate moderate ECMP reordering on international paths without spurious loss recovery.
    t.packet_threshold(8);
    t.max_concurrent_bidi_streams(VarInt::from_u32(bidi));
    t.max_concurrent_uni_streams(VarInt::from_u32(16));
    t.datagram_receive_buffer_size(Some(crate::capacity::QUIC_DATAGRAM_BUFFER_BYTES));
    t.datagram_send_buffer_size(crate::capacity::QUIC_DATAGRAM_BUFFER_BYTES);
}

pub fn quic_max_bidi_streams() -> u32 {
    std::env::var("DODO_QUIC_MAX_BIDI")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&n| n > crate::capacity::CONTROL_STREAMS && n <= DEFAULT_MAX_BIDI)
        .unwrap_or(DEFAULT_MAX_BIDI)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_4mib() {
        if std::env::var("DODO_QUIC_STREAM_WINDOW").is_ok()
            || std::env::var("DODO_QUIC_MAX_BIDI").is_ok()
        {
            return;
        }
        assert_eq!(quic_stream_window_bytes(), 4 * 1024 * 1024);
        assert_eq!(quic_conn_window_bytes(), 16 * 1024 * 1024);
        assert_eq!(quic_max_bidi_streams(), 1024);
    }

    #[cfg(feature = "quic")]
    #[test]
    fn apply_transport_limits_accepts_high_bdp_windows() {
        let mut cfg = quinn::TransportConfig::default();
        apply_transport_limits(&mut cfg, 1024, 8 * 1024 * 1024, 32 * 1024 * 1024);
    }
}
