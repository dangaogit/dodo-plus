//! utun MTU / inner TCP MSS (report P1-3).

/// Default utun MTU (PPPoE / nested-safe).
pub const DEFAULT_TUN_MTU: u32 = 1380;

/// Payload limit already excludes HTTP Datagram headers. Preserve a smaller
/// user MTU; below IPv6's floor, oversize datagrams use the reliable fallback.
pub fn datagram_mtu(configured: u32, max_payload: Option<usize>) -> u32 {
    max_payload.map_or(configured, |max| {
        configured.min(max.max(1280).min(u32::MAX as usize) as u32)
    })
}

pub fn tun_mtu() -> u32 {
    std::env::var("DODO_TUN_MTU")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&n| (576..=1500).contains(&n))
        .unwrap_or(DEFAULT_TUN_MTU)
}

/// IPv4 + TCP header (20+20) subtracted from tun MTU.
pub fn tcp_mss() -> u16 {
    tun_mtu().saturating_sub(40) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datagram_mtu_respects_payload_floor_and_user_limit() {
        assert_eq!(datagram_mtu(1380, Some(1348)), 1348);
        assert_eq!(datagram_mtu(1380, Some(1198)), 1280);
        assert_eq!(datagram_mtu(1380, Some(1450)), 1380);
        assert_eq!(datagram_mtu(1200, Some(1348)), 1200);
        assert_eq!(datagram_mtu(1380, None), 1380);
    }

    #[test]
    fn default_1380_mss_1340() {
        if std::env::var("DODO_TUN_MTU").is_ok() {
            return;
        }
        assert_eq!(tun_mtu(), 1380);
        assert_eq!(tcp_mss(), 1340);
    }
}
