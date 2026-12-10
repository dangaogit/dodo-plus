//! Auto-reconnect policy after an unexpected tunnel drop (sleep/wake, peer close).
//!
//! User Disconnect clears intent. A session that never came up does not retry
//! (bad password / unreachable server stays an explicit error).

use std::time::{Duration, Instant};

/// First retry is immediate; then 1s, 2s, 4s, 8s, 16s, capped at 30s.
pub const BACKOFF_CAP: Duration = Duration::from_secs(30);

/// How often the session watcher samples QUIC `udp_rx` for a dead path.
pub const PATH_WATCH_INTERVAL: Duration = Duration::from_secs(1);

/// Keep-alives are 15s. Reserve one polling interval inside the 45s detection
/// budget; sampling every 15s could previously delay detection to almost 60s.
pub const PATH_STALL_AFTER: Duration = Duration::from_secs(44);

/// A keepalive arriving from the server can survive a broken client uplink.
/// Only a response to this connection's own HTTP request resets the deadline.
pub(crate) async fn wait_for_stalled_path(conn: &dodo_transport::Connection, can_probe: bool) {
    if can_probe {
        loop {
            let proof = async {
                loop {
                    tokio::time::sleep(Duration::from_secs(15)).await;
                    if let Ok((mut request, _response)) =
                        conn.open_stream(dodo_transport::StreamKind::Ping).await
                    {
                        let _ = request.finish();
                        return;
                    }
                }
            };
            if tokio::time::timeout(PATH_STALL_AFTER, proof).await.is_err() {
                return;
            }
        }
    }

    // Earlier HTTP peers and raw QUIC do not accept post-authentication Ping.
    let Some(stats) = conn.quic_stats() else {
        return std::future::pending().await;
    };
    let mut path = PathLiveness::new(stats.udp_rx.datagrams, Instant::now());
    let mut ticks = tokio::time::interval(PATH_WATCH_INTERVAL);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        ticks.tick().await;
        let now = Instant::now();
        if let Some(stats) = conn.quic_stats() {
            path.observe(stats.udp_rx.datagrams, now);
        }
        if path.stalled(now) {
            return;
        }
    }
}

/// Tracks whether the QUIC path is still receiving datagrams.
#[derive(Debug, Clone)]
pub struct PathLiveness {
    last_udp_rx: u64,
    last_change: Instant,
}

impl PathLiveness {
    pub fn new(udp_rx: u64, now: Instant) -> Self {
        Self {
            last_udp_rx: udp_rx,
            last_change: now,
        }
    }

    pub fn udp_rx(&self) -> u64 {
        self.last_udp_rx
    }

    pub fn observe(&mut self, udp_rx: u64, now: Instant) {
        if udp_rx != self.last_udp_rx {
            self.last_udp_rx = udp_rx;
            self.last_change = now;
        }
    }

    pub fn stalled(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last_change) >= PATH_STALL_AFTER
    }
}

pub fn should_auto_reconnect(want_connected: bool, connected: bool, session_was_up: bool) -> bool {
    want_connected && !connected && session_was_up
}

/// `failure_count` is 0 for the first attempt after a drop, then 1, 2, …
pub fn backoff_delay(failure_count: u32) -> Duration {
    if failure_count == 0 {
        return Duration::ZERO;
    }
    let exp = (failure_count - 1).min(5);
    Duration::from_secs((1u64 << exp).min(BACKOFF_CAP.as_secs()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unexpected_drop_retries_when_user_still_wants_tunnel() {
        assert!(should_auto_reconnect(true, false, true));
    }

    #[test]
    fn user_disconnect_does_not_retry() {
        assert!(!should_auto_reconnect(false, false, true));
        assert!(!should_auto_reconnect(false, false, false));
    }

    #[test]
    fn first_connect_failure_does_not_retry() {
        assert!(!should_auto_reconnect(true, false, false));
    }

    #[test]
    fn already_connected_does_not_retry() {
        assert!(!should_auto_reconnect(true, true, true));
    }

    #[test]
    fn first_attempt_is_immediate() {
        assert_eq!(backoff_delay(0), Duration::ZERO);
    }

    #[test]
    fn backoff_doubles_then_caps() {
        assert_eq!(backoff_delay(1), Duration::from_secs(1));
        assert_eq!(backoff_delay(2), Duration::from_secs(2));
        assert_eq!(backoff_delay(3), Duration::from_secs(4));
        assert_eq!(backoff_delay(4), Duration::from_secs(8));
        assert_eq!(backoff_delay(5), Duration::from_secs(16));
        assert_eq!(backoff_delay(6), Duration::from_secs(30));
        assert_eq!(backoff_delay(20), Duration::from_secs(30));
    }

    #[test]
    fn rx_increase_is_not_a_stall() {
        let t0 = Instant::now();
        let mut watch = PathLiveness::new(10, t0);
        watch.observe(11, t0 + Duration::from_secs(60));
        assert!(!watch.stalled(t0 + Duration::from_secs(60)));
        assert_eq!(watch.udp_rx(), 11);
    }

    #[test]
    fn frozen_rx_fits_45s_detection_budget_including_polling() {
        let t0 = Instant::now();
        let mut watch = PathLiveness::new(10, t0);
        watch.observe(10, t0 + Duration::from_secs(43));
        assert!(!watch.stalled(t0 + Duration::from_secs(43)));
        assert!(watch.stalled(t0 + Duration::from_secs(44)));
        assert!(PATH_WATCH_INTERVAL + PATH_STALL_AFTER <= Duration::from_secs(45));
    }

    #[test]
    fn rx_resume_clears_stall() {
        let t0 = Instant::now();
        let mut watch = PathLiveness::new(10, t0);
        watch.observe(10, t0 + Duration::from_secs(45));
        assert!(watch.stalled(t0 + Duration::from_secs(45)));
        watch.observe(12, t0 + Duration::from_secs(46));
        assert!(!watch.stalled(t0 + Duration::from_secs(46)));
    }
}
