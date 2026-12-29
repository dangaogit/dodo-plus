//! Shared datapath gauges for `get_status` (queues, flow cap, FD pressure).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use dodo_bridge::control::DatapathHealth;
use dodo_core::fd_pressure;
use tokio::sync::Semaphore;

/// Legacy defaults used before a connection negotiates capacity.
#[cfg(test)]
pub const PROXY_FLOWS_MAX: u64 = 240;
#[cfg(test)]
pub const PROXY_BUDGET_TOTAL: usize = 16 * 1024 * 1024;

#[derive(Debug, Default, serde::Serialize)]
pub struct DnsCounters {
    pub queries: AtomicU64,
    pub errors: AtomicU64,
    pub paused: AtomicU64,
    pub synthetic_answers: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub repairs: AtomicU64,
}

/// Atomically updated by the TUN pump / FlowMux; cloned into `AppState`.
#[derive(Clone)]
pub struct HealthCounters {
    pub h3_datagram_enabled: bool,
    pub dns: Arc<DnsCounters>,
    pub tcp: Arc<dodo_core::tcp_relay::TcpPathCounters>,
    pub direct_udp: Arc<crate::direct_udp::DirectUdpCounters>,
    pub fake_udp_queued: Arc<AtomicU64>,
    pub fake_udp_released: Arc<AtomicU64>,
    pub fake_udp_drops: Arc<AtomicU64>,
    pub fake_udp_refreshes: Arc<AtomicU64>,

    pub tun_read_batches: Arc<AtomicU64>,
    pub tun_readiness_waits: Arc<AtomicU64>,
    pub frag_reassembled: Arc<AtomicU64>,
    pub frag_dropped: Arc<AtomicU64>,
    pub frag_timeout: Arc<AtomicU64>,

    pub udp_datagram_tx: Arc<AtomicU64>,
    pub udp_datagram_rx: Arc<AtomicU64>,
    pub udp_datagram_drops: Arc<AtomicU64>,
    pub udp_datagram_too_large: Arc<AtomicU64>,

    pub limits: Arc<dodo_core::capacity::ClientLimits>,
    pub reader: Arc<crate::diagnostics::ReaderProgress>,
    pub classify_no_domain: Arc<AtomicU64>,
    pub flow_cache_evictions: Arc<AtomicU64>,
    pub proxy_packet_drops: Arc<AtomicU64>,
    pub proxy_flow_cap_drops: Arc<AtomicU64>,
    pub proxy_flows: Arc<AtomicU64>,
    pub connect_relay: Arc<std::sync::Mutex<std::sync::Weak<dodo_core::TcpRelay>>>,
    pub pending_relay: Arc<std::sync::Mutex<std::sync::Weak<dodo_core::TcpRelay>>>,
    pub proxy_budget: Arc<Semaphore>,
    pub main_packet_drops: Arc<AtomicU64>,
    pub main_budget: Arc<Semaphore>,
    pub main_queued: Arc<AtomicU64>,
}

impl Default for HealthCounters {
    fn default() -> Self {
        Self::with_limits(dodo_core::capacity::ClientCapacity::default().resolve(
            &dodo_core::capacity::Resources {
                memory_bytes: 2 * 1024 * 1024 * 1024,
                fd_soft: 0,
                fd_open: 0,
            },
            None,
        ))
    }
}

impl HealthCounters {
    pub fn with_limits(limits: dodo_core::capacity::ClientLimits) -> Self {
        Self {
            h3_datagram_enabled: false,
            dns: Default::default(),
            tcp: Default::default(),
            direct_udp: Default::default(),
            fake_udp_queued: Default::default(),
            fake_udp_released: Default::default(),
            fake_udp_drops: Default::default(),
            fake_udp_refreshes: Default::default(),
            tun_read_batches: Arc::new(AtomicU64::new(0)),
            tun_readiness_waits: Arc::new(AtomicU64::new(0)),
            frag_reassembled: Arc::new(AtomicU64::new(0)),
            frag_dropped: Arc::new(AtomicU64::new(0)),
            frag_timeout: Arc::new(AtomicU64::new(0)),
            udp_datagram_tx: Arc::new(AtomicU64::new(0)),
            udp_datagram_rx: Arc::new(AtomicU64::new(0)),
            udp_datagram_drops: Arc::new(AtomicU64::new(0)),
            udp_datagram_too_large: Arc::new(AtomicU64::new(0)),
            reader: Arc::new(crate::diagnostics::ReaderProgress::default()),
            classify_no_domain: Arc::new(AtomicU64::new(0)),
            flow_cache_evictions: Arc::new(AtomicU64::new(0)),
            proxy_packet_drops: Arc::new(AtomicU64::new(0)),
            proxy_flow_cap_drops: Arc::new(AtomicU64::new(0)),
            proxy_flows: Arc::new(AtomicU64::new(0)),
            connect_relay: Default::default(),
            pending_relay: Default::default(),
            proxy_budget: Arc::new(Semaphore::new(limits.proxy_budget_bytes as usize)),
            main_packet_drops: Arc::new(AtomicU64::new(0)),
            main_budget: Arc::new(Semaphore::new(limits.main_budget_bytes as usize)),
            main_queued: Arc::new(AtomicU64::new(0)),
            limits: Arc::new(limits),
        }
    }

    pub fn retain_capture_counters(&mut self, prev: &Self) {
        self.fake_udp_queued = prev.fake_udp_queued.clone();
        self.fake_udp_released = prev.fake_udp_released.clone();
        self.fake_udp_drops = prev.fake_udp_drops.clone();
        self.fake_udp_refreshes = prev.fake_udp_refreshes.clone();
        self.dns = prev.dns.clone();
        self.tcp = prev.tcp.clone();
        self.direct_udp = prev.direct_udp.clone();
        self.reader = prev.reader.clone();
        self.tun_read_batches = prev.tun_read_batches.clone();
        self.tun_readiness_waits = prev.tun_readiness_waits.clone();
        self.frag_reassembled = prev.frag_reassembled.clone();
        self.frag_dropped = prev.frag_dropped.clone();
        self.frag_timeout = prev.frag_timeout.clone();
        self.udp_datagram_tx = prev.udp_datagram_tx.clone();
        self.udp_datagram_drops = prev.udp_datagram_drops.clone();
        self.udp_datagram_too_large = prev.udp_datagram_too_large.clone();
    }
}

impl HealthCounters {
    pub fn snapshot(&self, connected: bool) -> DatapathHealth {
        let fd = fd_pressure::process_fd_snapshot();
        let proxy_avail = self.proxy_budget.available_permits() as u64;
        let main_avail = self.main_budget.available_permits() as u64;
        let tunnel = self.connect_relay.lock().unwrap().upgrade();
        let pending = self.pending_relay.lock().unwrap().upgrade();
        let relay_drops = tunnel.as_ref().map_or(0, |r| r.ingress_drops())
            + pending.as_ref().map_or(0, |r| r.ingress_drops());
        let admission_drops = tunnel.as_ref().map_or(0, |r| r.admission_drops())
            + pending.as_ref().map_or(0, |r| r.admission_drops());
        let (proxy_flows, proxy_budget_used, main_budget_used, main_queued) = if connected {
            (
                tunnel.as_ref().map_or_else(
                    || self.proxy_flows.load(Ordering::Relaxed),
                    |r| r.active_flows() as u64,
                ) + pending.as_ref().map_or(0, |r| r.active_flows() as u64),
                u64::from(self.limits.proxy_budget_bytes).saturating_sub(proxy_avail),
                u64::from(self.limits.main_budget_bytes).saturating_sub(main_avail),
                self.main_queued.load(Ordering::Relaxed),
            )
        } else {
            (0, 0, 0, 0)
        };
        DatapathHealth {
            path_stats: Some(serde_json::json!({
                "h3_datagram_enabled": self.h3_datagram_enabled,
                "tun_packets": self.reader.packets.load(Ordering::Relaxed),
                "tun_ingress": &self.reader.ingress,
                "dns": &*self.dns,
                "tcp": &*self.tcp,
                "direct_udp": &*self.direct_udp,
                "fake_udp": {
                    "queued": self.fake_udp_queued.load(Ordering::Relaxed),
                    "released": self.fake_udp_released.load(Ordering::Relaxed),
                    "drops": self.fake_udp_drops.load(Ordering::Relaxed),
                    "refreshes": self.fake_udp_refreshes.load(Ordering::Relaxed),
                }
            })),
            tun_read_batches: self.tun_read_batches.load(Ordering::Relaxed),
            tun_readiness_waits: self.tun_readiness_waits.load(Ordering::Relaxed),
            frag_reassembled: self.frag_reassembled.load(Ordering::Relaxed),
            frag_dropped: self.frag_dropped.load(Ordering::Relaxed),
            frag_timeout: self.frag_timeout.load(Ordering::Relaxed),
            udp_datagram_tx: self.udp_datagram_tx.load(Ordering::Relaxed),
            udp_datagram_rx: self.udp_datagram_rx.load(Ordering::Relaxed),
            udp_datagram_drops: self.udp_datagram_drops.load(Ordering::Relaxed),
            udp_datagram_too_large: self.udp_datagram_too_large.load(Ordering::Relaxed),
            capacity: Some((*self.limits).clone()),
            fd_open: fd.open,
            fd_soft: fd.soft_limit,
            fd_hard: fd.hard_limit,
            fd_pressure: fd.under_pressure(),
            udp_nat_emfile: fd_pressure::UDP_NAT_EMFILE.load(Ordering::Relaxed),
            tcp_connect_emfile: fd_pressure::TCP_CONNECT_EMFILE.load(Ordering::Relaxed),
            udp_nat_max_flow_drops: fd_pressure::UDP_NAT_MAX_FLOW_DROPS.load(Ordering::Relaxed),
            classify_no_domain: self.classify_no_domain.load(Ordering::Relaxed),
            flow_cache_evictions: self.flow_cache_evictions.load(Ordering::Relaxed),
            proxy_packet_drops: self
                .proxy_packet_drops
                .load(Ordering::Relaxed)
                .saturating_add(relay_drops),
            proxy_flow_cap_drops: self
                .proxy_flow_cap_drops
                .load(Ordering::Relaxed)
                .saturating_add(admission_drops),
            proxy_flows,
            proxy_flows_max: self.limits.proxy_flows.into(),
            proxy_budget_used,
            proxy_budget_total: self.limits.proxy_budget_bytes.into(),
            main_packet_drops: self.main_packet_drops.load(Ordering::Relaxed),
            main_budget_used,
            main_budget_total: self.limits.main_budget_bytes.into(),
            main_queued,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_includes_fd_limits_and_zeros_occupancy_when_idle() {
        let h = HealthCounters::default();
        h.proxy_flows.store(12, Ordering::Relaxed);
        h.main_queued.store(4, Ordering::Relaxed);
        h.flow_cache_evictions.store(7, Ordering::Relaxed);
        let idle = h.snapshot(false);
        assert_eq!(idle.proxy_flows, 0);
        assert_eq!(idle.main_queued, 0);
        assert_eq!(idle.flow_cache_evictions, 7);
        assert_eq!(idle.proxy_flows_max, PROXY_FLOWS_MAX);
        assert!(idle.fd_soft > 0);
        let live = h.snapshot(true);
        assert_eq!(live.proxy_flows, 12);
        assert_eq!(live.main_queued, 4);
    }
}
