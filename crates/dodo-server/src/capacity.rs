use dodo_core::EgressPolicy;
use dodo_core::capacity::ServerLimits;
use dodo_core::lru::LruMap;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const AUTH_FAIL_LIMIT: u32 = 8;
const AUTH_FAIL_WINDOW: Duration = Duration::from_secs(60);
const AUTH_FAIL_CACHE_CAPACITY: usize = 4096;

/// Bounded per-IP concurrent pre-auth handshake tracker.
#[derive(Clone)]
pub struct PreauthIpLimiter {
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
    max_per_ip: usize,
}

pub struct PreauthIpGuard {
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl Drop for PreauthIpGuard {
    fn drop(&mut self) {
        let mut counts = self.counts.lock().unwrap();
        if let Some(count) = counts.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.ip);
            }
        }
    }
}

impl PreauthIpLimiter {
    pub fn new(max_per_ip: usize) -> Self {
        Self {
            counts: Arc::new(Mutex::new(HashMap::new())),
            max_per_ip: max_per_ip.max(1),
        }
    }

    pub fn try_acquire(&self, ip: IpAddr) -> Option<PreauthIpGuard> {
        let mut counts = self.counts.lock().unwrap();
        let entry = counts.entry(ip).or_insert(0);
        if *entry >= self.max_per_ip {
            return None;
        }
        *entry += 1;
        Some(PreauthIpGuard {
            counts: self.counts.clone(),
            ip,
        })
    }
}

pub struct PreauthPermit {
    _global: OwnedSemaphorePermit,
    _per_ip: PreauthIpGuard,
}

impl PreauthPermit {
    pub fn new(global: OwnedSemaphorePermit, per_ip: PreauthIpGuard) -> Self {
        Self {
            _global: global,
            _per_ip: per_ip,
        }
    }
}

/// Process admission pools. Permits cover pending, active and draining owners.
pub struct ServerRuntime {
    pub cloud_rules: Arc<crate::cloud_rules::LiveCloudRules>,
    pub limits: ServerLimits,
    pub egress_policy: EgressPolicy,
    pub tcp_connections: Arc<Semaphore>,
    pub outbound_sockets: Arc<Semaphore>,
    /// Shared weighted memory pool, in KiB: weighted by socket type.
    pub outbound_memory: Arc<Semaphore>,
    pub dns_pending: Arc<Semaphore>,
    pub tunnel_streams: Arc<Semaphore>,
    pub transport_connections: Arc<Semaphore>,
    transport_memory: Arc<Semaphore>,
    pub pools: std::sync::Mutex<crate::tcp_pool::Pools>,
    pub logical_sessions: Arc<Semaphore>,
    pub auth_failures: Mutex<LruMap<IpAddr, (u32, Instant)>>,
}

impl ServerRuntime {
    pub fn new(limits: ServerLimits) -> Arc<Self> {
        Self::with_clients(limits, 8)
    }

    pub fn with_egress(limits: ServerLimits, egress_policy: EgressPolicy) -> Arc<Self> {
        Self::with_clients_and_egress(limits, 8, egress_policy)
    }

    pub fn with_clients(limits: ServerLimits, clients: usize) -> Arc<Self> {
        Self::with_clients_and_egress(limits, clients, EgressPolicy::client_direct())
    }

    pub fn with_clients_and_egress(
        limits: ServerLimits,
        clients: usize,
        egress_policy: EgressPolicy,
    ) -> Arc<Self> {
        Self::with_cloud_rules(limits, clients, egress_policy, Default::default())
    }

    pub fn with_cloud_rules(
        mut limits: ServerLimits,
        clients: usize,
        egress_policy: EgressPolicy,
        cloud_rules: Arc<crate::cloud_rules::LiveCloudRules>,
    ) -> Arc<Self> {
        // Fair per-session ceiling, leaving two physical slots for handshakes.
        // The global listener semaphore remains the final admission authority.
        let share = (limits.max_transport_connections as usize).saturating_sub(2) / clients.max(1);
        limits.capabilities.max_tcp_channels = limits
            .capabilities
            .max_tcp_channels
            .min(share.saturating_sub(1) as u32);
        Arc::new(Self {
            cloud_rules,
            pools: Default::default(),
            egress_policy,
            logical_sessions: Arc::new(Semaphore::new(clients.max(1))),
            tcp_connections: Arc::new(Semaphore::new(limits.max_tcp_connections as usize)),
            outbound_sockets: Arc::new(Semaphore::new(limits.max_outbound_sockets as usize)),
            outbound_memory: Arc::new(Semaphore::new(
                (limits.resources.outbound_memory_bytes.saturating_sub(
                    u64::from(limits.max_dns_pending) * dodo_core::capacity::DNS_PENDING_BYTES,
                ) / 1024)
                    .min(Semaphore::MAX_PERMITS as u64) as usize,
            )),
            dns_pending: Arc::new(Semaphore::new(limits.max_dns_pending as usize)),
            tunnel_streams: Arc::new(Semaphore::new(limits.max_tunnel_streams as usize)),
            transport_memory: Arc::new(Semaphore::new(
                (limits.resources.transport_memory_bytes / 1024).min(Semaphore::MAX_PERMITS as u64)
                    as usize,
            )),
            transport_connections: Arc::new(Semaphore::new(
                limits.max_transport_connections as usize,
            )),
            auth_failures: Mutex::new(LruMap::new(AUTH_FAIL_CACHE_CAPACITY)),
            limits,
        })
    }

    /// Acquire both resources before starting any handshake. Failed memory
    /// admission returns the physical slot immediately.
    pub fn try_transport(
        &self,
        mode: dodo_core::profile::TransportMode,
    ) -> Option<[OwnedSemaphorePermit; 2]> {
        use dodo_core::profile::TransportMode;
        let bytes = match mode {
            TransportMode::TlsTcp => self.limits.transport_reservation_bytes,
            TransportMode::Quic => self.limits.quic_reservation_bytes,
        };
        let physical = self
            .transport_connections
            .clone()
            .try_acquire_owned()
            .ok()?;
        let memory = self
            .transport_memory
            .clone()
            .try_acquire_many_owned(bytes.div_ceil(1024) as u32)
            .ok()?;
        Some([physical, memory])
    }

    pub fn is_auth_rate_limited(&self, ip: IpAddr) -> bool {
        self.is_auth_rate_limited_at(ip, Instant::now())
    }

    pub fn is_auth_rate_limited_at(&self, ip: IpAddr, now: Instant) -> bool {
        let mut failures = self.auth_failures.lock().unwrap();
        let Some(&(count, ts)) = failures.peek(&ip) else {
            return false;
        };
        if count >= AUTH_FAIL_LIMIT {
            if now.saturating_duration_since(ts) < AUTH_FAIL_WINDOW {
                return true;
            }
            failures.remove(&ip);
        }
        false
    }

    pub fn record_auth_failure(&self, ip: IpAddr) {
        self.record_auth_failure_at(ip, Instant::now());
    }

    pub fn record_auth_failure_at(&self, ip: IpAddr, now: Instant) {
        let mut failures = self.auth_failures.lock().unwrap();
        if let Some((count, ts)) = failures.get_mut(&ip) {
            if now.saturating_duration_since(*ts) >= AUTH_FAIL_WINDOW {
                *count = 1;
                *ts = now;
            } else {
                *count = count.saturating_add(1);
                if *count == AUTH_FAIL_LIMIT {
                    *ts = now;
                }
            }
        } else {
            failures.insert(ip, (1, now));
        }
    }

    pub fn clear_auth_failures(&self, ip: IpAddr) {
        self.auth_failures.lock().unwrap().remove(&ip);
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn shared_socket_pool_counts_pending_tcp_and_multiple_udp_instances() {
        use dodo_core::{
            TCP_SYN, TcpRelay, TcpV4Packet, UdpNat, UdpV4Packet, build_tcp_v4, build_udp_v4,
        };
        use std::{net::Ipv4Addr, time::Duration};
        use tokio::{
            net::{TcpListener, UdpSocket},
            sync::mpsc,
            time::timeout,
        };
        let local = dodo_core::capacity::Resources {
            memory_bytes: 1024 * 1024 * 1024,
            fd_soft: 8192,
            fd_open: 32,
        };
        let mut limits = dodo_core::capacity::ServerCapacity::default().resolve(&local);
        limits.max_outbound_sockets = 1;
        limits.max_tcp_connections = 1;
        let runtime = super::ServerRuntime::new(limits);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, mut replies) = mpsc::channel(8);
        let tcp = TcpRelay::with_connection_budget(tx.clone(), runtime.tcp_connections.clone())
            .with_shared_socket_budget(runtime.outbound_sockets.clone());
        let udp_a = UdpNat::with_socket_budget(tx.clone(), runtime.outbound_sockets.clone());
        let udp_b = UdpNat::with_socket_budget(tx, runtime.outbound_sockets.clone());
        let syn = build_tcp_v4(&TcpV4Packet {
            src: Ipv4Addr::new(10, 0, 0, 2),
            dst: Ipv4Addr::LOCALHOST,
            src_port: 40001,
            dst_port: listener.local_addr().unwrap().port(),
            seq: 1,
            ack: 0,
            flags: TCP_SYN,
            window: 65535,
            payload: vec![],
        })
        .unwrap();
        let datagram = build_udp_v4(&UdpV4Packet {
            src: Ipv4Addr::new(10, 0, 0, 2),
            dst: Ipv4Addr::LOCALHOST,
            src_port: 40002,
            dst_port: remote.local_addr().unwrap().port(),
            payload: b"live".to_vec(),
        })
        .unwrap();
        tcp.handle_ip(&syn).await.unwrap();
        assert_eq!(
            runtime.outbound_sockets.available_permits(),
            0,
            "pending TCP must reserve before dialing"
        );
        udp_a.handle_ip(&datagram).await.unwrap();
        assert_eq!(udp_a.flow_count().await, 0);
        let (_accepted, _) = timeout(Duration::from_secs(1), listener.accept())
            .await
            .unwrap()
            .unwrap();
        timeout(Duration::from_secs(1), replies.recv())
            .await
            .unwrap()
            .unwrap();
        drop(tcp);
        timeout(Duration::from_secs(1), async {
            while runtime.outbound_sockets.available_permits() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        udp_a.handle_ip(&datagram).await.unwrap();
        udp_b.handle_ip(&datagram).await.unwrap();
        assert_eq!(
            udp_b.flow_count().await,
            0,
            "separate stream NATs must share the process ceiling"
        );
        let mut buf = [0; 32];
        let (_, mapped) = timeout(Duration::from_secs(1), remote.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        // Exhaustion refuses only a new owner; admitted UDP can still exchange data.
        remote.send_to(b"healthy", mapped).await.unwrap();
        let reply = timeout(Duration::from_secs(1), replies.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dodo_core::parse_udp_v4(&reply).unwrap().payload, b"healthy");
        udp_a.shutdown_and_wait().await;
        assert_eq!(runtime.outbound_sockets.available_permits(), 1);
        udp_b.handle_ip(&datagram).await.unwrap();
        udp_b.shutdown_and_wait().await;
        assert_eq!(runtime.outbound_sockets.available_permits(), 1);
        assert_eq!(runtime.tcp_connections.available_permits(), 1);
    }

    #[test]
    fn mixed_transports_share_memory_and_release_both_permits() {
        use dodo_core::{capacity::*, profile::TransportMode::*};
        let local = Resources {
            memory_bytes: 1024 * MIB,
            fd_soft: 65536,
            fd_open: 32,
        };
        let runtime = super::ServerRuntime::with_clients(
            ServerCapacity::default().resolve_for_clients(&local, 8),
            8,
        );
        let mut live = Vec::new();
        let mut used = 0;
        for _ in 0..8 {
            live.push(runtime.try_transport(Quic).unwrap());
            used += runtime.limits.quic_reservation_bytes;
        }
        while let Some(p) = runtime.try_transport(TlsTcp) {
            live.push(p);
            used += runtime.limits.transport_reservation_bytes;
        }
        let budget = runtime.limits.resources.transport_memory_bytes;
        assert!(used <= budget && used + runtime.limits.transport_reservation_bytes > budget);
        assert!(runtime.transport_connections.available_permits() > 0);
        drop(live);
        assert_eq!(
            runtime.transport_memory.available_permits() as u64 * 1024,
            budget
        );
        assert_eq!(
            runtime.transport_connections.available_permits(),
            runtime.limits.max_transport_connections as usize
        );
    }

    #[test]
    fn advertised_channels_fit_all_logical_sessions_and_reserved_connections() {
        let local = dodo_core::capacity::Resources {
            memory_bytes: 8 * 1024 * 1024 * 1024,
            fd_soft: 8192,
            fd_open: 32,
        };
        let limits = dodo_core::capacity::ServerCapacity {
            max_tcp_channels: Some(64),
            ..Default::default()
        }
        .resolve_for_clients(&local, 32);
        let runtime = super::ServerRuntime::with_clients(limits.clone(), 32);
        assert!(
            32 * (runtime.limits.capabilities.max_tcp_channels + 1) + 2
                <= runtime.limits.max_transport_connections
        );
        let scarce = super::ServerRuntime::with_clients(limits, 1024);
        assert_eq!(scarce.limits.capabilities.max_tcp_channels, 0);
    }
}
