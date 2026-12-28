//! Negotiated datapath capacity and bounded local resource policy.

use serde::{Deserialize, Serialize};

pub const MIB: u64 = 1024 * 1024;
pub const MOBILE_AUTO_MEMORY_CAP_BYTES: u64 = 1024 * MIB;

pub fn clamp_mobile_memory_bytes(detected: u64) -> u64 {
    detected.min(MOBILE_AUTO_MEMORY_CAP_BYTES)
}

pub const MAX_TCP_CHANNELS: u32 = 64;
pub const MAX_BIDI: u32 = 1024;
pub const CONTROL_STREAMS: u32 = 16;
pub const MAX_PROXY_FLOWS: u32 = MAX_BIDI - CONTROL_STREAMS;

/// Fixed reservation per admitted outbound socket. Covers the TCP actor's
/// fixed TCP stack/ingress/splice buffers (up to ~640 KiB), UDP receive/rebuild buffers, task/table state and
/// bounded DNS transaction state. Kernel/autotuning costs use the separate
/// unallocated half of RAM; this is an admission model, not an RSS guarantee.
pub const OUTBOUND_SOCKET_BYTES: u64 = MIB;
/// Realistic per-UDP-NAT-socket reservation (no 512 KiB smoltcp TCP buffers).
pub const UDP_SOCKET_BYTES: u64 = 128 * 1024;
/// H2 applies this limit per stream, independently of the connection window.
pub const H2_SEND_BUFFER_BYTES: usize = 64 * 1024;
/// Two 32 KiB splice buffers, bounded H2 send queue and task/adapter state.
pub const CONNECT_FLOW_BYTES: u64 = 96 * 1024 + H2_SEND_BUFFER_BYTES as u64;
pub const QUIC_DATAGRAM_BUFFER_BYTES: usize = 1024 * 1024;
pub const DNS_PENDING_BYTES: u64 = 1024;
/// Decode buffer, one packet/encoded reply in flight, H2 send staging and relay
/// bookkeeping. Reply channel slots are reserved separately at maximum IP size.
pub const TUNNEL_STREAM_BASE_BYTES: u64 = 384 * 1024;
pub const MAX_PACKET_BYTES: u64 = 64 * 1024;

/// One sizing envelope; subsystems cannot independently spend total RAM or FDs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResourceBudget {
    pub memory_envelope_bytes: u64,
    pub transport_memory_bytes: u64,
    pub outbound_memory_bytes: u64,
    pub stream_memory_bytes: u64,
    pub fd_headroom: u64,
}
impl ResourceBudget {
    pub fn resolve(local: &Resources) -> Self {
        let memory_envelope_bytes = local.memory_bytes / 2;
        Self {
            memory_envelope_bytes,
            transport_memory_bytes: memory_envelope_bytes * 3 / 8,
            outbound_memory_bytes: memory_envelope_bytes * 3 / 8,
            stream_memory_bytes: memory_envelope_bytes / 4,
            fd_headroom: (local.fd_soft.saturating_mul(4) / 5)
                .saturating_sub(local.fd_open)
                .saturating_sub(64),
        }
    }
}

/// Same finite H2 framing allowance as dodo-transport::Limits. Kept in core so
/// policy can reserve it without introducing a core -> transport dependency.
pub fn h2_frame_reservation(window: u32) -> u64 {
    (u64::from(window) / 2).clamp(32 * 1024, 2 * MIB)
}

/// H2 send staging is charged separately to the CONNECT or packet stream.
fn h2_reservation(window: u32, max_streams: u32) -> u64 {
    u64::from(window) + h2_frame_reservation(window) + 256 * 1024 + u64::from(max_streams) * 1024
}

/// QUIC has independent connection-wide send and receive windows plus two
/// datagram queues. Also used as a conservative common client reservation.
pub fn transport_reservation(window: u32, max_streams: u32) -> u64 {
    2 * u64::from(window)
        + 2 * QUIC_DATAGRAM_BUFFER_BYTES as u64
        + 160 * 1024
        + 256 * 1024
        + u64::from(max_streams) * 1024
}

#[derive(Debug, Clone, Copy)]
pub struct Resources {
    pub memory_bytes: u64,
    pub fd_soft: u64,
    pub fd_open: u64,
}

impl Resources {
    pub fn detect() -> Self {
        let fd = crate::fd_pressure::process_fd_snapshot();
        let memory_bytes = memory_capacity().unwrap_or(512 * MIB);
        #[cfg(target_os = "android")]
        let memory_bytes = clamp_mobile_memory_bytes(memory_bytes);
        Self {
            memory_bytes,
            fd_soft: fd.soft_limit,
            fd_open: fd.open.unwrap_or(64),
        }
    }
}

fn memory_capacity() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        let mut value: u64 = 0;
        let mut size = std::mem::size_of_val(&value);
        // Total physical memory is a stable sizing input; budgets use small
        // fractions of it. This is not a claim to measure free memory.
        let rc = unsafe {
            libc::sysctlbyname(
                c"hw.memsize".as_ptr(),
                (&mut value as *mut u64).cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        (rc == 0 && value > 0).then_some(value)
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let text = std::fs::read_to_string("/proc/meminfo").ok()?;
        let total = text.lines().find_map(|line| {
            line.strip_prefix("MemTotal:")
                .and_then(|s| s.split_whitespace().next()?.parse::<u64>().ok())
        })? * 1024;
        // Respect container limits when they are smaller than host RAM.
        let cgroup = [
            "/sys/fs/cgroup/memory.max",
            "/sys/fs/cgroup/memory/memory.limit_in_bytes",
        ]
        .into_iter()
        .filter_map(|p| std::fs::read_to_string(p).ok()?.trim().parse::<u64>().ok())
        .min();
        Some(cgroup.map_or(total, |n| n.min(total)))
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
        let mut status = MEMORYSTATUSEX {
            dwLength: size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
        (ok != 0 && status.ullTotalPhys > 0).then_some(status.ullTotalPhys)
    }
    #[cfg(not(any(
        windows,
        target_os = "macos",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        None
    }
}

/// Missing fields select automatic sizing. Values are upper bounds, never a
/// promise to exceed the peer's limits or the local resource budget.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ClientCapacity {
    /// User data connections; system channels are additional. None selects 4.
    pub tcp_channels: Option<u32>,
    pub proxy_flows: Option<u32>,
    pub proxy_queue_packets: Option<u32>,
    pub proxy_budget_mib: Option<u32>,
    pub main_queue_packets: Option<u32>,
    pub main_budget_mib: Option<u32>,
    pub stream_window_kib: Option<u32>,
    pub connection_window_mib: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServerCapabilities {
    #[serde(default)]
    pub features: Vec<String>,
    #[serde(default)]
    pub max_tcp_channels: u32,
    pub version: u32,
    pub max_bidi_streams: u32,
    pub max_proxy_flows: u32,
}

impl ServerCapabilities {
    pub fn pong(&self, token: &str) -> String {
        format!(
            "PONG {token}\nCAPACITY {}\n",
            serde_json::to_string(self).expect("capacity JSON")
        )
    }

    pub fn from_pong(reply: &str, token: &str) -> anyhow::Result<Option<Self>> {
        let mut lines = reply.lines();
        anyhow::ensure!(
            lines.next() == Some(format!("PONG {token}").as_str()),
            "invalid PONG token"
        );
        let Some(raw) = lines.find_map(|line| line.strip_prefix("CAPACITY ")) else {
            return Ok(None);
        };
        let caps: Self = serde_json::from_str(raw)?;
        anyhow::ensure!(
            matches!(caps.version, 1 | 2),
            "unsupported capacity version"
        );
        anyhow::ensure!(
            caps.max_tcp_channels <= MAX_TCP_CHANNELS
                && caps.max_bidi_streams >= CONTROL_STREAMS
                && caps.max_proxy_flows <= caps.max_bidi_streams - CONTROL_STREAMS,
            "invalid server capacity"
        );
        Ok(Some(caps))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ServerCapacity {
    pub max_tcp_channels: Option<u32>,
    pub max_bidi_streams: Option<u32>,
    pub max_tcp_connections: Option<u32>,
    pub reply_queue_packets: Option<u32>,
    pub stream_window_kib: Option<u32>,
    pub connection_window_mib: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct ServerLimits {
    pub legacy_proxy_flows: u32,
    pub max_transport_connections: u32,
    pub max_outbound_sockets: u32,
    pub max_dns_pending: u32,
    pub max_tunnel_streams: u32,
    pub resources: ResourceBudget,
    pub transport_reservation_bytes: u64,
    pub quic_reservation_bytes: u64,
    pub stream_reservation_bytes: u64,
    pub capabilities: ServerCapabilities,
    pub max_tcp_connections: u32,
    pub reply_queue_packets: u32,
    pub stream_window_bytes: u32,
    pub connection_window_bytes: u32,
}

impl ServerCapacity {
    pub fn validate(&self) -> anyhow::Result<()> {
        for (name, value, min, max) in [
            (
                "max_bidi_streams",
                self.max_bidi_streams,
                CONTROL_STREAMS + 1,
                MAX_BIDI,
            ),
            (
                "max_tcp_channels",
                self.max_tcp_channels,
                0,
                MAX_TCP_CHANNELS,
            ),
            ("max_tcp_connections", self.max_tcp_connections, 1, 16384),
            ("reply_queue_packets", self.reply_queue_packets, 1, 1024),
            ("stream_window_kib", self.stream_window_kib, 64, 16384),
            ("connection_window_mib", self.connection_window_mib, 1, 64),
        ] {
            validate_range(name, value, min, max)?;
        }
        Ok(())
    }

    pub fn resolve(&self, local: &Resources) -> ServerLimits {
        self.resolve_for_clients(local, 1)
    }

    /// `clients` is an admission ceiling, not a guarantee on tiny machines.
    /// Prefer shrinking automatic/manual windows to refusing every owner when
    /// their total reservation exceeds the transport partition.
    pub fn resolve_for_clients(&self, local: &Resources, clients: usize) -> ServerLimits {
        let resources = ResourceBudget::resolve(local);
        let requested_bidi = self.max_bidi_streams.unwrap_or(MAX_BIDI).min(MAX_BIDI);
        let requested_reply = self.reply_queue_packets.unwrap_or(64).clamp(1, 1024);
        let per_stream_share = resources.stream_memory_bytes / u64::from(requested_bidi.max(1));
        let reply_depth = (per_stream_share.saturating_sub(TUNNEL_STREAM_BASE_BYTES)
            / MAX_PACKET_BYTES)
            .max(8)
            .min(u64::from(requested_reply)) as u32;
        let stream_reservation_bytes =
            TUNNEL_STREAM_BASE_BYTES + u64::from(reply_depth) * MAX_PACKET_BYTES;
        let max_tunnel_streams =
            (resources.stream_memory_bytes / stream_reservation_bytes).min(16384) as u32;
        let effective_bidi = requested_bidi;
        let owner_slots = (clients.max(1) as u64).saturating_add(2);
        // Reserve a healthy receive window floor before allocating stream
        // metadata so 1 GiB hosts do not starve connection windows to 64 KiB.
        let floor_window = if resources.transport_memory_bytes / owner_slots
            >= transport_reservation((2 * MIB) as u32, CONTROL_STREAMS)
        {
            (2 * MIB) as u32
        } else {
            64 * 1024
        };
        let metadata_slots = (resources.transport_memory_bytes / owner_slots)
            .saturating_sub(transport_reservation(floor_window, 0))
            / 1024;
        let mut effective_bidi = effective_bidi.min(metadata_slots.min(u64::from(MAX_BIDI)) as u32);
        if clients >= 16 && local.memory_bytes < 2 * 1024 * MIB {
            effective_bidi = effective_bidi.min(max_tunnel_streams);
        }
        let target_pool_channels = self.max_tcp_channels.unwrap_or(16).min(4);
        let desired_pool_slots = (clients.max(1) as u64)
            .saturating_mul(1 + u64::from(target_pool_channels))
            .saturating_add(2);
        let slot_divisor = if self.connection_window_mib.is_none()
            && target_pool_channels > 0
            && resources.transport_memory_bytes / desired_pool_slots
                >= h2_reservation((2 * MIB) as u32, effective_bidi)
        {
            desired_pool_slots
        } else {
            owner_slots
        };
        let mut connection_window = u64::from(self.connection_window_mib.unwrap_or(16)) * MIB;
        connection_window = connection_window.clamp(64 * 1024, 64 * MIB);
        // At most 1024 iterations, only during startup. The final role's full
        // window and DATA overhead are reserved even during authentication.
        while connection_window > 64 * 1024
            && (h2_reservation(connection_window as u32, effective_bidi)
                > resources.transport_memory_bytes / slot_divisor
                || transport_reservation(connection_window as u32, effective_bidi)
                    > resources.transport_memory_bytes / owner_slots)
        {
            connection_window = connection_window.saturating_sub(64 * 1024).max(64 * 1024);
        }
        let transport_reservation_bytes = h2_reservation(connection_window as u32, effective_bidi);
        let transport_fd_share = resources.fd_headroom / 8;
        let transport_cap = transport_fd_share
            .min(resources.transport_memory_bytes / transport_reservation_bytes)
            .min(4096) as u32;
        let max_dns_pending =
            (resources.outbound_memory_bytes / 8 / DNS_PENDING_BYTES).min(8192) as u32;
        let socket_memory = resources
            .outbound_memory_bytes
            .saturating_sub(u64::from(max_dns_pending) * DNS_PENDING_BYTES);
        let max_outbound_sockets = resources
            .fd_headroom
            .saturating_sub(u64::from(transport_cap))
            .min(socket_memory / CONNECT_FLOW_BYTES)
            .min(16384) as u32;
        let max_tcp_connections = self
            .max_tcp_connections
            .unwrap_or(4096)
            .min(max_outbound_sockets);
        let proxy_flows = requested_bidi
            .saturating_sub(CONTROL_STREAMS)
            .min(max_tcp_connections)
            .min(effective_bidi.saturating_sub(CONTROL_STREAMS));
        let legacy_proxy_flows = proxy_flows
            .min((socket_memory / OUTBOUND_SOCKET_BYTES).min(u64::from(u32::MAX)) as u32)
            .min(max_tunnel_streams.saturating_sub(1));
        let stream_window_bytes = (u64::from(self.stream_window_kib.unwrap_or(4096)) * 1024)
            .min(connection_window) as u32;
        ServerLimits {
            legacy_proxy_flows,
            max_transport_connections: transport_cap,
            max_outbound_sockets,
            max_dns_pending,
            max_tunnel_streams,
            resources,
            transport_reservation_bytes,
            quic_reservation_bytes: transport_reservation(connection_window as u32, effective_bidi),
            stream_reservation_bytes,
            capabilities: ServerCapabilities {
                max_tcp_channels: self
                    .max_tcp_channels
                    .unwrap_or(16)
                    .min(MAX_TCP_CHANNELS)
                    .min(transport_cap.saturating_sub(1))
                    .min(connection_window as u32 / (64 * 1024)),
                features: vec!["h3".into()],
                version: 2,
                max_bidi_streams: proxy_flows + CONTROL_STREAMS,
                max_proxy_flows: proxy_flows,
            },
            max_tcp_connections,
            reply_queue_packets: reply_depth,
            stream_window_bytes,
            connection_window_bytes: connection_window as u32,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientLimits {
    pub tcp_channels: u32,
    pub transport_connections: u32,
    pub transport_streams: u32,
    pub direct_sockets: u32,
    pub direct_reply_queue_packets: u32,
    pub peer_tcp_channels: u32,
    pub proxy_flows: u32,
    pub proxy_queue_packets: u32,
    pub proxy_budget_bytes: u32,
    pub main_queue_packets: u32,
    pub main_budget_bytes: u32,
    pub stream_window_bytes: u32,
    pub connection_window_bytes: u32,
    pub peer_max_bidi: u32,
    pub peer_proxy_flows: u32,
    pub local_flow_cap: u32,
    pub server_advertised: bool,
}

impl ClientLimits {
    /// Local CONNECT termination owns the smoltcp buffers previously held by
    /// the server. Keep its reservation separate from DIRECT's partition.
    pub fn for_tcp_connect(mut self, local: &Resources) -> Self {
        let memory = ResourceBudget::resolve(local)
            .stream_memory_bytes
            .saturating_sub(u64::from(self.proxy_budget_bytes) + u64::from(self.main_budget_bytes));
        self.local_flow_cap = self
            .local_flow_cap
            .min((memory / OUTBOUND_SOCKET_BYTES) as u32);
        self.proxy_flows = self.proxy_flows.min(self.local_flow_cap);
        self
    }
}

impl ClientCapacity {
    pub fn validate(&self) -> anyhow::Result<()> {
        for (name, value, min, max) in [
            ("tcp_channels", self.tcp_channels, 1, MAX_TCP_CHANNELS),
            ("proxy_flows", self.proxy_flows, 1, MAX_PROXY_FLOWS),
            ("proxy_queue_packets", self.proxy_queue_packets, 1, 256),
            ("proxy_budget_mib", self.proxy_budget_mib, 1, 128),
            ("main_queue_packets", self.main_queue_packets, 1, 1024),
            ("main_budget_mib", self.main_budget_mib, 1, 16),
            ("stream_window_kib", self.stream_window_kib, 64, 16384),
            ("connection_window_mib", self.connection_window_mib, 1, 64),
        ] {
            validate_range(name, value, min, max)?;
        }
        Ok(())
    }

    pub fn resolve(&self, local: &Resources, peer: Option<&ServerCapabilities>) -> ClientLimits {
        let memory = local.memory_bytes;
        let resources = ResourceBudget::resolve(local);
        let peer_max_bidi = peer.map_or(256, |p| p.max_bidi_streams.min(MAX_BIDI));
        let peer_proxy_flows = peer
            .map_or(240, |p| p.max_proxy_flows)
            .min(peer_max_bidi.saturating_sub(CONTROL_STREAMS));
        let proxy_budget_cap = (memory / 32).clamp(4 * MIB, 128 * MIB);
        let proxy_auto = (memory / 128).clamp(4 * MIB, 64 * MIB);
        let proxy_budget_bytes = self
            .proxy_budget_mib
            .map_or(proxy_auto, |n| u64::from(n) * MIB)
            .clamp(MIB, proxy_budget_cap) as u32;
        let main_budget_bytes = self
            .main_budget_mib
            .map_or(MIB, |n| u64::from(n) * MIB)
            .clamp(MIB, (memory / 128).clamp(MIB, 16 * MIB)) as u32;
        let auto_stream_window = if memory >= 4 * 1024 * MIB {
            8 * MIB
        } else {
            4 * MIB
        };
        let auto_connection_window = if memory >= 4 * 1024 * MIB {
            32 * MIB
        } else {
            16 * MIB
        };
        let stream_window_bytes =
            self.stream_window_kib
                .map_or(auto_stream_window, |n| u64::from(n) * 1024)
                .clamp(64 * 1024, (memory / 128).clamp(64 * 1024, 16 * MIB)) as u32;
        let connection_window_bytes =
            self.connection_window_mib
                .map_or(auto_connection_window, |n| u64::from(n) * MIB)
                .clamp(MIB, (memory / 32).clamp(MIB, 64 * MIB)) as u32;
        // Reply slots carry complete raw IP packets, so reserve their worst
        // case even for small DNS packets. The remaining outbound partition is
        // shared by DIRECT TCP pending/active/draining and UDP sockets.
        let direct_reply_queue_packets =
            (resources.outbound_memory_bytes / 16 / MAX_PACKET_BYTES).min(32) as u32;
        let direct_queue_bytes = u64::from(direct_reply_queue_packets) * MAX_PACKET_BYTES;
        let direct_sockets = (resources
            .outbound_memory_bytes
            .saturating_sub(direct_queue_bytes)
            / OUTBOUND_SOCKET_BYTES)
            .min(
                resources
                    .fd_headroom
                    .saturating_sub(u64::from(MAX_TCP_CHANNELS) + 1),
            )
            .min(16384) as u32;
        let queue_memory = resources.stream_memory_bytes;
        let proxy_budget_bytes = u64::from(proxy_budget_bytes).min(queue_memory / 4) as u32;
        let main_budget_bytes = u64::from(main_budget_bytes).min(queue_memory / 8) as u32;
        let local_flow_cap = (queue_memory
            .saturating_sub(u64::from(proxy_budget_bytes) + u64::from(main_budget_bytes))
            / TUNNEL_STREAM_BASE_BYTES)
            .min(u64::from(MAX_PROXY_FLOWS)) as u32;
        let transport_streams = local_flow_cap.saturating_add(CONTROL_STREAMS).min(MAX_BIDI);
        let mut connection_window_bytes = connection_window_bytes;
        while connection_window_bytes > 64 * 1024
            && transport_reservation(connection_window_bytes, transport_streams)
                > resources.transport_memory_bytes
        {
            connection_window_bytes = connection_window_bytes
                .saturating_sub(64 * 1024)
                .max(64 * 1024);
        }
        let transport_slots = (resources.transport_memory_bytes
            / transport_reservation(connection_window_bytes, transport_streams))
        .min(resources.fd_headroom.min(u64::from(MAX_TCP_CHANNELS) + 1))
            as u32;
        ClientLimits {
            transport_connections: transport_slots,
            transport_streams,
            direct_sockets,
            direct_reply_queue_packets,
            tcp_channels: self
                .tcp_channels
                .unwrap_or(4)
                .min(transport_slots.saturating_sub(1))
                .min(peer.map_or(0, |p| p.max_tcp_channels))
                .min(connection_window_bytes / (64 * 1024))
                .min(
                    local
                        .fd_soft
                        .saturating_sub(local.fd_open)
                        .saturating_sub(32)
                        .min(u64::from(MAX_TCP_CHANNELS)) as u32,
                ),
            peer_tcp_channels: peer.map_or(0, |p| p.max_tcp_channels),
            proxy_flows: self
                .proxy_flows
                .unwrap_or(MAX_PROXY_FLOWS)
                .min(local_flow_cap)
                .min(peer_proxy_flows),
            proxy_queue_packets: self.proxy_queue_packets.unwrap_or(64).clamp(1, 256),
            proxy_budget_bytes,
            main_queue_packets: self.main_queue_packets.unwrap_or(256).clamp(1, 1024),
            main_budget_bytes,
            stream_window_bytes: stream_window_bytes.min(connection_window_bytes),
            connection_window_bytes,
            peer_max_bidi,
            peer_proxy_flows,
            local_flow_cap,
            server_advertised: peer.is_some(),
        }
    }
}

fn validate_range(name: &str, value: Option<u32>, min: u32, max: u32) -> anyhow::Result<()> {
    if let Some(n) = value {
        anyhow::ensure!(
            (min..=max).contains(&n),
            "{name} must be {min}..={max}, or null for automatic"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mobile_sizing_caps_ram_and_respects_explicit_limits() {
        assert_eq!(clamp_mobile_memory_bytes(512 * MIB), 512 * MIB);
        let mobile = Resources {
            memory_bytes: clamp_mobile_memory_bytes(16 * 1024 * MIB),
            fd_soft: 65536,
            fd_open: 32,
        };
        assert_eq!(mobile.memory_bytes, 1024 * MIB);
        let auto = ClientCapacity::default();
        assert_eq!(
            auto.resolve(&mobile, None),
            auto.resolve(
                &Resources {
                    memory_bytes: 1024 * MIB,
                    ..mobile
                },
                None
            )
        );
        let mut manual = ClientCapacity {
            proxy_flows: Some(12),
            proxy_budget_mib: Some(128),
            stream_window_kib: Some(256),
            ..Default::default()
        };
        manual.validate().unwrap();
        let limits = manual.resolve(&mobile, None);
        assert_eq!(limits.proxy_flows, 12);
        assert_eq!(limits.stream_window_bytes, 256 * 1024);
        assert_eq!(u64::from(limits.proxy_budget_bytes), 32 * MIB);
        manual.proxy_budget_mib = Some(129);
        assert!(manual.validate().is_err());
    }

    #[test]
    fn connect_capacity_is_not_limited_by_legacy_packet_queues() {
        let limits = ServerCapacity::default().resolve(&Resources {
            memory_bytes: 1024 * MIB,
            fd_soft: 65536,
            fd_open: 32,
        });
        assert!(limits.capabilities.max_proxy_flows > limits.legacy_proxy_flows);
        assert!(
            u64::from(limits.legacy_proxy_flows) * OUTBOUND_SOCKET_BYTES
                <= limits.resources.outbound_memory_bytes
        );
        assert!(
            u64::from(limits.capabilities.max_proxy_flows) * CONNECT_FLOW_BYTES
                <= limits.resources.outbound_memory_bytes
        );
    }

    #[test]
    fn connect_local_stacks_stay_in_stream_partition_without_spending_direct_budget() {
        let local = Resources {
            memory_bytes: 1024 * MIB,
            fd_soft: 8192,
            fd_open: 32,
        };
        let packet = ClientCapacity::default().resolve(&local, None);
        let connect = packet.clone().for_tcp_connect(&local);
        assert!(connect.proxy_flows < packet.proxy_flows);
        assert_eq!(connect.direct_sockets, packet.direct_sockets);
        assert!(
            u64::from(connect.local_flow_cap) * OUTBOUND_SOCKET_BYTES
                + u64::from(connect.proxy_budget_bytes)
                + u64::from(connect.main_budget_bytes)
                <= ResourceBudget::resolve(&local).stream_memory_bytes
        );
    }

    #[test]
    fn capacity_v2_requires_legacy_v1_envelope() {
        #[derive(serde::Deserialize)]
        struct V1 {
            version: u32,
            max_bidi_streams: u32,
            max_proxy_flows: u32,
        }
        let caps = ServerCapabilities {
            version: 2,
            features: vec!["h3".into()],
            max_tcp_channels: 4,
            max_bidi_streams: 1024,
            max_proxy_flows: 1008,
        };
        let reply = caps.pong("test");
        assert_eq!(
            ServerCapabilities::from_pong(&reply, "test")
                .unwrap()
                .unwrap(),
            caps
        );
        let old: V1 = serde_json::from_str(
            reply
                .lines()
                .nth(1)
                .unwrap()
                .strip_prefix("CAPACITY ")
                .unwrap(),
        )
        .unwrap();
        // Frozen v1 readers explicitly require version == 1; serde alone is not compatibility.
        assert_ne!(old.version, 1);
        let mut compatible = caps.clone();
        compatible.version = 1;
        let old: V1 = serde_json::from_str(&serde_json::to_string(&compatible).unwrap()).unwrap();
        assert_eq!(old.version, 1);
        assert_eq!((old.max_bidi_streams, old.max_proxy_flows), (1024, 1008));
        assert_eq!(
            ServerCapabilities::from_pong(&compatible.pong("test"), "test")
                .unwrap()
                .unwrap()
                .features,
            vec!["h3"]
        );
    }

    #[test]
    fn server_partitions_one_envelope_and_reserves_each_stream() {
        let local = Resources {
            memory_bytes: 1024 * MIB,
            fd_soft: 65536,
            fd_open: 32,
        };
        let limits = ServerCapacity::default().resolve_for_clients(&local, 32);
        let budget = &limits.resources;
        assert_eq!(budget.memory_envelope_bytes, local.memory_bytes / 2);
        assert!(
            budget.transport_memory_bytes
                + budget.outbound_memory_bytes
                + budget.stream_memory_bytes
                <= budget.memory_envelope_bytes
        );
        assert!(
            u64::from(limits.max_transport_connections) * limits.transport_reservation_bytes
                <= budget.transport_memory_bytes
        );
        assert!(
            u64::from(limits.max_outbound_sockets) * CONNECT_FLOW_BYTES
                + u64::from(limits.max_dns_pending) * DNS_PENDING_BYTES
                <= budget.outbound_memory_bytes
        );
        assert!(
            u64::from(limits.max_tunnel_streams) * limits.stream_reservation_bytes
                <= budget.stream_memory_bytes
        );
        assert!(
            u64::from(limits.max_transport_connections + limits.max_outbound_sockets)
                <= budget.fd_headroom
        );
        assert!(
            limits.max_transport_connections >= 34,
            "32 owners and handshake reserve should fit 1GiB"
        );
        assert!(limits.max_tunnel_streams > 100);
        assert_eq!(limits.reply_queue_packets, 8);
        assert!(limits.capabilities.max_proxy_flows <= limits.max_tunnel_streams.saturating_sub(1));
    }

    #[test]
    fn one_gib_eight_client_server_retains_multi_mib_windows_and_tcp_pool() {
        let local = Resources {
            memory_bytes: 1024 * MIB,
            fd_soft: 65536,
            fd_open: 32,
        };
        let limits = ServerCapacity::default().resolve_for_clients(&local, 8);
        assert!(
            limits.quic_reservation_bytes
                >= 2 * u64::from(limits.connection_window_bytes)
                    + 2 * QUIC_DATAGRAM_BUFFER_BYTES as u64
        );
        assert!(limits.quic_reservation_bytes * 10 <= limits.resources.transport_memory_bytes);
        assert!(
            limits.connection_window_bytes >= (2 * MIB) as u32,
            "1 GiB / 8-client server must not collapse window to 64 KiB: {}",
            limits.connection_window_bytes
        );
        assert!(
            limits.stream_window_bytes >= (2 * MIB) as u32,
            "stream window too small: {}",
            limits.stream_window_bytes
        );
        assert!(
            limits.max_transport_connections >= 8 * 5 + 2,
            "must admit 8 clients with 4 H2 data channels each: {}",
            limits.max_transport_connections
        );
    }

    #[test]
    fn tiny_resources_and_manual_overrides_never_create_capacity() {
        for memory in [0, 1024, MIB, 16 * MIB] {
            let local = Resources {
                memory_bytes: memory,
                fd_soft: 64,
                fd_open: 64,
            };
            let limits = ServerCapacity {
                max_tcp_connections: Some(16384),
                reply_queue_packets: Some(1024),
                connection_window_mib: Some(64),
                ..Default::default()
            }
            .resolve_for_clients(&local, 32);
            assert_eq!(limits.max_transport_connections, 0);
            assert_eq!(limits.max_outbound_sockets, 0);
            assert_eq!(limits.max_tcp_connections, 0);
            assert!(
                u64::from(limits.max_tunnel_streams) * limits.stream_reservation_bytes
                    <= limits.resources.stream_memory_bytes
            );
        }
    }

    #[test]
    fn client_direct_transports_and_queues_share_one_memory_envelope() {
        for memory in [0, MIB, 64 * MIB, 128 * MIB, 1024 * MIB, 8 * 1024 * MIB] {
            let local = Resources {
                memory_bytes: memory,
                fd_soft: 2560,
                fd_open: 32,
            };
            let limits = ClientCapacity {
                tcp_channels: Some(64),
                proxy_budget_mib: Some(128),
                main_budget_mib: Some(16),
                ..Default::default()
            }
            .resolve(&local, None);
            let budget = ResourceBudget::resolve(&local);
            let direct = u64::from(limits.direct_sockets) * OUTBOUND_SOCKET_BYTES
                + u64::from(limits.direct_reply_queue_packets) * MAX_PACKET_BYTES;
            let flows = u64::from(limits.local_flow_cap) * TUNNEL_STREAM_BASE_BYTES
                + u64::from(limits.proxy_budget_bytes)
                + u64::from(limits.main_budget_bytes);
            assert!(direct <= budget.outbound_memory_bytes);
            assert!(flows <= budget.stream_memory_bytes);
            assert!(
                u64::from(limits.transport_connections)
                    * transport_reservation(
                        limits.connection_window_bytes,
                        limits.transport_streams
                    )
                    <= budget.transport_memory_bytes
            );
            assert!(
                u64::from(limits.direct_sockets + limits.transport_connections)
                    <= budget.fd_headroom
            );
            if memory == 0 {
                assert_eq!(limits.proxy_flows, 0);
                assert_eq!(limits.transport_connections, 0);
            }
        }
    }

    #[test]
    fn tcp_channels_are_bounded_and_legacy_capabilities_default_to_zero() {
        let local = Resources {
            memory_bytes: 8 * 1024 * MIB,
            fd_soft: 8192,
            fd_open: 32,
        };
        let caps = ServerCapacity {
            max_tcp_channels: Some(7),
            ..Default::default()
        }
        .resolve(&local)
        .capabilities;
        assert_eq!(caps.max_tcp_channels, 7);
        assert_eq!(
            ClientCapacity::default()
                .resolve(&local, Some(&caps))
                .tcp_channels,
            4
        );
        assert_eq!(
            ClientCapacity {
                tcp_channels: Some(64),
                ..Default::default()
            }
            .resolve(&local, Some(&caps))
            .tcp_channels,
            7
        );
        assert!(
            ClientCapacity {
                tcp_channels: Some(0),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            ClientCapacity {
                tcp_channels: Some(65),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            ServerCapacity {
                max_tcp_channels: Some(65),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        let old = ServerCapabilities::from_pong(
            "PONG x\nCAPACITY {\"version\":1,\"max_bidi_streams\":256,\"max_proxy_flows\":240}\n",
            "x",
        )
        .unwrap()
        .unwrap();
        assert_eq!(old.max_tcp_channels, 0);
        let poor = Resources {
            fd_soft: 100,
            fd_open: 10,
            ..local
        };
        assert_eq!(
            ServerCapacity::default()
                .resolve(&poor)
                .capabilities
                .max_tcp_channels,
            0
        );
    }

    #[test]
    fn client_uses_server_capacity_and_falls_back_for_legacy_peers() {
        let local = Resources {
            memory_bytes: 8 * 1024 * 1024 * 1024,
            fd_soft: 4096,
            fd_open: 32,
        };
        let prefs = ClientCapacity::default();
        let modern = ServerCapabilities {
            max_tcp_channels: 0,
            features: Vec::new(),
            version: 1,
            max_bidi_streams: 1024,
            max_proxy_flows: 1008,
        };
        assert_eq!(prefs.resolve(&local, Some(&modern)).proxy_flows, 1008);
        assert_eq!(prefs.resolve(&local, None).proxy_flows, 240);
    }

    #[test]
    fn manual_values_are_validated_and_clamped_to_resources_and_peer() {
        let local = Resources {
            memory_bytes: 128 * MIB,
            fd_soft: 256,
            fd_open: 32,
        };
        let prefs: ClientCapacity = serde_json::from_str(
            r#"{"proxy_flows":1008,"proxy_budget_mib":128,"proxy_queue_packets":32}"#,
        )
        .unwrap();
        prefs.validate().unwrap();
        let peer = ServerCapabilities {
            max_tcp_channels: 0,
            features: Vec::new(),
            version: 1,
            max_bidi_streams: 80,
            max_proxy_flows: 64,
        };
        let actual = prefs.resolve(&local, Some(&peer));
        assert!(actual.proxy_flows > 0 && actual.proxy_flows <= 64);
        assert_eq!(actual.proxy_budget_bytes, 4 * 1024 * 1024);
        assert_eq!(actual.proxy_queue_packets, 32);
        assert!(
            ClientCapacity {
                proxy_flows: Some(0),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            ClientCapacity {
                proxy_flows: Some(1009),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            ClientCapacity {
                stream_window_kib: Some(63),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn server_reserves_fds_and_advertises_its_actual_transport_cap() {
        let local = Resources {
            memory_bytes: 8 * 1024 * MIB,
            fd_soft: 1024,
            fd_open: 100,
        };
        let limits = ServerCapacity::default().resolve(&local);
        // Transport memory is a partition, never a second use of total RAM.
        assert!(limits.max_transport_connections > 0);
        assert_eq!(
            limits.max_tcp_connections + limits.max_transport_connections,
            655
        );
        assert_eq!(
            limits.capabilities.max_proxy_flows,
            limits.max_tcp_connections
        );
        assert_eq!(
            limits.capabilities.max_bidi_streams,
            limits.max_tcp_connections + CONTROL_STREAMS
        );
        let rich = Resources {
            fd_soft: 65536,
            ..local
        };
        assert_eq!(
            ServerCapacity::default()
                .resolve(&rich)
                .capabilities
                .max_bidi_streams,
            1024
        );
    }

    #[test]
    fn pong_capabilities_are_optional_bounded_and_token_checked() {
        assert_eq!(
            ServerCapabilities::from_pong("PONG abc\n", "abc").unwrap(),
            None
        );
        assert!(ServerCapabilities::from_pong("PONG wrong\n", "abc").is_err());
        let caps = ServerCapabilities {
            max_tcp_channels: 0,
            features: Vec::new(),
            version: 1,
            max_bidi_streams: 1024,
            max_proxy_flows: 1008,
        };
        let reply = caps.pong("abc");
        assert!(reply.starts_with("PONG abc\n"));
        assert_eq!(
            ServerCapabilities::from_pong(&reply, "abc").unwrap(),
            Some(caps)
        );
        assert!(ServerCapabilities::from_pong("PONG abc\nCAPACITY {\"version\":1,\"max_bidi_streams\":20,\"max_proxy_flows\":1008}\n", "abc").is_err());
    }
}
