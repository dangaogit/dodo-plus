use dodo_core::{Mode, capacity::ClientCapacity, profile::TransportMode};
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum MobileError {
    #[error("invalid profile: {message}")]
    InvalidProfile { message: String },
    #[error("invalid rules: {message}")]
    InvalidRules { message: String },
    #[error("not configured: {message}")]
    NotConfigured { message: String },
    #[error("authentication required: {message}")]
    AuthRequired { message: String },
    #[error("transport error: {message}")]
    Transport { message: String },
    #[error("tun error: {message}")]
    Tun { message: String },
    #[error("internal error: {message}")]
    Internal { message: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MobileRoutingMode {
    Rule,
    Global,
    Off,
}
impl From<MobileRoutingMode> for Mode {
    fn from(value: MobileRoutingMode) -> Self {
        match value {
            MobileRoutingMode::Rule => Self::Rule,
            MobileRoutingMode::Global => Self::Global,
            MobileRoutingMode::Off => Self::Off,
        }
    }
}
impl From<Mode> for MobileRoutingMode {
    fn from(value: Mode) -> Self {
        match value {
            Mode::Rule => Self::Rule,
            Mode::Global => Self::Global,
            Mode::Off => Self::Off,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MobileTransportMode {
    Quic,
    TlsTcp,
}
impl From<MobileTransportMode> for TransportMode {
    fn from(value: MobileTransportMode) -> Self {
        match value {
            MobileTransportMode::Quic => Self::Quic,
            MobileTransportMode::TlsTcp => Self::TlsTcp,
        }
    }
}
impl From<TransportMode> for MobileTransportMode {
    fn from(value: TransportMode) -> Self {
        match value {
            TransportMode::Quic => Self::Quic,
            TransportMode::TlsTcp => Self::TlsTcp,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MobileConnPhase {
    NoConfig,
    Disconnected,
    Connecting,
    Connected,
    Holding,
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileIpv4Prefix {
    pub addr: String,
    pub prefix_len: u8,
}
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileTunSpec {
    pub local_ipv4: String,
    pub prefix_len: u8,
    pub peer_dns_ipv4: String,
    pub mtu: u32,
    pub include_routes: Vec<MobileIpv4Prefix>,
    pub exclude_routes: Vec<MobileIpv4Prefix>,
    pub capture_ipv6_leak_guard: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileStatusSnapshot {
    pub phase: MobileConnPhase,
    pub routing_mode: MobileRoutingMode,
    pub configured_transport: MobileTransportMode,
    pub active_protocol: Option<String>,
    pub tcp_data_channels: u32,
    pub server_endpoint: Option<String>,
    pub username: Option<String>,
    pub has_password: bool,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub tun_active: bool,
    pub virtual_dns_ip: Option<String>,
    pub last_error: Option<String>,
    pub version: String,
    pub datapath_json: String,
}
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record, serde::Serialize)]
pub struct MobileNetworkUpdate {
    pub network_id: Option<String>,
    pub transport_kind: String,
    pub dns_servers: Vec<String>,
    pub underlying_ipv4_prefixes: Vec<String>,
    pub mtu: Option<u32>,
    pub strict_private_dns: bool,
    pub private_dns_host: Option<String>,
    pub validated: bool,
    pub captive_portal: bool,
    pub metered: bool,
    pub is_droitong: bool,
    pub applied_vpn_summary_json: Option<String>,
    pub path_epoch: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileRuleItem {
    pub kind: String,
    pub payload: String,
    pub policy: String,
}
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileCloudRulesSnapshot {
    pub sync_cloud: bool,
    pub connected: bool,
    pub authenticated: bool,
    pub server_endpoint: Option<String>,
    pub revision: u64,
    pub rules: Vec<MobileRuleItem>,
}
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileDnsHit {
    pub name: String,
    pub suffix: String,
    pub ip: String,
    pub country: Option<String>,
    pub outbound: String,
    pub via_tunnel: bool,
    pub upstream: String,
    pub via: String,
    pub hits: u32,
    pub last_unix: u64,
    pub pinned_suffix: Option<String>,
    pub pinned_outbound: Option<String>,
    pub rule_source: Option<String>,
    pub matched_rule: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileDnsLogSnapshot {
    pub entries: Vec<MobileDnsHit>,
    pub domain_rule_count: u32,
    pub domain_rule_soft: u32,
    pub domain_rule_max: u32,
}
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobilePathTrace {
    pub target: String,
    pub kind: String,
    pub delivery: String,
    pub outbound: String,
    pub ip: Option<String>,
    pub country: Option<String>,
    pub rule_kind: Option<String>,
    pub rule: Option<String>,
    pub rule_source: Option<String>,
    pub dns_via: Option<String>,
    pub dns_via_tunnel: Option<bool>,
    pub elapsed_ms: u64,
    pub error: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileProbeResult {
    pub target: String,
    pub resolved_ip: Option<String>,
    pub elapsed_ms: u64,
    pub ok: bool,
    pub detail: String,
}
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record, Default)]
pub struct MobileCapacityPrefs {
    pub tcp_channels: Option<u32>,
    pub proxy_flows: Option<u32>,
    pub proxy_queue_packets: Option<u32>,
    pub proxy_budget_mib: Option<u32>,
    pub main_queue_packets: Option<u32>,
    pub main_budget_mib: Option<u32>,
    pub stream_window_kib: Option<u32>,
    pub connection_window_mib: Option<u32>,
}
impl From<MobileCapacityPrefs> for ClientCapacity {
    fn from(value: MobileCapacityPrefs) -> Self {
        Self {
            tcp_channels: value.tcp_channels,
            proxy_flows: value.proxy_flows,
            proxy_queue_packets: value.proxy_queue_packets,
            proxy_budget_mib: value.proxy_budget_mib,
            main_queue_packets: value.main_queue_packets,
            main_budget_mib: value.main_budget_mib,
            stream_window_kib: value.stream_window_kib,
            connection_window_mib: value.connection_window_mib,
        }
    }
}
impl From<ClientCapacity> for MobileCapacityPrefs {
    fn from(value: ClientCapacity) -> Self {
        Self {
            tcp_channels: value.tcp_channels,
            proxy_flows: value.proxy_flows,
            proxy_queue_packets: value.proxy_queue_packets,
            proxy_budget_mib: value.proxy_budget_mib,
            main_queue_packets: value.main_queue_packets,
            main_budget_mib: value.main_budget_mib,
            stream_window_kib: value.stream_window_kib,
            connection_window_mib: value.connection_window_mib,
        }
    }
}
impl From<dodo_bridge::control::DnsLogEntry> for MobileDnsHit {
    fn from(value: dodo_bridge::control::DnsLogEntry) -> Self {
        Self {
            name: value.name,
            suffix: value.suffix,
            ip: value.ip,
            country: value.country,
            outbound: value.outbound,
            via_tunnel: value.via_tunnel,
            upstream: value.upstream,
            via: value.via,
            hits: value.hits,
            last_unix: value.last_unix,
            pinned_suffix: value.pinned_suffix,
            pinned_outbound: value.pinned_outbound,
            rule_source: value.rule_source,
            matched_rule: value.matched_rule,
        }
    }
}

#[uniffi::export(callback_interface)]
pub trait MobileSocketProtector: Send + Sync {
    fn protect(&self, fd: i32) -> Result<(), MobileError>;
}
#[uniffi::export(callback_interface)]
pub trait MobileTunProvider: Send + Sync {
    /// Transfers ownership of a detached, raw L3 descriptor to Rust.
    fn establish_tun(&self, spec: MobileTunSpec) -> Result<i32, MobileError>;
    /// Called after the last Rust reference to the descriptor closes.
    fn release_tun(&self);
}
