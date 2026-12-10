use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const HELPER_VERSION: u32 = 0;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HelperRequest {
    Hello {
        helper: u32,
    },
    Ping,
    CreateTun {
        /// utun MTU (P1-3). Absent → helper env / 1380.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mtu: Option<u32>,
    },
    DestroyTun,
    /// Point OS DNS for `ifaces` at `servers` (e.g. `["127.0.0.1"]`).
    HijackDns {
        ifaces: Vec<String>,
        #[serde(default = "default_dns_servers")]
        servers: Vec<String>,
    },
    /// Restore DNS per iface. Empty server list → `networksetup` `Empty`.
    RestoreDns {
        restore: BTreeMap<String, Vec<String>>,
    },
    /// Pave a host route to `dest` (server peer IP).
    EnsureHostRoute {
        dest: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gateway: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        iface: Option<String>,
    },
    RemoveHostRoute {
        dest: String,
    },
    /// Capture: exclude `server` via `gateway`, split-default via `tun`,
    /// plus DIRECT CIDR bypass / TUNNEL exceptions from the client config.
    EnsureGlobalRoutes {
        tun: String,
        server: String,
        gateway: String,
        /// IPv4 CIDRs whose outbound is DIRECT — installed via `gateway`, keyed `bypass:`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        direct_cidrs: Vec<String>,
        /// TUNNEL/REJECT CIDRs that overlap a DIRECT bypass — installed via `tun`, keyed `tun-cidr:`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        tunnel_cidrs: Vec<String>,
    },
    /// Clear split-default routes (and optional server exclude).
    ClearGlobalRoutes {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server: Option<String>,
    },
    GetNetcfg,
    EnsureIpv6Capture {
        tun: String,
        /// Physical IPv4 gateway used to discover the LAN interface.
        gateway: String,
        lan_bypass: bool,
    },
    ClearIpv6Capture,
    /// Renew a bounded ICMP header observer for one configured IPv4 server.
    ObserveIcmp {
        peer: std::net::SocketAddr,
        interface: String,
    },
    /// Restore all recorded DNS and delete all recorded host routes.
    ResetNetcfg,
    /// `dscacheutil -flushcache` + `killall -HUP mDNSResponder` (best-effort).
    FlushDnsCache,
}

fn default_dns_servers() -> Vec<String> {
    vec!["127.0.0.1".into()]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HelperResponse {
    IcmpEvidence {
        data: serde_json::Value,
    },
    HelloOk {
        helper: u32,
        caps: Vec<String>,
        /// Product version (git short hash). Absent on helpers built before this field.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        git_sha: Option<String>,
    },
    Pong,
    TunCreated {
        tun_name: String,
    },
    Ok,
    /// Current recorded / applied netcfg (mock or real).
    Netcfg {
        mock: bool,
        dns: BTreeMap<String, Vec<String>>,
        routes: Vec<String>,
    },
    Error {
        code: String,
        message: String,
    },
}

/// Caps advertised in `hello_ok` for helper v0 + P6.
pub fn helper_caps() -> Vec<String> {
    vec![
        "create_tun".into(),
        "destroy_tun".into(),
        "ping".into(),
        "hijack_dns".into(),
        "restore_dns".into(),
        "ensure_host_route".into(),
        "remove_host_route".into(),
        "get_netcfg".into(),
        "reset_netcfg".into(),
        "ensure_global_routes".into(),
        "clear_global_routes".into(),
        "flush_dns_cache".into(),
        "observe_icmp".into(),
        "ensure_ipv6_capture".into(),
        "clear_ipv6_capture".into(),
    ]
}

/// Cap name required to execute `req`. `Hello` needs no cap.
pub fn helper_op_cap(req: &HelperRequest) -> Option<&'static str> {
    match req {
        HelperRequest::Hello { .. } => None,
        HelperRequest::Ping => Some("ping"),
        HelperRequest::CreateTun { .. } => Some("create_tun"),
        HelperRequest::DestroyTun => Some("destroy_tun"),
        HelperRequest::HijackDns { .. } => Some("hijack_dns"),
        HelperRequest::RestoreDns { .. } => Some("restore_dns"),
        HelperRequest::EnsureHostRoute { .. } => Some("ensure_host_route"),
        HelperRequest::RemoveHostRoute { .. } => Some("remove_host_route"),
        HelperRequest::GetNetcfg => Some("get_netcfg"),
        HelperRequest::ResetNetcfg => Some("reset_netcfg"),
        HelperRequest::EnsureGlobalRoutes { .. } => Some("ensure_global_routes"),
        HelperRequest::ClearGlobalRoutes { .. } => Some("clear_global_routes"),
        HelperRequest::FlushDnsCache => Some("flush_dns_cache"),
        HelperRequest::ObserveIcmp { .. } => Some("observe_icmp"),
        HelperRequest::EnsureIpv6Capture { .. } => Some("ensure_ipv6_capture"),
        HelperRequest::ClearIpv6Capture => Some("clear_ipv6_capture"),
    }
}

/// Filter `helper_caps()` by `DODO_HELPER_CAPS=create_tun,ping,...` (empty/unset = all).
pub fn helper_caps_from_env() -> Vec<String> {
    let all = helper_caps();
    let Ok(raw) = std::env::var("DODO_HELPER_CAPS") else {
        return all;
    };
    let want: std::collections::HashSet<String> = raw
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if want.is_empty() {
        return all;
    }
    all.into_iter().filter(|c| want.contains(c)).collect()
}
