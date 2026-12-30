use dodo_core::Mode;
/// No endpoint exists; connection must not start network or helper work.
pub const ERR_NO_PROFILE: &str = "no_profile";

use serde::{Deserialize, Serialize};

#[cfg(unix)]
pub const DEFAULT_CONTROL_ENDPOINT: &str = "/tmp/dodo-plus-client.sock";
#[cfg(windows)]
pub const DEFAULT_CONTROL_ENDPOINT: &str = r"\\.\pipe\dodo-plus-client";

pub const WINDOWS_SERVICE_NAME: &str = "DodoPlusService";
pub const WINDOWS_SERVICE_DISPLAY_NAME: &str = "Dodo Plus Tunnel Service";
pub const WINDOWS_PROGRAM_DATA_SUBDIR: &str = "DodoPlus";
pub const WINDOWS_WINTUN_ADAPTER_NAME: &str = "Dodo Plus";
pub const WINDOWS_WINTUN_TUNNEL_TYPE: &str = "DodoPlus";

pub fn profile_credential_target(profile_yaml: &str) -> Option<String> {
    use dodo_core::{ClientProfile, camouflage_parse};
    let profile = ClientProfile::from_yaml_str(profile_yaml).ok()?;
    let (_, port) = profile.remote_host_port().ok()?;
    if profile.kind != "client" || port == 0 || profile.remote.contains(['\0', '/', '\\', '@']) {
        return None;
    }
    // Match both dialers: explicit SNI, then the camouflage hint, then localhost.
    let camouflage = camouflage_parse(profile.camouflage.as_deref().unwrap_or_default());
    let sni = profile
        .sni
        .as_deref()
        .or_else(|| camouflage.sni_hint())
        .unwrap_or("localhost");
    let identity = serde_json::to_vec(&(
        &profile.remote,
        &profile.transport.tls_tcp_remote,
        sni,
        profile.tls.effective_mode().ok()?,
        &profile.tls.ca,
        &profile.tls.ca_pem,
    ))
    .ok()?;
    // FNV-1a-128 over an unambiguous tuple. Keep the algorithm stable for v1.
    let hash = identity
        .iter()
        .fold(0x6c62272e07bb014262b821756295c58d_u128, |h, &byte| {
            (h ^ u128::from(byte)).wrapping_mul(0x1000000000000000000013b)
        });
    Some(format!("DodoPlus/v1/{}/{hash:032x}", profile.remote))
}

/// Legacy installations retain their existing key. Two profiles pointing at
/// the same endpoint may use different accounts in the same user's vault.
pub fn saved_credential_target(yaml: &str, id: Option<&str>) -> Option<String> {
    let target = profile_credential_target(yaml)?;
    match id {
        None | Some("legacy") => Some(target),
        Some(id) => Some(format!("{target}/{id}")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileSummary {
    pub id: String,
    pub name: String,
    pub remote: String,
    pub active: bool,
}

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{
    ControlClientStream, connect_control_endpoint, current_user_sid, pipe_client_sid,
    windows_pipe_path,
};

#[cfg(unix)]
#[derive(Debug)]
pub struct ControlClientStream(std::os::unix::net::UnixStream);

#[cfg(unix)]
impl ControlClientStream {
    pub fn set_io_timeout(&self, timeout: Option<std::time::Duration>) -> std::io::Result<()> {
        self.0.set_read_timeout(timeout)?;
        self.0.set_write_timeout(timeout)
    }
}

#[cfg(unix)]
impl std::io::Read for ControlClientStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

#[cfg(unix)]
impl std::io::Write for ControlClientStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

#[cfg(unix)]
pub fn connect_control_endpoint(
    endpoint: &std::path::Path,
    _wait_budget: std::time::Duration,
) -> std::io::Result<ControlClientStream> {
    connect_same_uid(endpoint).map(ControlClientStream)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ControlRequest {
    Ping,
    GetState,
    SetMode {
        mode: Mode,
    },
    Connect,
    Disconnect,
    /// Send a hex-decoded payload as an IP tunnel frame; reply is `{op:injected,reply_hex}`.
    DebugInject {
        hex: String,
    },
    /// Build IPv4/UDP to `dst` (`ip:port`), inject, return `{op:injected,reply_hex}`.
    DebugProbe {
        dst: String,
        payload: String,
    },
    /// TCP handshake + one data segment to `dst`; return last data reply as `{op:injected,reply_hex}`.
    DebugTcpProbe {
        dst: String,
        payload: String,
    },
    /// ICMP Echo Request to `dst` (ipv4); expect Echo Reply via server userspace.
    DebugIcmpProbe {
        dst: String,
    },
    /// Ask helper for recorded/applied DNS + routes.
    GetNetcfg,
    /// Evaluate rule engine: optional domain / ip / country → outbound name.
    EvalRule {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        domain: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ip: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        country: Option<String>,
    },
    /// Replace rule engine from YAML file path and/or inline YAML (path wins if both).
    LoadConfig {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        yaml: Option<String>,
    },
    /// Apply inline YAML (same as `load_config` with only `yaml`).
    PutConfigYaml {
        yaml: String,
    },
    /// Re-load from last successful `load_config` path (hot reload stub).
    ReloadConfig,
    /// Export current rules document as YAML text.
    GetConfigYaml,
    GetCloudRules,
    SetSyncCloud {
        enabled: bool,
    },
    /// Resolve A: `system=true` → OS getaddrinfo; else local `--dns-stub` (may be fake-ip).
    ResolveDns {
        name: String,
        #[serde(default)]
        system: bool,
    },
    /// DNS stub (optional) + rule match for `domain` → outbound (+ ip when stub set).
    RouteDecide {
        domain: String,
    },
    /// Rule-driven UDP probe: resolve + decide; TUNNEL injects, DIRECT skips, REJECT errors.
    RouteProbe {
        domain: String,
        #[serde(default = "default_route_port")]
        port: u16,
        #[serde(default = "default_route_payload")]
        payload: String,
    },
    /// Product-status snapshot for UI status page (stub fields OK).
    GetStatus,
    /// Bounded diagnostic history and an optional current outside-path comparison.
    GetDiagnostics {
        #[serde(default)]
        live: bool,
    },
    /// Best-effort disconnect + connect (UI reconnect stub).
    Reconnect,
    /// Import full client connection profile YAML (tls/auth/camouflage).
    ImportProfile {
        yaml: String,
    },
    ListProfiles,
    /// Without an id create a new profile. Updates must identify the active profile.
    SaveProfile {
        #[serde(default)]
        id: Option<String>,
        name: String,
        yaml: String,
    },
    SelectProfile {
        id: String,
    },
    DeleteProfile {
        id: String,
    },
    /// Export last imported / loaded connection profile YAML.
    GetProfile,
    /// Set username/password for AUTH (not written into profile YAML).
    SetCredentials {
        #[cfg_attr(windows, serde(default))]
        username: String,
        #[cfg_attr(windows, serde(default))]
        password: String,
        // Keep the two-field Rust constructor used by the mobile shell.
        #[cfg(windows)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_token: Option<String>,
        #[cfg(windows)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_profile_target: Option<String>,
    },
    /// Read UI prefs (`~/.config/dodo-plus/prefs.json`).
    GetPrefs,
    /// Persist UI prefs (missing file defaults `flush_dns_on_start: true`).
    SetPrefs {
        flush_dns_on_start: bool,
        #[serde(default)]
        transport_mode: Option<dodo_core::profile::TransportMode>,
        /// Omitted by older shells: retain the saved capacity preferences.
        #[serde(default)]
        capacity: Option<dodo_core::capacity::ClientCapacity>,
    },
    /// DNS stub → client: remember A answers for classify; pave only if `DODO_DNS_PAVE=1`.
    NotifyDnsAnswers {
        domain: String,
        ips: Vec<String>,
    },
    /// Full DNS A resolve for stub: pick outbound upstream, tunnel or direct, remember identity.
    DnsQuery {
        name: String,
        /// Epoch observed by the DNS stub before dispatching this question.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dns_epoch: Option<u64>,
    },
    /// Stub policy check before local answers or external forwarding.
    GetDnsPolicy,
    /// Toolbox: walk product DNS + classify for a domain or IPv4.
    TracePath {
        target: String,
    },
    /// Recent unique DNS hits (top 100).
    GetDnsLog,
    /// Drop the in-memory hit table (does not change rules).
    ClearDnsLog,
    /// Insert a domain-suffix rule at the front (DIRECT / TUNNEL).
    PinDomain {
        suffix: String,
        outbound: String,
    },
    Shutdown,
}

fn default_route_port() -> u16 {
    12345
}

fn default_route_payload() -> String {
    "ping".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ControlResponse {
    Diagnostics {
        data: serde_json::Value,
    },
    Ok,
    /// Reply to `debug_inject`: tunnel reply body as hex (echo or UDP egress).
    Injected {
        reply_hex: String,
    },
    /// Helper netcfg snapshot (`get_netcfg`).
    Netcfg {
        mock: bool,
        dns: std::collections::BTreeMap<String, Vec<String>>,
        routes: Vec<String>,
    },
    Pong,
    State {
        mode: Mode,
        connected: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tun_name: Option<String>,
        /// User still wants a live tunnel (auto-reconnect after unexpected drop).
        #[serde(default)]
        want_connected: bool,
    },
    /// Reply to `eval_rule`.
    RuleResult {
        outbound: String,
    },
    /// Reply to `get_config_yaml`.
    ConfigYaml {
        yaml: String,
    },
    CloudRules {
        sync_cloud: bool,
        connected: bool,
        authenticated: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server: Option<String>,
        revision: u64,
        #[serde(default)]
        rules: Vec<CloudRuleInfo>,
    },
    /// Reply to `resolve_dns`.
    DnsResult {
        name: String,
        ip: String,
        /// `"system"` (getaddrinfo) or `"stub"` (local dns-stub / fake-ip).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        via: Option<String>,
    },
    /// Reply to `dns_query` (stub → client).
    DnsQueryResult {
        name: String,
        ips: Vec<String>,
        outbound: String,
        upstream: String,
        via_tunnel: bool,
    },
    DnsPolicy {
        #[serde(default)]
        dns_epoch: u64,
        filter_aaaa: bool,
        hold: bool,
        /// A managed connection owns DNS routing independently of AAAA filtering.
        #[serde(default)]
        capture_active: bool,
    },
    /// Reply to `route_decide` / skipped `route_probe`.
    RouteResult {
        domain: String,
        outbound: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ip: Option<String>,
        /// When true, tunnel inject was skipped (DIRECT) or not applicable.
        #[serde(default)]
        skipped: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply_hex: Option<String>,
    },
    /// Reply to `get_status` (UI status page stub).
    Status {
        #[serde(default)]
        state: String,
        #[serde(default)]
        profile_loaded: bool,
        #[serde(default)]
        diagnostics_schema: u32,
        connected: bool,
        mode: Mode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tun_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        last_error: Option<String>,
        #[serde(default)]
        session_gen: u64,
        #[serde(default)]
        can_reconnect: bool,
        /// Same intent flag as `State.want_connected` (sleep/wake + unexpected close).
        #[serde(default)]
        want_connected: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        camouflage: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls_mode: Option<String>,
        #[serde(default)]
        ech_enabled: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        /// Cumulative L3 bytes client→tunnel (upload).
        #[serde(default)]
        bytes_up: u64,
        /// Cumulative L3 bytes tunnel→client (download).
        #[serde(default)]
        bytes_down: u64,
        /// True when AUTH password is set in memory (value never returned).
        #[serde(default)]
        has_password: bool,
        /// Product version: git short hash (`-dirty` when compiled from a dirty tree).
        #[serde(default)]
        version: String,
        /// Full git SHA of the client binary, or `unknown`.
        #[serde(default)]
        git_sha: String,
        #[serde(default)]
        git_dirty: bool,
        #[serde(default)]
        transport: TransportStatus,
        /// Live datapath pressure / drop counters for the status panel.
        #[serde(default)]
        datapath: DatapathHealth,
    },
    /// Reply to `get_profile`.
    ProfileYaml {
        yaml: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        profile_id: Option<String>,
    },
    Profiles {
        profiles: Vec<ProfileSummary>,
        /// Retire this user's previous Windows vault entry on delete or identity change.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retired_target: Option<String>,
    },
    /// Reply to `get_prefs` / `set_prefs`.
    Prefs {
        flush_dns_on_start: bool,
        #[serde(default)]
        transport_mode: dodo_core::profile::TransportMode,
        #[serde(default)]
        tcp_available: bool,
        #[serde(default)]
        capacity: dodo_core::capacity::ClientCapacity,
    },
    /// Reply to `trace_path`.
    PathTrace {
        target: String,
        kind: String,
        mode: Mode,
        connected: bool,
        delivery: String,
        outbound: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ip: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        country: Option<String>,
        #[serde(default)]
        reserved: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reserved_why: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule_kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule_source: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule: Option<String>,
        #[serde(default)]
        likely_cn: bool,
        #[serde(default)]
        likely_cn_override: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dns_outbound: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dns_upstream: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dns_via: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dns_via_tunnel: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        system_dns: Option<String>,
        #[serde(default)]
        elapsed_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// Reply to `get_dns_log` / `clear_dns_log`.
    DnsLog {
        entries: Vec<DnsLogEntry>,
        domain_rule_count: u32,
        domain_rule_soft: u32,
        domain_rule_max: u32,
    },
    /// Reply to `pin_domain`.
    PinResult {
        suffix: String,
        outbound: String,
        domain_rule_count: u32,
        domain_rule_soft: u32,
        domain_rule_max: u32,
    },
    Error {
        code: String,
        message: String,
    },
}

/// Live health of the userspace datapath (PROXY queues, FD, flow cap).
/// All fields default so older clients / shells still deserialize.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DatapathHealth {
    /// Optional breakdown from newer cores. Includes no destinations or packet contents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_stats: Option<serde_json::Value>,
    #[serde(default)]
    pub tun_read_batches: u64,
    #[serde(default)]
    pub tun_readiness_waits: u64,
    #[serde(default)]
    pub frag_reassembled: u64,
    #[serde(default)]
    pub frag_dropped: u64,
    #[serde(default)]
    pub frag_timeout: u64,

    #[serde(default)]
    pub udp_datagram_tx: u64,
    #[serde(default)]
    pub udp_datagram_rx: u64,
    #[serde(default)]
    pub udp_datagram_drops: u64,
    #[serde(default)]
    pub udp_datagram_too_large: u64,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity: Option<dodo_core::capacity::ClientLimits>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fd_open: Option<u64>,
    #[serde(default)]
    pub fd_soft: u64,
    #[serde(default)]
    pub fd_hard: u64,
    #[serde(default)]
    pub fd_pressure: bool,
    #[serde(default)]
    pub udp_nat_emfile: u64,
    #[serde(default)]
    pub tcp_connect_emfile: u64,
    #[serde(default)]
    pub udp_nat_max_flow_drops: u64,
    #[serde(default)]
    pub classify_no_domain: u64,
    #[serde(default)]
    pub flow_cache_evictions: u64,
    #[serde(default)]
    pub proxy_packet_drops: u64,
    #[serde(default)]
    pub proxy_flow_cap_drops: u64,
    #[serde(default)]
    pub proxy_flows: u64,
    #[serde(default)]
    pub proxy_flows_max: u64,
    #[serde(default)]
    pub proxy_budget_used: u64,
    #[serde(default)]
    pub proxy_budget_total: u64,
    #[serde(default)]
    pub main_packet_drops: u64,
    #[serde(default)]
    pub main_budget_used: u64,
    #[serde(default)]
    pub main_budget_total: u64,
    #[serde(default)]
    pub main_queued: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudRuleInfo {
    pub kind: String,
    pub payload: String,
    pub policy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsLogEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_rule: Option<String>,
    pub name: String,
    pub suffix: String,
    pub ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    pub outbound: String,
    pub via_tunnel: bool,
    pub upstream: String,
    pub via: String,
    pub hits: u32,
    pub last_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_suffix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_outbound: Option<String>,
}

pub fn is_allowed_peer_uid(peer_uid: u32, my_euid: u32, allow_root: bool) -> bool {
    peer_uid == my_euid || (allow_root && peer_uid == 0)
}

/// Read the peer's effective UID from a connected Unix domain stream socket.
#[cfg(unix)]
pub fn peer_uid(stream: &std::os::unix::net::UnixStream) -> std::io::Result<u32> {
    use std::os::unix::io::AsRawFd;
    peer_uid_raw(stream.as_raw_fd())
}

#[cfg(unix)]
pub fn peer_uid_raw(fd: std::os::unix::io::RawFd) -> std::io::Result<u32> {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd"
    ))]
    {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        let rc = unsafe { libc::getpeereid(fd, &mut uid, &mut gid) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(uid as u32)
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(cred.uid as u32)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        let _ = fd;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "peer credentials unsupported on this OS",
        ))
    }
}

/// Verify the peer UID on a connected Unix stream socket matches `geteuid()` (or `0` if `allow_root`).
#[cfg(unix)]
pub fn verify_peer_uid(
    stream: &std::os::unix::net::UnixStream,
    allow_root: bool,
) -> std::io::Result<u32> {
    let uid = peer_uid(stream)?;
    let euid = unsafe { libc::geteuid() } as u32;
    if !is_allowed_peer_uid(uid, euid, allow_root) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "unexpected Unix socket peer uid {uid} (expected {euid}{})",
                if allow_root { " or 0" } else { "" }
            ),
        ));
    }
    Ok(uid)
}

/// Connect to a Unix control/helper socket and verify peer UID is `geteuid()` or `0` (root).
#[cfg(unix)]
pub fn connect_verified(path: &std::path::Path) -> std::io::Result<std::os::unix::net::UnixStream> {
    let stream = std::os::unix::net::UnixStream::connect(path)?;
    verify_peer_uid(&stream, true)?;
    Ok(stream)
}

/// Connect to a Unix control socket and verify peer UID strictly equals `geteuid()`.
#[cfg(unix)]
pub fn connect_same_uid(path: &std::path::Path) -> std::io::Result<std::os::unix::net::UnixStream> {
    let stream = std::os::unix::net::UnixStream::connect(path)?;
    verify_peer_uid(&stream, false)?;
    Ok(stream)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TransportStatus {
    #[serde(default)]
    pub tcp_mode: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub data_channels: u32,
    #[serde(default)]
    pub reserved_channels: u32,
    pub configured: dodo_core::profile::TransportMode,
    pub active: Option<dodo_core::profile::TransportMode>,
    pub state: String,
}

#[cfg(test)]
mod peer_auth_tests {
    use super::*;

    #[test]
    fn allowed_peer_uid_matrix() {
        assert!(is_allowed_peer_uid(501, 501, false));
        assert!(is_allowed_peer_uid(501, 501, true));
        assert!(!is_allowed_peer_uid(0, 501, false));
        assert!(is_allowed_peer_uid(0, 501, true));
        assert!(!is_allowed_peer_uid(502, 501, false));
        assert!(!is_allowed_peer_uid(502, 501, true));
    }

    #[cfg(unix)]
    #[test]
    fn control_stream_round_trip() {
        use std::io::{Read, Write};
        use std::time::Duration;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ctrl.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let mut client = connect_control_endpoint(&path, Duration::ZERO).unwrap();
        client.set_io_timeout(Some(Duration::from_secs(1))).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        client.write_all(b"ping\n").unwrap();
        let mut line = [0; 5];
        server.read_exact(&mut line).unwrap();
        assert_eq!(&line, b"ping\n");
        server.write_all(b"pong\n").unwrap();
        client.read_exact(&mut line).unwrap();
        assert_eq!(&line, b"pong\n");
        client.set_io_timeout(None).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn connect_verified_and_same_uid_succeed_for_current_user() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("ctrl.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let _accept = std::thread::spawn(move || {
            let _ = listener.accept();
            let _ = listener.accept();
        });
        assert!(connect_same_uid(&sock).is_ok());
        assert!(connect_verified(&sock).is_ok());
    }
}
