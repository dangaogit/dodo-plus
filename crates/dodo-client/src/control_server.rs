//! Local JSON-line control protocol for shell ↔ dodo-client.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use dodo_bridge::control::{ControlRequest, ControlResponse};
use dodo_bridge::lifecycle::{self, InstanceLock};
use dodo_core::lru::LruMap;
use dodo_core::{Config, GeoDb, MatchInput, Mode, RuleEngine, TlsMode, default_geoip_path};

use dodo_transport::Connection;
use quinn::Endpoint;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Mutex, Notify, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

#[cfg(unix)]
use crate::delivery;
use crate::delivery::DeliveryHandle;
#[cfg(unix)]
use crate::dns_pave;
use crate::dns_stub;
#[cfg(unix)]
use crate::helper_client;
use crate::quic;
use crate::tun_pump;
use crate::tunnel::{self, TunnelStreams};

#[path = "desktop_profiles.rs"]
mod desktop_profiles;
#[path = "embedded.rs"]
mod embedded;
pub(crate) use embedded::TunRelease;
pub use embedded::{EmbeddedClient, PlatformTun, PlatformTunFd, PlatformTunProvider, TunRequest};
#[path = "virtual_dns.rs"]
mod virtual_dns;
pub use virtual_dns::VirtualDns;
#[path = "session_lifecycle.rs"]
mod session_lifecycle;
use session_lifecycle::{
    auto_reconnect_loop, do_connect, do_reconnect, sync_global_routes, teardown_session,
};

pub struct ControlConfig {
    pub sock_path: PathBuf,
    pub server: Option<SocketAddr>,
    pub transport: dodo_core::profile::ClientTransport,
    pub transport_override: Option<dodo_core::profile::TransportMode>,
    pub tcp_server: Option<SocketAddr>,
    pub transport_key: String,
    pub helper_sock: PathBuf,
    pub no_helper: bool,
    pub tun_mock_pair: Option<PathBuf>,
    /// When true, hijack DNS + pave server host route via helper on connect.
    pub apply_netcfg: bool,
    /// When true, never spawn utun↔tunnel pump (keep stream for debug probes).
    pub no_tun_pump: bool,
    /// Initial rules YAML (default: built-in example).
    pub initial_config: Config,
    /// Optional local DNS stub for resolve_dns / route_* (no system hijack).
    pub dns_stub: Option<SocketAddr>,
    /// When set, send SESSION after PING (server `--require-session`).
    pub session_token: Option<String>,
    /// Username/password for AUTH (UI / profile); preferred over session_token when both set.
    pub username: Option<String>,
    pub password: Option<String>,
    /// TLS profile (dev / files / inline).
    pub tls: dodo_core::TlsSpec,
    /// Camouflage spec string (e.g. `chrome_quic_v1:host`).
    pub camouflage: String,
    pub ech_enabled: bool,
    pub ech_config_list_b64: Option<String>,
    pub sni: Option<String>,
    /// Full client profile YAML (for export / import_profile).
    pub profile_yaml: Option<String>,
    /// If true, SIGTERM (then SIGKILL) the previous client recorded in the pidfile
    /// before acquiring the instance lock.
    pub replace: bool,
    /// Optional path for rules hot-reload (persisted rules.yaml).
    pub initial_config_path: Option<PathBuf>,
}

fn server_v4(addr: SocketAddr) -> Option<std::net::Ipv4Addr> {
    match addr.ip() {
        std::net::IpAddr::V4(ip) => Some(ip),
        _ => None,
    }
}
pub struct AppState {
    #[cfg(any(windows, test))]
    credential_owner_sid: Option<String>,
    #[cfg(any(windows, test))]
    service_mode: bool,
    platform: Option<embedded::Platform>,
    socket_protector: Option<Arc<dyn dodo_core::SocketProtector>>,
    pub mode: Mode,
    pub connected: bool,
    pub server: Option<SocketAddr>,
    pub server_str: Option<String>,
    pub transport: dodo_core::profile::ClientTransport,
    pub transport_override: Option<dodo_core::profile::TransportMode>,
    pub tcp_server: Option<SocketAddr>,
    pub transport_key: String,
    pub helper_sock: PathBuf,
    pub no_helper: bool,
    pub tun_mock_pair: Option<PathBuf>,
    pub apply_netcfg: bool,
    pub no_tun_pump: bool,
    pub tun_name: Option<String>,
    tun_fd: Option<PlatformTunFd>,
    endpoint: Option<Endpoint>,
    connection: Option<Connection>,
    /// Post-PING tunnel bi-stream (held for `debug_inject` when pump is skipped).
    tunnel: Option<TunnelStreams>,
    /// Persistent multiplexed reliable DNS stream for embedded/mobile VirtualDns.
    tunnel_dns: Option<Arc<virtual_dns::TunnelDns>>,
    tunnel_dns_gate: Arc<tokio::sync::Mutex<()>>,
    /// Live utun ↔ tunnel pump (real TUN only). Abort + await to close the FD.
    pump: Option<JoinHandle<()>>,
    pump_session: Option<tun_pump::PumpSession>,
    /// Bumped on clear; used to ignore stale connection-close watchers.
    session_gen: u64,
    connect_revision: u64,
    lifecycle: Arc<Mutex<()>>,
    // Serialize profile selection and rule-file watchers across read/modify/write.
    profile_io: Arc<Mutex<()>>,
    launch_dns_stub: Option<SocketAddr>,
    #[cfg(unix)]
    launch_no_helper: bool,
    #[cfg(unix)]
    launch_no_tun_pump: bool,
    #[cfg(unix)]
    launch_apply_netcfg: bool,
    connect_cancel: Arc<Notify>,
    /// Ifaces we hijacked DNS on (for restore on disconnect).
    dns_ifaces: Option<Vec<String>>,
    /// Host route dest paved for the server peer.
    route_dest: Option<String>,
    /// Whether OpenVPN-style global split-default routes are installed.
    global_routes: bool,
    /// Product rule engine.
    rules: RuleEngine,
    /// Local DNS stub address (e.g. 127.0.0.1:15353).
    dns_stub: Option<SocketAddr>,
    /// Optional SESSION token after PING.
    session_token: Option<String>,
    username: Option<String>,
    password: Option<String>,
    tls: dodo_core::TlsSpec,
    camouflage: String,
    ech_enabled: bool,
    ech_config_list_b64: Option<String>,
    sni: Option<String>,
    profile_yaml: Option<String>,
    ipv6: dodo_core::profile::Ipv6Policy,
    kill_switch: bool,
    dns_epoch: watch::Sender<u64>,
    dns_transition: DnsTransition,
    fake_ip_enabled: bool,
    reliable_udp: bool,
    /// Last successfully loaded rules document (for export / reload).
    config_doc: Config,
    cloud_rules: Vec<dodo_core::CloudDomainRule>,
    cloud_rules_rev: u64,
    cloud_rules_synced: bool,
    cloud_rules_endpoint: Option<String>,
    cloud_rules_task: Option<JoinHandle<()>>,
    /// Path used by last `load_config` with `path` (hot-reload stub).
    last_config_path: Option<PathBuf>,
    /// mtime of `last_config_path` when last loaded (file-watch hot reload).
    config_mtime: Option<std::time::SystemTime>,
    /// Last connect/teardown error for status page.
    last_error: Option<String>,
    /// User still wants a tunnel. Cleared only by Disconnect / shutdown.
    want_connected: bool,
    /// At least one session reached `connected`. Gates auto-retry.
    session_was_up: bool,
    /// Wakes the auto-reconnect loop (unexpected close, failed retry, DidWake).
    reconnect_nudge: Arc<Notify>,
    /// Cumulative L3 bytes through the TUN pump.
    traffic: tun_pump::TrafficCounters,
    /// Datapath gauges for the status panel.
    health: crate::health::HealthCounters,
    last_dns_diagnostic: Option<Instant>,
    /// Classify / DNS identity / GeoIP for the TUN pump.
    delivery: DeliveryHandle,
    /// Whether the active tunnel session uses per-flow HTTP CONNECT.
    pub(crate) tcp_connect_active: bool,
    /// Whether the active tunnel server negotiated `connect_host_v1`.
    pub(crate) connect_host: bool,
    /// Client-side Fake-IP (`198.18.0.0/15`) allocator for 0-ms tunnel DNS.
    pub(crate) fake_zone: Arc<dodo_dns_stub::Zone>,
    /// Background-resolved `fake_ip <-> real_ip` map for Fake-IP UDP traffic.
    pub(crate) fake_udp: Arc<crate::session_slot::FakeUdpMap>,
    /// Short-TTL A cache so the stub storm does not serialize on the probe stream.
    dns_cache: LruMap<String, CachedDns>,
    /// NXDOMAIN / NODATA — Firefox STUN junk must not retry every 2s.
    dns_neg: LruMap<String, Instant>,
    /// DHCP resolver snapshotted around connect (before DNS hijack).
    system_dns: Option<String>,
    /// Recent unique DNS hits for the toolbox (capped, in-memory).
    dns_log: crate::dns_log::DnsLog,
}

#[derive(Clone)]
struct CachedDns {
    rule_source: String,
    matched_rule: Option<String>,
    ip: std::net::Ipv4Addr,
    outbound: String,
    upstream: String,
    via_tunnel: bool,
    via: String,
    at: Instant,
}

const DNS_CACHE_TTL: Duration = Duration::from_secs(60);
const DNS_STALE_TTL: Duration = Duration::from_secs(600);
const DNS_NEG_TTL: Duration = Duration::from_secs(15);
const TUNNEL_DNS_WAIT: Duration = Duration::from_millis(2000);
const TUNNEL_DNS_HEDGE: Duration = Duration::from_millis(400);
const DIRECT_DNS_WAIT: Duration = Duration::from_millis(1500);
const DIRECT_DNS_HEDGE: Duration = Duration::from_millis(100);

impl AppState {
    fn diagnostic_target(&self) -> Option<crate::network_evidence::Target> {
        let camouflage = dodo_core::camouflage_parse(&self.camouflage);
        Some(crate::network_evidence::Target {
            protector: self.socket_protector.clone(),
            peer: self.server?,
            tcp_peer: self.tcp_server,
            tls: self.tls.clone(),
            sni: self
                .sni
                .as_deref()
                .or_else(|| camouflage.sni_hint())
                .unwrap_or("localhost")
                .to_string(),
            helper: (!self.no_helper).then(|| self.helper_sock.clone()),
        })
    }
    // Compile before replacing the active config, including on file-watch reloads.
    fn rebuild_effective_rules(&mut self, cfg: Config) -> Result<(), dodo_core::RuleError> {
        let cloud = if cfg.sync_cloud {
            self.cloud_rules.as_slice()
        } else {
            &[]
        };
        let rules = RuleEngine::from_config_with_cloud(&cfg, cloud)?;
        self.mode = cfg.mode;
        self.delivery.replace(cfg.clone(), rules.clone());
        self.rules = rules;
        self.config_doc = cfg;
        self.invalidate_dns();
        Ok(())
    }

    fn begin_connect(&mut self) {
        if !self.want_connected {
            self.invalidate_dns();
            // An explicit off/on sequence must not inherit identities learnt
            // from the physical resolver while the VPN was idle.
            if self.dns_transition == DnsTransition::Grace {
                self.session_was_up = true;
                self.dns_transition = DnsTransition::Normal;
            } else {
                *self.delivery.ident.lock().expect("dns ident") = dodo_core::DnsIdent::new();
            }
        }
        self.want_connected = true;
    }

    fn managed_dns(&self) -> bool {
        cfg!(target_os = "macos")
            && self.platform.is_none()
            && self.kill_switch
            && self.mode != Mode::Off
            && self.apply_netcfg
            && !self.no_helper
            && !self.no_tun_pump
    }

    /// DNS protection begins before Holding is possible (no TUN yet) and
    /// persists until the helper has finished restoring the system resolver.
    fn dns_paused(&self) -> bool {
        self.dns_transition != DnsTransition::Normal
            || self.holding()
            || (self.mode != Mode::Off
                && self.want_connected
                && !self.connected
                && (self.kill_switch || !self.session_was_up))
            || (self.connected && self.managed_dns() && !self.global_routes)
    }

    fn invalidate_dns(&mut self) {
        self.fake_udp.clear();
        self.invalidate_lookups();
    }

    fn invalidate_lookups(&mut self) {
        self.dns_cache.clear();
        self.dns_neg.clear();
        self.dns_epoch
            .send_modify(|epoch| *epoch = epoch.wrapping_add(1));
    }

    fn cloud_response(&self) -> ControlResponse {
        ControlResponse::CloudRules {
            sync_cloud: self.config_doc.sync_cloud,
            connected: self.connected,
            authenticated: self.connected && self.cloud_rules_synced,
            server: self
                .server_str
                .clone()
                .or_else(|| self.server.map(|s| s.to_string())),
            revision: self.cloud_rules_rev,
            rules: self
                .cloud_rules
                .iter()
                .map(|r| dodo_bridge::control::CloudRuleInfo {
                    kind: r.kind.as_tag().into(),
                    payload: r.payload.clone(),
                    policy: r.policy.clone(),
                })
                .collect(),
        }
    }

    pub fn new(cfg: &ControlConfig) -> Self {
        let rules = RuleEngine::from_config(&cfg.initial_config)
            .expect("initial config must build a valid RuleEngine");
        let geo_path = default_geoip_path();
        #[cfg(windows)]
        let geo_path = if std::env::var_os("DODO_GEOIP_DB").is_none_or(|s| s.is_empty()) {
            let state_geo = crate::persist::state_dir().join("GeoLite2-Country.mmdb");
            if state_geo.is_file() {
                state_geo
            } else {
                std::env::current_exe()
                    .ok()
                    .and_then(|exe| exe.parent().map(|dir| dir.join("GeoLite2-Country.mmdb")))
                    .filter(|p| p.is_file())
                    .unwrap_or(state_geo)
            }
        } else {
            geo_path
        };
        let geo = GeoDb::open(&geo_path).ok().map(std::sync::Arc::new);
        if geo.is_some() {
            tracing::info!(
                path = %geo_path.display(),
                "GeoIP db loaded"
            );
        } else {
            tracing::info!(
                path = %geo_path.display(),
                "GeoIP db missing; country rules skipped until DODO_GEOIP_DB is set"
            );
        }
        let delivery = DeliveryHandle::from_parts(cfg.initial_config.clone(), rules.clone(), geo);
        let parsed_profile = cfg
            .profile_yaml
            .as_deref()
            .and_then(|yaml| dodo_core::ClientProfile::from_yaml_str(yaml).ok());
        let server_str = parsed_profile
            .as_ref()
            .map(|p| p.remote.clone())
            .or_else(|| cfg.server.map(|s| s.to_string()));
        let mut st = Self {
            launch_dns_stub: cfg.dns_stub,
            #[cfg(unix)]
            launch_no_helper: cfg.no_helper,
            #[cfg(unix)]
            launch_no_tun_pump: cfg.no_tun_pump,
            #[cfg(unix)]
            launch_apply_netcfg: cfg.apply_netcfg,
            #[cfg(any(windows, test))]
            credential_owner_sid: None,
            #[cfg(any(windows, test))]
            service_mode: false,
            platform: None,
            socket_protector: None,
            mode: cfg.initial_config.mode,
            connected: false,
            server: cfg.server,
            server_str,
            transport: cfg.transport.clone(),
            transport_override: cfg.transport_override,
            tcp_server: cfg.tcp_server,
            transport_key: cfg.transport_key.clone(),
            helper_sock: cfg.helper_sock.clone(),
            no_helper: cfg.no_helper,
            tun_mock_pair: cfg.tun_mock_pair.clone(),
            apply_netcfg: cfg.apply_netcfg,
            no_tun_pump: cfg.no_tun_pump,
            tun_name: None,
            tun_fd: None,
            endpoint: None,
            connection: None,
            tunnel: None,
            tunnel_dns: None,
            tunnel_dns_gate: Arc::new(tokio::sync::Mutex::new(())),
            pump: None,
            pump_session: None,
            session_gen: 0,
            connect_revision: 0,
            lifecycle: Arc::new(Mutex::new(())),
            profile_io: Arc::new(Mutex::new(())),
            connect_cancel: Arc::new(Notify::new()),
            dns_ifaces: None,
            route_dest: None,
            global_routes: false,
            rules,
            dns_stub: cfg.dns_stub,
            session_token: cfg.session_token.clone(),
            username: cfg.username.clone(),
            password: cfg.password.clone(),
            tls: cfg.tls.clone(),
            camouflage: cfg.camouflage.clone(),
            ech_enabled: cfg.ech_enabled,
            ech_config_list_b64: cfg.ech_config_list_b64.clone(),
            sni: cfg.sni.clone(),
            profile_yaml: cfg.profile_yaml.clone(),
            dns_epoch: watch::channel(0).0,
            dns_transition: DnsTransition::Normal,
            fake_ip_enabled: true,
            reliable_udp: false,
            kill_switch: cfg
                .profile_yaml
                .as_deref()
                .and_then(|yaml| dodo_core::ClientProfile::from_yaml_str(yaml).ok())
                .map(|p| p.kill_switch)
                .unwrap_or(true),
            ipv6: cfg
                .profile_yaml
                .as_deref()
                .and_then(|yaml| dodo_core::ClientProfile::from_yaml_str(yaml).ok())
                .map(|p| p.ipv6)
                .unwrap_or_default(),
            config_doc: cfg.initial_config.clone(),
            cloud_rules: Vec::new(),
            cloud_rules_rev: 0,
            cloud_rules_synced: false,
            cloud_rules_endpoint: None,
            cloud_rules_task: None,
            last_config_path: cfg.initial_config_path.clone(),
            config_mtime: cfg
                .initial_config_path
                .as_ref()
                .and_then(|p| std::fs::metadata(p).ok().and_then(|m| m.modified().ok())),
            last_error: None,
            want_connected: false,
            session_was_up: false,
            reconnect_nudge: Arc::new(Notify::new()),
            traffic: tun_pump::TrafficCounters::default(),
            health: crate::health::HealthCounters::default(),
            last_dns_diagnostic: None,
            delivery,
            tcp_connect_active: false,
            connect_host: false,
            fake_zone: Arc::new(dodo_dns_stub::Zone::with_fake_ip_base(
                std::net::Ipv4Addr::new(198, 18, 0, 0),
            )),
            fake_udp: Arc::new(crate::session_slot::FakeUdpMap::default()),
            dns_cache: LruMap::new(2048),
            dns_neg: LruMap::new(2048),
            system_dns: None,
            dns_log: crate::dns_log::DnsLog::default(),
        };
        let stub = parsed_profile
            .as_ref()
            .and_then(|p| p.dns_stub.as_deref()?.parse().ok());
        st.apply_launch_options(parsed_profile.as_ref(), stub);
        st
    }

    fn apply_launch_options(
        &mut self,
        profile: Option<&dodo_core::ClientProfile>,
        stub: Option<SocketAddr>,
    ) {
        self.dns_stub = stub.or(self.launch_dns_stub);
        #[cfg(unix)]
        {
            let mock = self.tun_mock_pair.is_some();
            self.no_helper = mock || self.launch_no_helper || profile.is_some_and(|p| p.no_helper);
            self.apply_netcfg =
                !mock && (self.launch_apply_netcfg || profile.is_some_and(|p| p.apply_netcfg));
            self.no_tun_pump =
                !mock && (self.launch_no_tun_pump || profile.is_some_and(|p| p.no_tun_pump));
        }
        #[cfg(windows)]
        let _ = profile;
    }

    fn transport_mode(&self) -> dodo_core::profile::TransportMode {
        #[cfg(unix)]
        if self.platform.is_some() {
            return self.transport_override.unwrap_or(self.transport.mode);
        }
        self.transport_override
            .or_else(|| {
                crate::persist::load_prefs()
                    .transport_by_profile
                    .get(&self.transport_key)
                    .copied()
            })
            .unwrap_or(self.transport.mode)
    }

    fn state_response(&self) -> ControlResponse {
        ControlResponse::State {
            mode: self.mode,
            connected: self.connected,
            server: self
                .server
                .map(|s| s.to_string())
                .or_else(|| self.server_str.clone()),
            tun_name: self.tun_name.clone(),
            want_connected: self.want_connected,
        }
    }
}

type SharedState = Arc<Mutex<AppState>>;

fn probe_io_gate() -> &'static tokio::sync::Mutex<()> {
    static GATE: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    GATE.get_or_init(|| tokio::sync::Mutex::new(()))
}

pub(crate) async fn warm_embedded_tunnel_dns(state: SharedState) {
    virtual_dns::warm_tunnel_dns(state).await;
}

async fn take_probe_streams(state: &SharedState) -> Result<(TunnelStreams, u64)> {
    let (conn, session_id) = {
        let mut st = state.lock().await;
        if !st.connected {
            anyhow::bail!("not connected");
        }
        if let Some(streams) = st.tunnel.take() {
            return Ok((streams, st.session_gen));
        }
        if st.platform.is_none() {
            anyhow::bail!("no tunnel stream (not connected)");
        }
        (
            st.connection
                .clone()
                .context("no tunnel connection (not connected)")?,
            st.session_gen,
        )
    };
    let streams = tunnel::open_tunnel(&conn)
        .await
        .context("open on-demand probe tunnel bi-stream")?;
    Ok((streams, session_id))
}

async fn restore_probe_streams(state: &SharedState, mut streams: TunnelStreams, session_id: u64) {
    let mut st = state.lock().await;
    if st.platform.is_none() && st.session_gen == session_id && st.tunnel.is_none() {
        st.tunnel = Some(streams);
    } else {
        let _ = streams.send.finish();
    }
}

fn next_dns_sport() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT: AtomicU16 = AtomicU16::new(0);
    40_000 + (NEXT.fetch_add(1, Ordering::Relaxed) % 20_000)
}

type DnsInflight = HashMap<String, tokio::sync::broadcast::Sender<Result<CachedDns, String>>>;
fn dns_inflight() -> &'static std::sync::Mutex<DnsInflight> {
    static MAP: std::sync::OnceLock<std::sync::Mutex<DnsInflight>> = std::sync::OnceLock::new();
    MAP.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

struct DnsLeader {
    name: String,
    sender: tokio::sync::broadcast::Sender<Result<CachedDns, String>>,
}
impl DnsLeader {
    fn start(
        key: String,
    ) -> Result<Self, tokio::sync::broadcast::Receiver<Result<CachedDns, String>>> {
        let mut inflight = dns_inflight().lock().expect("DNS inflight");
        if let Some(tx) = inflight.get(&key) {
            return Err(tx.subscribe());
        }
        let (sender, _) = tokio::sync::broadcast::channel(1);
        inflight.insert(key.clone(), sender.clone());
        Ok(Self { name: key, sender })
    }

    fn finish(self, result: &Result<CachedDns>) {
        let mut inflight = dns_inflight().lock().expect("DNS inflight");
        inflight.remove(&self.name);
        let _ = self
            .sender
            .send(result.as_ref().cloned().map_err(ToString::to_string));
    }
}
impl Drop for DnsLeader {
    fn drop(&mut self) {
        let mut map = dns_inflight().lock().expect("DNS inflight");
        if map
            .get(&self.name)
            .is_some_and(|sender| sender.same_channel(&self.sender))
        {
            map.remove(&self.name);
            let _ = self.sender.send(Err("DNS lookup cancelled".into()));
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DnsTransition {
    Normal,
    Grace,
    Resetting,
}

#[derive(Debug)]
struct DnsPaused;
impl std::fmt::Display for DnsPaused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DNS paused during transport transition")
    }
}
impl std::error::Error for DnsPaused {}

#[cfg(unix)]
fn dup_owned_fd(fd: &OwnedFd) -> io::Result<OwnedFd> {
    let duped = unsafe { libc::dup(fd.as_raw_fd()) };
    if duped < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(duped) })
}

/// Drop TUN fd / QUIC session and ask helper to restore netcfg + destroy_tun bookkeeping.
async fn do_set_mode(state: &SharedState, mode: Mode) -> Result<ControlResponse> {
    if state.lock().await.platform.is_some() {
        let mut cfg = state.lock().await.config_doc.clone();
        cfg.mode = mode;
        embedded::apply_rules(state, cfg).await?;
        return Ok(ControlResponse::Ok);
    }
    {
        let mut st = state.lock().await;
        let mut cfg = st.config_doc.clone();
        cfg.mode = mode;
        st.rebuild_effective_rules(cfg)?;
    }
    sync_global_routes(state).await?;
    Ok(ControlResponse::Ok)
}

const MAX_CONTROL_LINE_BYTES: usize = 1024 * 1024;

fn debug_probes_enabled() -> bool {
    cfg!(debug_assertions) || std::env::var_os("DODO_ENABLE_DEBUG_PROBES").is_some()
}

#[cfg(unix)]
fn authorize_control_peer(stream: &UnixStream) -> Result<()> {
    let cred = stream.peer_cred().context("control peer_cred")?;
    let euid = unsafe { libc::geteuid() } as u32;
    let uid = cred.uid() as u32;
    if !dodo_bridge::control::is_allowed_peer_uid(uid, euid, true) {
        anyhow::bail!("control peer uid {uid} denied (expected {euid} or 0)");
    }
    Ok(())
}

/// Install or clear OpenVPN-style split-default when mode/connection/tun change.
#[cfg(unix)]
pub async fn run(cfg: ControlConfig) -> Result<()> {
    let sock_path = cfg.sock_path.clone();
    let mut sigterm = signal(SignalKind::terminate()).context("install SIGTERM watcher")?;
    let mut sigint = signal(SignalKind::interrupt()).context("install SIGINT watcher")?;

    if cfg.replace {
        if let Some(pid) = lifecycle::read_pidfile(&sock_path)? {
            warn!(pid, "replace: terminating previous client");
            lifecycle::terminate_pid(pid, lifecycle::CLIENT_REPLACE_GRACE_MS);
        }
    }

    let mut lock = match InstanceLock::try_acquire(&sock_path) {
        Ok(l) => l,
        Err(e) if !cfg.replace => return Err(e),
        Err(_) => {
            if let Some(pid) = lifecycle::read_pidfile(&sock_path)? {
                warn!(pid, "replace: retry terminate after lock failure");
                lifecycle::terminate_pid(pid, lifecycle::CLIENT_REPLACE_GRACE_MS);
            }
            InstanceLock::try_acquire(&sock_path)?
        }
    };

    let euid = unsafe { libc::geteuid() } as u32;
    match std::fs::symlink_metadata(&sock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                anyhow::bail!("refusing symlink at control sock {}", sock_path.display());
            }
            if meta.uid() != euid {
                anyhow::bail!(
                    "refusing control sock {} owned by uid {} (expected {euid})",
                    sock_path.display(),
                    meta.uid()
                );
            }
            anyhow::ensure!(
                meta.file_type().is_socket(),
                "expected a stale control socket"
            );
            match std::os::unix::net::UnixStream::connect(&sock_path) {
                Ok(_) => anyhow::bail!("control socket already listening"),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                    ) => {}
                Err(e) => return Err(e.into()),
            }
            std::fs::remove_file(&sock_path)
                .with_context(|| format!("remove stale sock {}", sock_path.display()))?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| format!("lstat control sock {}", sock_path.display()));
        }
    }

    let (mut listener, id) = bind_control(&sock_path)?;
    let mut guard = SockGuard {
        path: sock_path.clone(),
        id,
    };
    let initial = AppState::new(&cfg);
    info!(
        version = dodo_core::VERSION,
        git_sha = dodo_core::GIT_SHA,
        git_dirty = dodo_core::GIT_DIRTY,
        path = %sock_path.display(),
        server = ?cfg.server,
        helper_sock = %cfg.helper_sock.display(),
        no_helper = initial.no_helper,
        apply_netcfg = initial.apply_netcfg,
        no_tun_pump = initial.no_tun_pump,
        dns_stub = ?initial.dns_stub,
        replace = cfg.replace,
        "control sock listening"
    );

    // Previous client may have been SIGKILL'd mid-teardown; helper still holds Capture.
    if initial.apply_netcfg && !initial.no_helper {
        let helper = cfg.helper_sock.clone();
        match tokio::task::spawn_blocking(move || helper_client::reset_netcfg(&helper)).await {
            Ok(Ok(())) => info!("startup helper reset_netcfg ok"),
            Ok(Err(e)) => warn!(error = %e, "startup helper reset_netcfg skipped"),
            Err(e) => warn!(error = %e, "startup helper reset_netcfg join"),
        }
    }
    maybe_flush_system_dns(cfg.helper_sock.clone(), initial.no_helper).await;

    let state = Arc::new(Mutex::new(initial));
    {
        let prefetch = Arc::clone(&state);
        tokio::spawn(async move {
            ensure_system_dns(&prefetch).await;
        });
    }
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    {
        let loop_state = Arc::clone(&state);
        let mut loop_shutdown = shutdown_tx.subscribe();
        tokio::spawn(async move {
            auto_reconnect_loop(loop_state, &mut loop_shutdown).await;
        });
    }

    // Hot-reload: poll mtime of last `load_config` path.
    {
        let watch_state = Arc::clone(&state);
        let mut watch_shutdown = shutdown_tx.subscribe();
        tokio::spawn(async move {
            config_file_watch_loop(watch_state, &mut watch_shutdown).await;
        });
    }

    // The initial bind already verified the socket. Accept queued clients
    // before the first recovery check can replace an unlinked listener.
    let period = Duration::from_secs(2);
    let mut watchdog = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    let mut recovery_failed = false;

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    info!("shutdown requested");
                    break;
                }
            }
            _ = sigterm.recv() => {
                info!("SIGTERM");
                let _ = shutdown_tx.send(true);
            }
            _ = sigint.recv() => {
                info!("SIGINT");
                let _ = shutdown_tx.send(true);
            }
            _ = watchdog.tick() => {
                match guard.restore(&mut lock) {
                    Ok(Some(new_listener)) => {
                        listener = new_listener;
                        recovery_failed = false;
                        info!("control socket restored");
                    }
                    Ok(None) => recovery_failed = false,
                    Err(e) => {
                        if !recovery_failed {
                            warn!(error = %e, "control socket recovery deferred");
                        }
                        recovery_failed = true;
                    }
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _addr)) => {
                        if let Err(e) = authorize_control_peer(&stream) {
                            warn!(error = %e, "control peer rejected");
                            continue;
                        }
                        let state = Arc::clone(&state);
                        let shutdown_tx = shutdown_tx.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_client(stream, state, shutdown_tx).await {
                                warn!(error = %e, "control client error");
                            }
                        });
                    }
                    Err(e) => {
                        warn!(error = %e, "accept failed");
                    }
                }
            }
        }
    }

    // Disconnect-equivalent cleanup (TUN fd + helper netcfg), not clear_session alone.
    {
        let mut st = state.lock().await;
        st.want_connected = false;
        st.connect_revision = st.connect_revision.wrapping_add(1);
        st.connect_cancel.notify_waiters();
        st.session_was_up = false;
    }
    teardown_session(&state).await;

    Ok(())
}

#[cfg(unix)]
fn bind_control(sock_path: &std::path::Path) -> Result<(UnixListener, (u64, u64))> {
    let euid = unsafe { libc::geteuid() } as u32;
    let listener =
        UnixListener::bind(sock_path).with_context(|| format!("bind {}", sock_path.display()))?;
    let bound_meta = std::fs::symlink_metadata(sock_path)
        .with_context(|| format!("lstat bound control sock {}", sock_path.display()))?;
    anyhow::ensure!(
        !bound_meta.file_type().is_symlink()
            && bound_meta.file_type().is_socket()
            && bound_meta.uid() == euid,
        "bound control sock {} has unexpected type or owner",
        sock_path.display()
    );
    std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("chmod 0600 {}", sock_path.display()))?;
    Ok((listener, (bound_meta.dev(), bound_meta.ino())))
}

#[cfg(unix)]
struct SockGuard {
    path: PathBuf,
    id: (u64, u64),
}

#[cfg(unix)]
impl SockGuard {
    fn restore(&mut self, lock: &mut InstanceLock) -> Result<Option<UnixListener>> {
        match std::fs::symlink_metadata(&self.path) {
            Ok(meta) => {
                anyhow::ensure!(
                    (meta.dev(), meta.ino()) == self.id,
                    "another entry owns {}",
                    self.path.display()
                );
                lock.restore()?;
                Ok(None)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                lock.restore()?;
                let (listener, id) = bind_control(&self.path)?;
                self.id = id;
                Ok(Some(listener))
            }
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(unix)]
impl Drop for SockGuard {
    fn drop(&mut self) {
        if std::fs::symlink_metadata(&self.path).is_ok_and(|m| (m.dev(), m.ino()) == self.id) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

async fn handle_client(
    #[cfg(windows)] stream: tokio::net::windows::named_pipe::NamedPipeServer,
    #[cfg(unix)] stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    state: SharedState,
    shutdown_tx: watch::Sender<bool>,
) -> Result<()> {
    let mut reader = BufReader::new(stream);
    let mut buf = Vec::new();

    loop {
        buf.clear();
        let n = (&mut reader)
            .take((MAX_CONTROL_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf)
            .await
            .context("read line")?;
        if n == 0 {
            break;
        }
        if buf.len() > MAX_CONTROL_LINE_BYTES {
            let resp = ControlResponse::Error {
                code: "request_too_large".into(),
                message: format!("control request exceeds {MAX_CONTROL_LINE_BYTES} bytes"),
            };
            let _ = write_response(&mut reader, &resp).await;
            anyhow::bail!("control request line exceeded {MAX_CONTROL_LINE_BYTES} bytes");
        }
        let line_str = match String::from_utf8(std::mem::take(&mut buf)) {
            Ok(s) => s,
            Err(e) => {
                let resp = ControlResponse::Error {
                    code: "bad_request".into(),
                    message: format!("request utf-8: {e}"),
                };
                write_response(&mut reader, &resp).await?;
                continue;
            }
        };
        let line = line_str.trim();
        if line.is_empty() {
            continue;
        }

        let req: ControlRequest = match serde_json::from_str(line) {
            Ok(r) => r,
            Err(e) => {
                let resp = ControlResponse::Error {
                    code: "bad_request".into(),
                    message: format!("{e:#}"),
                };
                write_response(&mut reader, &resp).await?;
                continue;
            }
        };

        #[cfg(windows)]
        let (resp, do_shutdown) = {
            let sid = dodo_bridge::control::pipe_client_sid(reader.get_ref())?;
            CALLER_SID.scope(sid, dispatch(req, &state)).await
        };
        #[cfg(unix)]
        let (resp, do_shutdown) = dispatch(req, &state).await;
        write_response(&mut reader, &resp).await?;
        if do_shutdown {
            let _ = shutdown_tx.send(true);
            break;
        }
    }

    Ok(())
}

async fn write_response(
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    resp: &ControlResponse,
) -> Result<()> {
    let mut line = serde_json::to_string(resp).context("serialize response")?;
    line.push('\n');
    writer
        .write_all(line.as_bytes())
        .await
        .context("write response")?;
    writer.flush().await.context("flush response")?;
    Ok(())
}

#[cfg(windows)]
tokio::task_local! { static CALLER_SID: String; }

#[cfg(any(windows, test))]
impl AppState {
    fn owns_credentials(&self, sid: &str) -> bool {
        sid == "S-1-5-18"
            || self
                .credential_owner_sid
                .as_deref()
                .is_none_or(|owner| owner == sid)
    }

    // Called with the state mutex held through the corresponding mutation.
    fn authorize(&mut self, sid: &str, replacing: bool) -> Result<()> {
        if !self.owns_credentials(sid) {
            anyhow::ensure!(
                !self.connected && !self.want_connected && !self.holding(),
                "another Windows user owns the active connection"
            );
            self.clear_auth();
            anyhow::ensure!(replacing, "provide credentials for this Windows user");
        }
        if sid != "S-1-5-18" || self.credential_owner_sid.is_none() {
            self.credential_owner_sid = Some(sid.to_owned());
        }
        Ok(())
    }

    fn clear_auth(&mut self) {
        self.username = None;
        for secret in [self.password.take(), self.session_token.take()]
            .into_iter()
            .flatten()
        {
            for byte in &mut secret.into_bytes() {
                unsafe { std::ptr::write_volatile(byte, 0) };
            }
        }
    }

    fn validate_request(&self, req: &ControlRequest) -> Result<()> {
        if self.service_mode {
            match req {
                ControlRequest::LoadConfig { path: Some(_), .. } => {
                    anyhow::bail!("service requires inline YAML or PutConfigYaml")
                }
                ControlRequest::ImportProfile { yaml }
                | ControlRequest::SaveProfile { yaml, .. } => {
                    let profile = dodo_core::ClientProfile::from_yaml_str(yaml)?;
                    validate_service_profile(&profile)?;
                }
                _ => {}
            }
        }
        Ok(())
    }
}

#[cfg(any(windows, test))]
pub fn validate_service_profile(profile: &dodo_core::ClientProfile) -> Result<()> {
    anyhow::ensure!(
        !matches!(profile.tls.effective_mode(), Ok(TlsMode::Files))
            && (profile.rules.is_some() || profile.rules_file.is_none()),
        "external files prohibited: use --issue-client-profile with tls.mode=inline and inline rules"
    );
    Ok(())
}

#[cfg(windows)]
fn caller_sid() -> String {
    // Only in-process requests lack a pipe identity.
    CALLER_SID
        .try_with(Clone::clone)
        .unwrap_or_else(|_| "S-1-5-18".into())
}
#[cfg(windows)]
fn denied(error: anyhow::Error) -> ControlResponse {
    ControlResponse::Error {
        code: "access_denied".into(),
        message: error.to_string(),
    }
}

async fn dispatch(req: ControlRequest, state: &SharedState) -> (ControlResponse, bool) {
    #[cfg(windows)]
    if let Err(e) = state.lock().await.validate_request(&req) {
        return (denied(e), false);
    }
    let _profile_io = match req {
        ControlRequest::SaveProfile { .. }
        | ControlRequest::DeleteProfile { .. }
        | ControlRequest::SelectProfile { .. }
        | ControlRequest::ImportProfile { .. }
        | ControlRequest::SetMode { .. }
        | ControlRequest::SetSyncCloud { .. }
        | ControlRequest::LoadConfig { .. }
        | ControlRequest::PutConfigYaml { .. }
        | ControlRequest::ReloadConfig
        | ControlRequest::PinDomain { .. } => {
            let lock = state.lock().await.profile_io.clone();
            Some(lock.lock_owned().await)
        }
        _ => None,
    };
    match req {
        ControlRequest::Ping => (ControlResponse::Pong, false),
        ControlRequest::GetState => {
            let st = state.lock().await;
            (st.state_response(), false)
        }
        ControlRequest::SetMode { mode } => match do_set_mode(state, mode).await {
            Ok(resp) => (resp, false),
            Err(e) => (
                ControlResponse::Error {
                    code: "set_mode_failed".into(),
                    message: format!("{e:#}"),
                },
                false,
            ),
        },
        ControlRequest::EvalRule {
            domain,
            ip,
            country,
        } => {
            match do_eval_rule(state, domain.as_deref(), ip.as_deref(), country.as_deref()).await {
                Ok(outbound) => (ControlResponse::RuleResult { outbound }, false),
                Err(e) => (
                    ControlResponse::Error {
                        code: "eval_rule_failed".into(),
                        message: format!("{e:#}"),
                    },
                    false,
                ),
            }
        }
        ControlRequest::Connect => {
            {
                let mut st = state.lock().await;
                #[cfg(windows)]
                if let Err(e) = st.authorize(&caller_sid(), false) {
                    return (denied(e), false);
                }
                if st.server.is_none() && st.profile_yaml.is_none() {
                    st.last_error = Some("请先导入配置".into());
                    return (
                        ControlResponse::Error {
                            code: dodo_bridge::control::ERR_NO_PROFILE.into(),
                            message: "请先导入配置，或显式指定 --server".into(),
                        },
                        false,
                    );
                }
                st.begin_connect();
            }
            match do_connect(state).await {
                Ok(resp) => (resp, false),
                Err(e) => {
                    let retry = {
                        let st = state.lock().await;
                        crate::reconnect::should_auto_reconnect(
                            st.want_connected,
                            st.connected,
                            st.session_was_up,
                        )
                    };
                    if retry {
                        state.lock().await.reconnect_nudge.notify_one();
                    }
                    (
                        ControlResponse::Error {
                            code: "connect_failed".into(),
                            message: format!("{e:#}"),
                        },
                        false,
                    )
                }
            }
        }
        ControlRequest::Disconnect => {
            {
                let mut st = state.lock().await;
                #[cfg(windows)]
                if !st.owns_credentials(&caller_sid()) && (st.connected || st.want_connected) {
                    return (
                        denied(anyhow::anyhow!(
                            "another Windows user owns the active connection"
                        )),
                        false,
                    );
                }
                if session_lifecycle::begin_disconnect(state, &mut st) {
                    return (st.state_response(), false);
                }
            }
            teardown_session(state).await;
            let st = state.lock().await;
            (st.state_response(), false)
        }
        ControlRequest::DebugInject { hex } => {
            if !debug_probes_enabled() {
                return (
                    ControlResponse::Error {
                        code: "debug_probe_disabled".into(),
                        message: "debug probes are disabled in release builds".into(),
                    },
                    false,
                );
            }
            match do_debug_inject(state, &hex).await {
                Ok(reply_hex) => (ControlResponse::Injected { reply_hex }, false),
                Err(e) => (
                    ControlResponse::Error {
                        code: "debug_inject_failed".into(),
                        message: format!("{e:#}"),
                    },
                    false,
                ),
            }
        }
        ControlRequest::DebugProbe { dst, payload } => {
            if !debug_probes_enabled() {
                return (
                    ControlResponse::Error {
                        code: "debug_probe_disabled".into(),
                        message: "debug probes are disabled in release builds".into(),
                    },
                    false,
                );
            }
            match do_debug_probe(state, &dst, &payload).await {
                Ok(reply_hex) => (ControlResponse::Injected { reply_hex }, false),
                Err(e) => (
                    ControlResponse::Error {
                        code: "debug_probe_failed".into(),
                        message: format!("{e:#}"),
                    },
                    false,
                ),
            }
        }
        ControlRequest::DebugTcpProbe { dst, payload } => {
            if !debug_probes_enabled() {
                return (
                    ControlResponse::Error {
                        code: "debug_probe_disabled".into(),
                        message: "debug probes are disabled in release builds".into(),
                    },
                    false,
                );
            }
            match do_debug_tcp_probe(state, &dst, &payload).await {
                Ok(reply_hex) => (ControlResponse::Injected { reply_hex }, false),
                Err(e) => (
                    ControlResponse::Error {
                        code: "debug_tcp_probe_failed".into(),
                        message: format!("{e:#}"),
                    },
                    false,
                ),
            }
        }
        // Desktop and mobile use this fixed-payload echo for tunnel latency
        // in all builds. Keep the legacy wire name for existing clients.
        ControlRequest::DebugIcmpProbe { dst } => match do_debug_icmp_probe(state, &dst).await {
            Ok(reply_hex) => (ControlResponse::Injected { reply_hex }, false),
            Err(e) => (
                ControlResponse::Error {
                    code: if e.is::<tokio::time::error::Elapsed>() {
                        "icmp_timeout"
                    } else {
                        "debug_icmp_probe_failed"
                    }
                    .into(),
                    message: format!("{e:#}"),
                },
                false,
            ),
        },
        ControlRequest::GetNetcfg => match do_get_netcfg(state).await {
            Ok(resp) => (resp, false),
            Err(e) => (
                ControlResponse::Error {
                    code: "get_netcfg_failed".into(),
                    message: format!("{e:#}"),
                },
                false,
            ),
        },
        ControlRequest::LoadConfig { path, yaml } => {
            match do_load_config(state, path.as_deref(), yaml.as_deref()).await {
                Ok(()) => (ControlResponse::Ok, false),
                Err(e) => (
                    ControlResponse::Error {
                        code: "load_config_failed".into(),
                        message: format!("{e:#}"),
                    },
                    false,
                ),
            }
        }
        ControlRequest::PutConfigYaml { yaml } => {
            match do_load_config(state, None, Some(&yaml)).await {
                Ok(()) => (ControlResponse::Ok, false),
                Err(e) => (
                    ControlResponse::Error {
                        code: "put_config_failed".into(),
                        message: format!("{e:#}"),
                    },
                    false,
                ),
            }
        }
        ControlRequest::ReloadConfig => match do_reload_config(state).await {
            Ok(()) => (ControlResponse::Ok, false),
            Err(e) => (
                ControlResponse::Error {
                    code: "reload_config_failed".into(),
                    message: format!("{e:#}"),
                },
                false,
            ),
        },
        ControlRequest::GetCloudRules => (state.lock().await.cloud_response(), false),
        ControlRequest::SetSyncCloud { enabled } => {
            let mut cfg = state.lock().await.config_doc.clone();
            cfg.sync_cloud = enabled;
            match apply_config(state, cfg, None).await {
                Ok(()) => (state.lock().await.cloud_response(), false),
                Err(e) => (
                    ControlResponse::Error {
                        code: "set_sync_cloud_failed".into(),
                        message: format!("{e:#}"),
                    },
                    false,
                ),
            }
        }
        ControlRequest::GetConfigYaml => match do_get_config_yaml(state).await {
            Ok(yaml) => (ControlResponse::ConfigYaml { yaml }, false),
            Err(e) => (
                ControlResponse::Error {
                    code: "get_config_failed".into(),
                    message: format!("{e:#}"),
                },
                false,
            ),
        },
        ControlRequest::GetStatus => {
            let st = state.lock().await;
            let (bytes_up, bytes_down) = st.traffic.snapshot();
            let has_password = st.password.as_ref().map(|p| !p.is_empty()).unwrap_or(false);
            #[cfg(windows)]
            let visible = st.owns_credentials(&caller_sid());
            #[cfg(not(windows))]
            let visible = true;
            let datapath = st.health.snapshot(st.connected);
            (
                ControlResponse::Status {
                    state: if st.holding() {
                        "holding"
                    } else if st.connected {
                        "connected"
                    } else if st.want_connected {
                        "dialing"
                    } else {
                        "idle"
                    }
                    .into(),
                    profile_loaded: st.profile_yaml.is_some(),
                    diagnostics_schema: 1,
                    connected: st.connected,
                    mode: st.mode,
                    server: st
                        .server
                        .map(|s| s.to_string())
                        .or_else(|| st.server_str.clone()),
                    tun_name: st.tun_name.clone(),
                    last_error: st.last_error.clone(),
                    session_gen: st.session_gen,
                    can_reconnect: st.server.is_some() || st.profile_yaml.is_some(),
                    want_connected: st.want_connected,
                    camouflage: Some(st.camouflage.clone()),
                    tls_mode: Some(format!("{:?}", st.tls.mode).to_ascii_lowercase()),
                    ech_enabled: st.ech_enabled,
                    username: st.username.clone().filter(|_| visible),
                    bytes_up,
                    bytes_down,
                    has_password: visible
                        && (has_password
                            || (cfg!(windows)
                                && st.session_token.as_ref().is_some_and(|s| !s.is_empty()))),
                    version: dodo_core::VERSION.into(),
                    git_sha: dodo_core::GIT_SHA.into(),
                    git_dirty: dodo_core::GIT_DIRTY,
                    transport: dodo_bridge::control::TransportStatus {
                        tcp_mode: st.connection.as_ref().map(|_| {
                            if st.health.connect_relay.lock().unwrap().upgrade().is_some() {
                                "connect"
                            } else {
                                "packet"
                            }
                            .into()
                        }),
                        data_channels: st
                            .connection
                            .as_ref()
                            .map_or(0, |c| c.data_channels() as u32),
                        reserved_channels: st
                            .connection
                            .as_ref()
                            .map_or(0, |c| u32::from(c.is_pool())),
                        configured: st.transport_mode(),
                        active: st.connection.as_ref().map(|c| c.mode()),
                        protocol: st.connection.as_ref().map(|c| c.protocol().into()),
                        state: if st.connected {
                            "connected"
                        } else if st.holding() {
                            "holding"
                        } else {
                            "disconnected"
                        }
                        .into(),
                    },
                    datapath,
                },
                false,
            )
        }
        ControlRequest::GetDiagnostics { live } => {
            let context = tokio::time::timeout(Duration::from_millis(500), state.lock()).await;
            let (target, current) = match context {
                Ok(st) => (
                    st.diagnostic_target(),
                    serde_json::json!({"connected":st.connected,"want_connected":st.want_connected,
                    "session_gen":st.session_gen,"revision":st.connect_revision,"transport":st.transport_mode(),"tun":st.tun_name,
                    "last_error":st.last_error.as_deref().map(crate::flight_recorder::redact),"datapath":st.health.snapshot(st.connected),
                    "quic_peer":st.server,"tcp_peer":st.tcp_server}),
                ),
                Err(_) => (
                    None,
                    serde_json::json!({"error":"control state lock busy; history still available"}),
                ),
            };
            if live {
                if let Some(target) = target {
                    tokio::join!(
                        crate::network_evidence::collect(target.clone(), "manual_export"),
                        crate::network_evidence::observe_icmp(target)
                    );
                }
            }
            let mut data = crate::flight_recorder::export();
            data["current"] = current;
            data["persisted"] = tokio::task::spawn_blocking(crate::flight_recorder::persisted)
                .await
                .unwrap_or_else(|e| serde_json::json!({"error":e.to_string()}));
            (ControlResponse::Diagnostics { data }, false)
        }
        ControlRequest::Reconnect => match do_reconnect(state).await {
            Ok(resp) => (resp, false),
            Err(e) => (
                ControlResponse::Error {
                    code: "reconnect_failed".into(),
                    message: format!("{e:#}"),
                },
                false,
            ),
        },
        action @ (ControlRequest::ListProfiles
        | ControlRequest::SaveProfile { .. }
        | ControlRequest::SelectProfile { .. }
        | ControlRequest::DeleteProfile { .. }) => (
            desktop_profiles::run(state, action)
                .await
                .unwrap_or_else(|error| ControlResponse::Error {
                    code: "profile_management_failed".into(),
                    message: format!("{error:#}"),
                }),
            false,
        ),
        ControlRequest::ImportProfile { yaml } => match apply_import_profile(state, &yaml).await {
            Ok(()) => (ControlResponse::Ok, false),
            Err(e) => (
                ControlResponse::Error {
                    code: "import_profile_failed".into(),
                    message: format!("{e:#}"),
                },
                false,
            ),
        },
        ControlRequest::GetProfile => {
            let st = state.lock().await;
            match &st.profile_yaml {
                Some(yaml) => {
                    #[cfg(windows)]
                    let yaml = crate::persist::public_profile(yaml).unwrap_or_default();
                    (
                        ControlResponse::ProfileYaml {
                            yaml: yaml.clone(),
                            profile_id: crate::persist::profiles::active_id(),
                        },
                        false,
                    )
                }
                None => (
                    ControlResponse::Error {
                        code: "no_profile".into(),
                        message: "no connection profile imported".into(),
                    },
                    false,
                ),
            }
        }
        ControlRequest::GetPrefs => {
            let prefs = crate::persist::load_prefs();
            let st = state.lock().await;
            (
                ControlResponse::Prefs {
                    flush_dns_on_start: prefs.flush_dns_on_start,
                    capacity: prefs.capacity,
                    transport_mode: st.transport_mode(),
                    tcp_available: st.tcp_server.is_some() || st.transport.tls_tcp_remote.is_some(),
                },
                false,
            )
        }
        ControlRequest::SetPrefs {
            flush_dns_on_start,
            capacity,
            transport_mode,
        } => {
            let mut prefs = crate::persist::load_prefs();
            prefs.flush_dns_on_start = flush_dns_on_start;
            if let Some(capacity) = capacity {
                prefs.capacity = capacity;
            }
            let st = state.lock().await;
            if st.connected
                && st
                    .connection
                    .as_ref()
                    .is_some_and(|c| c.mode() == dodo_core::profile::TransportMode::TlsTcp)
            {
                if let Some(n) = prefs.capacity.tcp_channels {
                    let max = st.health.limits.peer_tcp_channels;
                    if n > max {
                        return (
                            ControlResponse::Error {
                                code: "invalid_tcp_channels".into(),
                                message: format!(
                                    "TCP data channels must not exceed server limit {max}"
                                ),
                            },
                            false,
                        );
                    }
                }
            }
            if transport_mode == Some(dodo_core::profile::TransportMode::TlsTcp)
                && st.tcp_server.is_none()
                && st.transport.tls_tcp_remote.is_none()
            {
                return (
                    ControlResponse::Error {
                        code: "invalid_transport".into(),
                        message: "profile has no TCP endpoint".into(),
                    },
                    false,
                );
            }
            if let Some(mode) = transport_mode {
                prefs
                    .transport_by_profile
                    .insert(st.transport_key.clone(), mode);
            }
            match crate::persist::write_prefs(&prefs) {
                Ok(()) => (
                    ControlResponse::Prefs {
                        flush_dns_on_start,
                        capacity: prefs.capacity,
                        transport_mode: st.transport_mode(),
                        tcp_available: st.tcp_server.is_some()
                            || st.transport.tls_tcp_remote.is_some(),
                    },
                    false,
                ),
                Err(e) => (
                    ControlResponse::Error {
                        code: "set_prefs_failed".into(),
                        message: format!("{e:#}"),
                    },
                    false,
                ),
            }
        }
        #[cfg(windows)]
        ControlRequest::SetCredentials {
            username,
            password,
            session_token,
            expected_profile_target,
        } => {
            let mut st = state.lock().await;
            if let Some(expected) = expected_profile_target
                && st
                    .profile_yaml
                    .as_deref()
                    .and_then(|yaml| {
                        dodo_bridge::control::saved_credential_target(
                            yaml,
                            crate::persist::profiles::active_id().as_deref(),
                        )
                    })
                    .as_ref()
                    != Some(&expected)
            {
                return (
                    ControlResponse::Error {
                        code: "profile_changed".into(),
                        message: "Reload the active profile".into(),
                    },
                    false,
                );
            }
            if let Err(e) = st.authorize(&caller_sid(), true) {
                return (denied(e), false);
            }
            st.clear_auth();
            st.username = Some(username).filter(|s| !s.is_empty());
            st.password = Some(password).filter(|s| !s.is_empty());
            st.session_token = session_token.filter(|s| !s.is_empty());
            crate::flight_recorder::protect(
                st.password.iter().chain(st.session_token.iter()).cloned(),
            );
            (ControlResponse::Ok, false)
        }
        #[cfg(unix)]
        ControlRequest::SetCredentials { username, password } => {
            let mut st = state.lock().await;
            crate::flight_recorder::protect([password.clone()]);
            if let Err(e) = crate::persist::write_credentials(&crate::persist::StoredCredentials {
                username: username.clone(),
                password: password.clone(),
                ..Default::default()
            }) {
                (
                    ControlResponse::Error {
                        code: "persist_credentials_failed".into(),
                        message: format!("{e:#}"),
                    },
                    false,
                )
            } else {
                st.username = Some(username);
                st.password = Some(password);
                st.session_token = None;
                (ControlResponse::Ok, false)
            }
        }
        ControlRequest::ResolveDns { name, system } => {
            match do_resolve_dns(state, &name, system).await {
                Ok((n, ip, via)) => {
                    let _ = do_notify_dns_answers(state, &n, &[ip.to_string()]).await;
                    (
                        ControlResponse::DnsResult {
                            name: n,
                            ip: ip.to_string(),
                            via: Some(via),
                        },
                        false,
                    )
                }
                Err(e) => (
                    ControlResponse::Error {
                        code: "resolve_dns_failed".into(),
                        message: format!("{e:#}"),
                    },
                    false,
                ),
            }
        }
        ControlRequest::NotifyDnsAnswers { domain, ips } => {
            match do_notify_dns_answers(state, &domain, &ips).await {
                Ok(()) => (ControlResponse::Ok, false),
                Err(e) => (
                    ControlResponse::Error {
                        code: "notify_dns_answers_failed".into(),
                        message: format!("{e:#}"),
                    },
                    false,
                ),
            }
        }
        ControlRequest::GetDnsPolicy => {
            let st = state.lock().await;
            let hold = st.dns_paused();
            let dns_epoch = *st.dns_epoch.borrow();
            let capture_active = (st.connected || hold) && st.mode != Mode::Off;
            (
                ControlResponse::DnsPolicy {
                    dns_epoch,
                    filter_aaaa: capture_active && st.ipv6.filter_aaaa,
                    hold,
                    capture_active,
                },
                false,
            )
        }
        ControlRequest::DnsQuery { name, dns_epoch } => {
            match do_dns_query_opts(state, &name, true, dns_epoch).await {
                Ok(resp) => (resp, false),
                Err(e) => (
                    ControlResponse::Error {
                        code: if e.is::<DnsPaused>() || state.lock().await.dns_paused() {
                            "hold"
                        } else {
                            "dns_query_failed"
                        }
                        .into(),
                        message: format!("{e:#}"),
                    },
                    false,
                ),
            }
        }
        ControlRequest::RouteDecide { domain } => match do_route_decide(state, &domain).await {
            Ok(resp) => {
                if let ControlResponse::RouteResult {
                    ref domain,
                    ref ip,
                    skipped: _,
                    ..
                } = resp
                {
                    if let Some(ip) = ip {
                        let _ = do_notify_dns_answers(state, domain, &[ip.clone()]).await;
                    }
                }
                (resp, false)
            }
            Err(e) => (
                ControlResponse::Error {
                    code: "route_decide_failed".into(),
                    message: format!("{e:#}"),
                },
                false,
            ),
        },
        ControlRequest::RouteProbe {
            domain,
            port,
            payload,
        } => match do_route_probe(state, &domain, port, &payload).await {
            Ok(resp) => (resp, false),
            Err(e) => (
                ControlResponse::Error {
                    code: "route_probe_failed".into(),
                    message: format!("{e:#}"),
                },
                false,
            ),
        },
        ControlRequest::TracePath { target } => match do_trace_path(state, &target).await {
            Ok(resp) => (resp, false),
            Err(e) => (
                ControlResponse::Error {
                    code: "trace_path_failed".into(),
                    message: format!("{e:#}"),
                },
                false,
            ),
        },
        ControlRequest::GetDnsLog => (dns_log_response(state).await, false),
        ControlRequest::ClearDnsLog => {
            state.lock().await.dns_log.clear();
            (dns_log_response(state).await, false)
        }
        ControlRequest::PinDomain { suffix, outbound } => {
            match do_pin_domain(state, &suffix, &outbound).await {
                Ok(resp) => (resp, false),
                Err(e) => (
                    ControlResponse::Error {
                        code: "pin_domain_failed".into(),
                        message: format!("{e:#}"),
                    },
                    false,
                ),
            }
        }
        ControlRequest::Shutdown => (ControlResponse::Ok, true),
    }
}

async fn do_load_config(state: &SharedState, path: Option<&str>, yaml: Option<&str>) -> Result<()> {
    if let Some(path) = path.filter(|p| !p.is_empty()) {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("read config path {path}"))?;
        let cfg = dodo_core::parse_config_yaml(&text)
            .with_context(|| format!("parse config path {path}"))?;
        apply_config(state, cfg, Some(PathBuf::from(path))).await
    } else if let Some(yaml) = yaml.filter(|y| !y.is_empty()) {
        let cfg = dodo_core::parse_config_yaml(yaml).context("parse config yaml")?;
        apply_config(state, cfg, None).await
    } else {
        anyhow::bail!("load_config requires path or yaml");
    }
}

async fn apply_config(state: &SharedState, cfg: Config, path: Option<PathBuf>) -> Result<()> {
    if state.lock().await.platform.is_some() {
        embedded::apply_rules(state, cfg).await?;
        #[cfg(windows)]
        if let Some(path) = path {
            let mut st = state.lock().await;
            st.config_mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
            st.last_config_path = Some(path);
        }
        return Ok(());
    }
    let saved = crate::persist::default_rules_path();
    if path.as_ref() != Some(&saved) {
        // Do not persist a document with invalid local rules. Cloud rules never enter this file.
        RuleEngine::from_config(&cfg).context("validate rules")?;
        let serialized = serde_yaml::to_string(&cfg).context("serialize rules")?;
        crate::persist::write_rules_yaml(&serialized).context("persist rules.yaml")?;
        if let Err(e) = crate::persist::sync_rules_into_profile(&cfg) {
            warn!(error = %e, "sync rules into profile failed");
        }
    }
    {
        let mut st = state.lock().await;
        if let Some(yaml) = &mut st.profile_yaml
            && let Ok(mut profile) = dodo_core::ClientProfile::from_yaml_str(yaml)
        {
            profile.rules = Some(cfg.clone());
            *yaml = dodo_core::client_profile_to_yaml(&profile)?;
        }
        st.rebuild_effective_rules(cfg)
            .context("build RuleEngine")?;
        // Inline edits preserve an external file watch. Do not reload our own writes.
        if path.is_some() || st.last_config_path.as_ref().is_none_or(|p| *p == saved) {
            let watched = path.unwrap_or(saved);
            st.config_mtime = std::fs::metadata(&watched)
                .ok()
                .and_then(|m| m.modified().ok());
            st.last_config_path = Some(watched);
        }
        st.last_error = None;
        info!(mode = ?st.mode, rules = st.config_doc.rules.len(), "config loaded");
    }
    if let Err(e) = sync_global_routes(state).await {
        warn!(error = %e, "capture sync after load_config failed");
    }
    Ok(())
}

async fn config_file_watch_loop(state: SharedState, shutdown: &mut watch::Receiver<bool>) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return;
                }
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(750)) => {}
        }
        let lock = state.lock().await.profile_io.clone();
        let _profile_io = lock.lock().await;
        let path = {
            let st = state.lock().await;
            st.last_config_path.clone()
        };
        let Some(path) = path else { continue };
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        let Ok(mtime) = meta.modified() else { continue };
        let prev = {
            let st = state.lock().await;
            st.config_mtime
        };
        match prev {
            None => {
                let mut st = state.lock().await;
                st.config_mtime = Some(mtime);
            }
            Some(prev) if mtime > prev => {
                info!(path = %path.display(), "config file changed; hot-reloading");
                if let Err(e) =
                    do_load_config(&state, Some(path.to_str().unwrap_or("")), None).await
                {
                    warn!(error = %e, "config hot-reload failed");
                }
            }
            Some(_) => {}
        }
    }
}

async fn do_reload_config(state: &SharedState) -> Result<()> {
    let path = {
        let st = state.lock().await;
        st.last_config_path
            .clone()
            .context("no prior load_config path to reload")?
    };
    do_load_config(state, Some(path.to_str().unwrap_or("")), None).await
}

async fn do_get_config_yaml(state: &SharedState) -> Result<String> {
    let st = state.lock().await;
    Ok(serde_yaml::to_string(&st.config_doc)?)
}

fn apply_imported_profile_to_state(
    st: &mut AppState,
    profile: &dodo_core::ClientProfile,
    server: Option<SocketAddr>,
    tcp_server: Option<SocketAddr>,
    dns_stub: Option<SocketAddr>,
) {
    let old_identity = (
        st.server_str.clone(),
        st.transport.tls_tcp_remote.clone(),
        st.sni.clone(),
        st.tls.ca.clone(),
        st.tls.ca_pem.clone(),
        st.tls.mode,
    );
    let new_identity = (
        Some(profile.remote.clone()),
        profile.transport.tls_tcp_remote.clone(),
        profile.sni.clone(),
        profile.tls.ca.clone(),
        profile.tls.ca_pem.clone(),
        profile.tls.mode,
    );
    let transport_changed = old_identity != new_identity;
    let is_dev_tls = matches!(profile.tls.effective_mode(), Ok(TlsMode::Dev) | Err(_));

    st.connect_revision = st.connect_revision.wrapping_add(1);
    st.server = server;
    st.server_str = Some(profile.remote.clone());
    st.ipv6 = profile.ipv6;
    st.kill_switch = profile.kill_switch;
    st.tcp_server = tcp_server;
    st.transport_key = profile.transport_key();
    if st
        .cloud_rules_endpoint
        .as_ref()
        .is_some_and(|key| key != &st.transport_key)
    {
        st.cloud_rules.clear();
        st.cloud_rules_rev = 0;
        st.cloud_rules_synced = false;
        st.cloud_rules_endpoint = None;
    }
    st.transport = profile.transport.clone();
    st.helper_sock = profile.helper_sock.clone();
    st.apply_launch_options(Some(profile), dns_stub);
    st.tls = profile.tls.clone();
    st.camouflage = profile.camouflage_spec();
    st.ech_enabled = profile.ech.enabled;
    st.ech_config_list_b64 = profile.ech.config_list_b64.clone();
    st.sni = profile.sni.clone();
    if transport_changed || is_dev_tls {
        // Never retain prior-server credentials across transport/CA switches or dev TLS.
        st.password = None;
        st.session_token = None;
    }
    if let Some(ref u) = profile.auth.username {
        if !u.is_empty() {
            st.username = Some(u.clone());
        }
    }
    if let Some(ref p) = profile.auth.password {
        if !p.is_empty() {
            st.password = Some(p.clone());
        }
    }
    if let Some(ref t) = profile.auth.session_token {
        if !t.is_empty() {
            st.session_token = Some(t.clone());
        }
    }
}

async fn apply_import_profile(state: &SharedState, yaml: &str) -> Result<()> {
    // A v1 caller still replaces the selected profile, never a different slot.
    if crate::persist::profiles::is_managed() {
        desktop_profiles::run(
            state,
            ControlRequest::SaveProfile {
                id: crate::persist::profiles::active_id(),
                name: String::new(),
                yaml: yaml.to_owned(),
            },
        )
        .await?;
        return Ok(());
    }
    let profile = dodo_core::ClientProfile::from_yaml_str(yaml).context("parse profile")?;
    // Restore the old helper before replacing its socket or resolving a
    // different server hostname against a deliberately paused stub.
    session_lifecycle::finish_dns_grace(state, None).await;
    let report = profile.verify(&dodo_core::VerifyOptions::default())?;
    info!(summary = %report.summary, "import_profile verified");
    #[cfg(unix)]
    let server = profile.remote_addr()?;
    #[cfg(unix)]
    let tcp_server = if profile.transport.tls_tcp_remote.is_some() {
        Some(profile.tls_tcp_addr(server)?)
    } else {
        None
    };
    let dns_stub = profile
        .dns_stub
        .as_deref()
        .map(str::parse)
        .transpose()
        .context("dns_stub")?;
    let lifecycle = state.lock().await.lifecycle.clone();
    let _operation = lifecycle.lock().await;
    let mut st = state.lock().await;
    anyhow::ensure!(
        !st.connected && !st.want_connected,
        "disconnect before importing a profile"
    );
    let mut cfg = st.config_doc.clone();
    if let Ok(rules) = profile.load_rules() {
        let disk = crate::persist::load_disk_rules().ok().flatten();
        let chosen = crate::persist::prefer_rules(Some(rules), disk);
        // Never replace a live non-empty config with empty profile rules.
        if chosen.rules.is_empty() && !st.config_doc.rules.is_empty() {
            info!("import_profile: keeping live rules (profile/disk rules empty)");
        } else {
            cfg = chosen;
        }
    }
    RuleEngine::from_config(&cfg)?;
    #[cfg(windows)]
    {
        let public = crate::persist::public_profile(yaml)?;
        st.authorize(&caller_sid(), true)?;
        crate::persist::write_profile_yaml(&public)?;
        let target = dodo_bridge::control::profile_credential_target(yaml);
        if target.is_none()
            || target
                != st
                    .profile_yaml
                    .as_deref()
                    .and_then(dodo_bridge::control::profile_credential_target)
            || profile.auth.password.is_some()
            || profile.auth.session_token.is_some()
        {
            st.clear_auth();
        }
        st.profile_yaml = Some(public);
    }
    #[cfg(unix)]
    let endpoints = (Some(server), tcp_server);
    #[cfg(windows)]
    let endpoints = (None, None);
    apply_imported_profile_to_state(&mut st, &profile, endpoints.0, endpoints.1, dns_stub);
    st.rebuild_effective_rules(cfg)?;
    #[cfg(unix)]
    {
        st.profile_yaml = Some(yaml.to_string());
        if let Err(e) = crate::persist::write_profile_yaml(yaml) {
            warn!(error = %e, "failed to persist imported profile");
        }
        // Persist username/password sidecar when present in imported YAML.
        // Username-only is still written so UI can show the account after restart
        // even before the user re-enters the password.
        let user = st.username.clone().unwrap_or_default();
        let pass = st.password.clone().unwrap_or_default();
        if !user.is_empty() {
            if let Err(e) = crate::persist::write_credentials(&crate::persist::StoredCredentials {
                username: user,
                password: pass,
                ..Default::default()
            }) {
                warn!(error = %e, "failed to persist credentials from profile");
            }
        }
    }
    Ok(())
}

async fn do_resolve_dns(
    state: &SharedState,
    name: &str,
    system: bool,
) -> Result<(String, std::net::Ipv4Addr, String)> {
    let mut changes = dns_subscription(state).await?;
    tokio::select! {
        biased;
        _ = changes.changed() => Err(anyhow::Error::new(DnsPaused)),
        result = resolve_toolbox_inner(state, name, system) => result,
    }
}

async fn dns_subscription(state: &SharedState) -> Result<watch::Receiver<u64>> {
    let st = state.lock().await;
    anyhow::ensure!(!st.dns_paused(), DnsPaused);
    Ok(st.dns_epoch.subscribe())
}

async fn resolve_toolbox_inner(
    state: &SharedState,
    name: &str,
    system: bool,
) -> Result<(String, std::net::Ipv4Addr, String)> {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() {
        anyhow::bail!("empty DNS name");
    }
    if state.lock().await.platform.is_some() {
        if let ControlResponse::DnsQueryResult { ips, upstream, .. } =
            do_dns_query_opts(state, &name, false, None).await?
        {
            return Ok((name, ips[0].parse()?, upstream));
        }
        anyhow::bail!("no answer")
    }
    if system {
        // A failed tunnel lookup does not authorize a physical retry.
        if state.lock().await.connected {
            let (ip, via) = lookup_a_via_tunnel(state, &name).await?;
            return Ok((name, ip, via));
        }
        let (ip, via) = lookup_a_for_toolbox(&name).await?;
        return Ok((name, ip, via));
    }
    let stub = {
        let st = state.lock().await;
        st.dns_stub
            .context("dns stub not configured (pass --dns-stub)")?
    };
    let ip = dns_stub::lookup_a(stub, &name).await?;
    Ok((name, ip, "stub".into()))
}

/// Toolbox DNS: UDP to 1.1.1.1 / 8.8.8.8, then timed getaddrinfo.
async fn lookup_a_for_toolbox(name: &str) -> Result<(std::net::Ipv4Addr, String)> {
    let resolvers: &[(&str, std::net::SocketAddr)] = &[
        ("udp:1.1.1.1", "1.1.1.1:53".parse().expect("static")),
        ("udp:8.8.8.8", "8.8.8.8:53".parse().expect("static")),
    ];
    let mut last = None;
    for (via, addr) in resolvers {
        match dns_stub::lookup_a_at(*addr, name, std::time::Duration::from_secs(2)).await {
            Ok(ip) => return Ok((ip, (*via).into())),
            Err(e) => {
                warn!(%name, resolver = %via, error = %e, "toolbox DNS attempt failed");
                last = Some(e);
            }
        }
    }
    match tokio::time::timeout(std::time::Duration::from_secs(2), lookup_a_system(name)).await {
        Ok(Ok(ip)) => Ok((ip, "system".into())),
        Ok(Err(e)) => Err(last.unwrap_or(e)),
        Err(_) => Err(last.unwrap_or_else(|| {
            anyhow::anyhow!(
                "system lookup_host timed out for {name} (global mode often breaks LAN DNS)"
            )
        })),
    }
}

/// DNS A query via the probe tunnel stream (server UDP egress) to `upstream` (`ip:port`).
async fn lookup_a_via_tunnel_upstream(
    state: &SharedState,
    name: &str,
    upstream: &str,
) -> Result<(dns_stub::DnsAResolution, String)> {
    let (pkt, id) = build_probe_dns_query(name, upstream)?;
    lookup_a_via_tunnel_upstream_gated(state, name, upstream, pkt, id, false).await
}

async fn try_lookup_a_via_tunnel_upstream(
    state: &SharedState,
    name: &str,
    upstream: &str,
) -> Result<(dns_stub::DnsAResolution, String)> {
    let (pkt, id) = build_probe_dns_query(name, upstream)?;
    lookup_a_via_tunnel_upstream_gated(state, name, upstream, pkt, id, true).await
}

fn build_probe_dns_query(name: &str, upstream: &str) -> Result<(Vec<u8>, u16)> {
    use dodo_core::{UdpV4Packet, build_udp_v4};

    let (host, port) = match upstream.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().unwrap_or(53)),
        None => (upstream, 53),
    };
    let dst_ip: std::net::Ipv4Addr = host
        .parse()
        .with_context(|| format!("dns upstream host {host}"))?;
    let id = dns_stub::fresh_dns_id();
    let q = dns_stub::build_a_query_with_id(name, id)?;
    let src_port = next_dns_sport();
    let pkt = build_udp_v4(&UdpV4Packet {
        src: "10.8.0.2".parse().expect("static"),
        dst: dst_ip,
        src_port,
        dst_port: port,
        payload: q,
    })
    .context("build DNS UDP")?;
    debug!(%name, %upstream, src_port, id, "tunnel DNS query");
    Ok((pkt, id))
}

async fn lookup_a_via_tunnel_upstream_gated(
    state: &SharedState,
    name: &str,
    upstream: &str,
    pkt: Vec<u8>,
    id: u16,
    try_only: bool,
) -> Result<(dns_stub::DnsAResolution, String)> {
    let _gate = if try_only {
        probe_io_gate()
            .try_lock()
            .map_err(|_| anyhow::anyhow!("probe DNS gate busy"))?
    } else {
        probe_io_gate().lock().await
    };
    let (mut streams, session_id) = take_probe_streams(state).await?;
    let result = inject_dns_until_match(&mut streams, &pkt, id, name).await;
    restore_probe_streams(state, streams, session_id).await;
    let res = result?;
    Ok((res, format!("tunnel:{upstream}")))
}

async fn inject_dns_until_match(
    streams: &mut TunnelStreams,
    pkt: &[u8],
    id: u16,
    name: &str,
) -> Result<dns_stub::DnsAResolution> {
    use dodo_core::{FRAME_TYPE_IP, view_udp_v4};

    let query = view_udp_v4(pkt).context("parse tunnel DNS query")?;
    tunnel::send_ip_frame_framed(&mut streams.send, pkt, streams.capsules, false).await?;
    let deadline = tokio::time::Instant::now() + TUNNEL_DNS_WAIT;
    loop {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            anyhow::bail!("tunnel DNS timeout for {name}");
        }
        let (ty, reply) = tokio::time::timeout(
            remain,
            tunnel::read_one_frame_framed(
                &mut streams.recv,
                &mut streams.recv_buf,
                streams.capsules,
            ),
        )
        .await
        .map_err(|_| anyhow::anyhow!("tunnel DNS timeout for {name}"))??;
        if ty != FRAME_TYPE_IP {
            continue;
        }
        let Ok(udp) = view_udp_v4(&reply) else {
            continue;
        };
        // This stream can contain late replies, and the resolver may use a custom port.
        if udp.src != query.dst
            || udp.src_port != query.dst_port
            || udp.dst != query.src
            || udp.dst_port != query.src_port
        {
            continue;
        }
        match dns_stub::match_a_resolution(&udp.payload, id, name) {
            Ok(dns_stub::DnsAResolutionMatch::Answer(res)) => return Ok(res),
            Ok(dns_stub::DnsAResolutionMatch::Finished(why)) => {
                anyhow::bail!("tunnel DNS {name}: {why}");
            }
            Err(_) => continue,
        }
    }
}

async fn lookup_a_via_tunnel(
    state: &SharedState,
    name: &str,
) -> Result<(std::net::Ipv4Addr, String)> {
    lookup_a_via_tunnel_upstream(state, name, "1.1.1.1:53")
        .await
        .map(|(res, via)| (res.ip, via))
}

/// Rule-aware DNS A for the local stub: PROXY → tunnel upstream, DIRECT → local UDP.
async fn do_dns_query(state: &SharedState, name: &str) -> Result<ControlResponse> {
    do_dns_query_opts(state, name, true, None).await
}

async fn do_dns_query_opts(
    state: &SharedState,
    name: &str,
    allow_fake_ip: bool,
    expected: Option<u64>,
) -> Result<ControlResponse> {
    use std::sync::atomic::Ordering::Relaxed;
    let (mut changes, stats) = {
        let st = state.lock().await;
        let stats = st.health.dns.clone();
        stats.queries.fetch_add(1, Relaxed);
        if st.dns_paused() || expected.is_some_and(|seen| seen != *st.dns_epoch.borrow()) {
            stats.paused.fetch_add(1, Relaxed);
            return Err(DnsPaused.into());
        }
        (st.dns_epoch.subscribe(), stats)
    };
    let epoch = *changes.borrow();
    let result = tokio::select! {
        biased;
        _ = changes.changed() => Err(anyhow::Error::new(DnsPaused)),
        response = do_dns_query_inner(state, name, allow_fake_ip, epoch) => response,
    };
    if let Err(error) = &result {
        let counter = if error.is::<DnsPaused>() {
            &stats.paused
        } else {
            &stats.errors
        };
        counter.fetch_add(1, Relaxed);
    }
    result
}

/// The OS may reuse a synthetic A record after our UDP answer expires.
/// Recheck the current policy and assignment under the same lock as DNS
/// invalidation. A stale packet must never launch a DIRECT lookup.
pub(crate) async fn refresh_fake_udp(
    state: &SharedState,
    fake: std::net::Ipv4Addr,
    id: u64,
) -> bool {
    let st = state.lock().await;
    let Some(name) = st.fake_udp.pending_name(fake, id) else {
        return false;
    };
    if st.dns_paused()
        || st.fake_zone.reverse_lookup_fake_ip(fake).as_deref() != Some(&name)
        || !fake_dns_answer(&st, &name).is_some_and(|hit| hit.ip == fake)
        || st
            .dns_neg
            .peek(&name)
            .is_some_and(|at| at.elapsed() < DNS_NEG_TTL)
    {
        return false;
    }
    st.delivery.remember(&name, &[fake]);
    if refresh_dns(state, &name, st.dns_epoch.subscribe(), Some(fake)) {
        st.health
            .fake_udp_refreshes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    true
}

// Subscribe while holding the same state lock used to accept the stale or
// synthetic answer. A transition before the first task poll must also cancel it.
fn refresh_dns(
    state: &SharedState,
    name: &str,
    mut changes: watch::Receiver<u64>,
    fake: Option<std::net::Ipv4Addr>,
) -> bool {
    let epoch = *changes.borrow();
    let kind = if fake.is_some() { "fake/" } else { "" };
    let key = format!("{:p}/{epoch}/{kind}{name}", Arc::as_ptr(state));
    let Ok(leader) = DnsLeader::start(key) else {
        return false;
    };
    // Bound eager and on-demand fake lookups together. Repeated requests
    // for the same name and epoch share the leader above.
    let permit = if fake.is_some() {
        static SLOTS: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
        let slots = SLOTS
            .get_or_init(|| tokio::sync::Semaphore::new(crate::session_slot::MAX_FAKE_LOOKUPS));
        let Ok(permit) = slots.try_acquire() else {
            return false;
        };
        Some(permit)
    } else {
        None
    };
    let state = state.clone();
    let name = name.to_owned();
    tokio::spawn(async move {
        let _permit = permit;
        let result = tokio::select! {
            biased;
            _ = changes.changed() => return,
            result = dns_query_uncached(&state, &name, epoch) => result,
        };
        let mut st = state.lock().await;
        if *st.dns_epoch.borrow() != epoch {
            return;
        }
        if let (Some(fake), Ok(hit)) = (fake, &result)
            && st.connected
            && st.connect_host
            && st.tcp_connect_active
            && hit.via_tunnel
            && st.fake_zone.reverse_lookup_fake_ip(fake).as_deref() == Some(&name)
        {
            st.fake_udp.insert(fake, hit.ip);
        }
        if let Err(e) = &result {
            cache_dns_error(&mut st, &name, e);
        }
        leader.finish(&result);
    });
    true
}

fn cache_dns_error(st: &mut AppState, name: &str, error: &anyhow::Error) {
    if !error.is::<DnsPaused>() {
        st.health
            .dns
            .upstream_errors
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    if dns_stub::is_finished_dns_err(error) {
        let key = name.to_string();
        st.dns_cache.remove(&key);
        st.dns_neg.insert(key, Instant::now());
    }
}

// A domain can bypass the upstream A lookup only when its tunnel route is
// known before IP classification and the server accepts hostname targets.
fn fake_dns_answer(st: &AppState, name: &str) -> Option<CachedDns> {
    if !st.fake_ip_enabled
        || !st.connected
        || !st.tcp_connect_active
        || !st.connect_host
        || st
            .platform
            .as_ref()
            .and_then(|p| p.zone.lookup_a(name))
            .is_some()
    {
        return None;
    }
    let route = dodo_core::resolve_dns_route_with(
        &st.config_doc,
        &st.rules,
        name,
        st.system_dns.as_deref(),
    );
    if route.reject || !route.via_tunnel {
        return None;
    }
    if st.mode != Mode::Global {
        st.rules.match_fast(&MatchInput {
            ip: None,
            domain: Some(name),
            country: None,
        })?;
    }
    let ip = st.fake_zone.lookup_a(name)?;
    let exp = explain_dns_hit(st, name, ip);
    Some(CachedDns {
        rule_source: exp.rule_source.as_str().into(),
        matched_rule: exp.rule,
        ip,
        outbound: exp.outbound,
        upstream: "fake-ip".into(),
        via_tunnel: true,
        via: "fake-ip".into(),
        at: Instant::now(),
    })
}

async fn do_dns_query_inner(
    state: &SharedState,
    name: &str,
    allow_fake_ip: bool,
    epoch: u64,
) -> Result<ControlResponse> {
    let started = Instant::now();
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() {
        anyhow::bail!("empty DNS name");
    }
    if !dns_stub::is_plausible_qname(&name) {
        anyhow::bail!("invalid DNS name {name}");
    }

    {
        let mut st = state.lock().await;
        anyhow::ensure!(*st.dns_epoch.borrow() == epoch, DnsPaused);
        anyhow::ensure!(!st.dns_paused(), DnsPaused);
        if allow_fake_ip && let Some(hit) = fake_dns_answer(&st, &name) {
            st.health
                .dns
                .synthetic_answers
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            st.delivery.remember(&name, &[hit.ip]);
            record_dns_hit(&mut st, &name, &hit);
            st.fake_udp.bind(state);
            if st.fake_udp.lookup_real(hit.ip).is_none() {
                refresh_dns(state, &name, st.dns_epoch.subscribe(), Some(hit.ip));
            }
            return Ok(ControlResponse::DnsQueryResult {
                name,
                ips: vec![hit.ip.to_string()],
                outbound: hit.outbound,
                upstream: hit.upstream,
                via_tunnel: hit.via_tunnel,
            });
        }
        if let Some(hit) = st.dns_cache.get(&name).cloned() {
            let age = hit.at.elapsed();
            if age < DNS_STALE_TTL {
                if age >= DNS_CACHE_TTL {
                    refresh_dns(state, &name, st.dns_epoch.subscribe(), None);
                }
                // SWR may outlive the DNS identity TTL. Keep rule classification
                // consistent with the answer actually returned to the application.
                st.delivery.remember(&name, &[hit.ip]);
                record_dns_hit(&mut st, &name, &hit);
                return Ok(ControlResponse::DnsQueryResult {
                    name,
                    ips: vec![hit.ip.to_string()],
                    outbound: hit.outbound,
                    upstream: hit.upstream,
                    via_tunnel: hit.via_tunnel,
                });
            }
            st.dns_cache.remove(&name);
        }
        if st
            .dns_neg
            .get(&name)
            .is_some_and(|at| at.elapsed() < DNS_NEG_TTL)
        {
            anyhow::bail!("cached NXDOMAIN/NODATA for {name}");
        }
    }

    // Independent services and different network generations must never
    // share an answer from an old path.
    let key = format!("{:p}/{epoch}/{name}", Arc::as_ptr(state));
    let hit = match DnsLeader::start(key) {
        Ok(leader) => {
            let result = dns_query_uncached(state, &name, epoch).await;
            if let Err(e) = &result {
                let mut st = state.lock().await;
                anyhow::ensure!(*st.dns_epoch.borrow() == epoch, DnsPaused);
                cache_dns_error(&mut st, &name, e);
            }
            leader.finish(&result);
            result?
        }
        Err(mut rx) => match rx.recv().await {
            Ok(Ok(hit)) => hit,
            Ok(Err(e)) => anyhow::bail!("{e}"),
            Err(_) => anyhow::bail!("in-flight DNS dropped for {name}"),
        },
    };
    {
        let mut st = state.lock().await;
        anyhow::ensure!(*st.dns_epoch.borrow() == epoch, DnsPaused);
        record_dns_hit(&mut st, &name, &hit);
    }
    info!(
        %name,
        ip = %hit.ip,
        outbound = %hit.outbound,
        upstream = %hit.upstream,
        via_tunnel = hit.via_tunnel,
        via = %hit.via,
        elapsed_ms = started.elapsed().as_millis() as u64,
        "dns_query"
    );
    Ok(ControlResponse::DnsQueryResult {
        name,
        ips: vec![hit.ip.to_string()],
        outbound: hit.outbound,
        upstream: hit.upstream,
        via_tunnel: hit.via_tunnel,
    })
}

fn discover_gate() -> &'static tokio::sync::Mutex<()> {
    static GATE: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    GATE.get_or_init(|| tokio::sync::Mutex::new(()))
}

async fn ensure_system_dns(state: &SharedState) {
    if state.lock().await.system_dns.is_some() {
        return;
    }
    let _gate = discover_gate().lock().await;
    if state.lock().await.system_dns.is_some() {
        return;
    }
    let found = tokio::task::spawn_blocking(crate::system_dns::discover)
        .await
        .ok()
        .flatten();
    let mut st = state.lock().await;
    if st.system_dns.is_none() {
        st.system_dns = found;
    }
}

async fn lookup_a_direct(
    state: &SharedState,
    name: &str,
    upstream_sa: std::net::SocketAddr,
    upstream: &str,
    epoch: u64,
) -> Result<(std::net::Ipv4Addr, String)> {
    let (fallbacks, protector, fallback_limit) = {
        let st = state.lock().await;
        anyhow::ensure!(
            !st.dns_paused() && *st.dns_epoch.borrow() == epoch,
            DnsPaused
        );
        let fallbacks = if st.system_dns.as_deref() == Some(upstream) {
            crate::system_dns::cached_fallbacks()
        } else {
            Vec::new()
        };
        (
            fallbacks,
            st.socket_protector.clone(),
            if st.platform.is_some() { 2 } else { 1 },
        )
    };
    let fb_sa: Vec<std::net::SocketAddr> = fallbacks
        .iter()
        .filter_map(|s| s.parse().ok())
        .filter(|sa| *sa != upstream_sa)
        .take(fallback_limit)
        .collect();
    let (ip, used) = dns_stub::lookup_a_hedged_protected(
        upstream_sa,
        &fb_sa,
        name,
        DIRECT_DNS_WAIT,
        DIRECT_DNS_HEDGE,
        protector.as_deref(),
    )
    .await?;
    Ok((ip, format!("direct:{used}")))
}

fn explain_dns_hit(
    st: &AppState,
    name: &str,
    ip: std::net::Ipv4Addr,
) -> dodo_core::ClassifyExplain {
    dodo_core::classify_geo_explain(
        &st.config_doc,
        &st.rules,
        std::net::IpAddr::V4(ip),
        Some(name),
        st.server.map(|s| s.ip()),
        st.delivery.geo().as_deref(),
    )
}

async fn dns_query_uncached(state: &SharedState, name: &str, epoch: u64) -> Result<CachedDns> {
    ensure_system_dns(state).await;
    let (route, connected, pump_up, embedded) = {
        let st = state.lock().await;
        anyhow::ensure!(*st.dns_epoch.borrow() == epoch, DnsPaused);
        anyhow::ensure!(!st.dns_paused(), DnsPaused);
        let route = dodo_core::resolve_dns_route_with(
            &st.config_doc,
            &st.rules,
            name,
            st.system_dns.as_deref(),
        );
        (
            route,
            st.connected,
            st.pump.is_some(),
            st.platform.is_some(),
        )
    };

    if route.reject {
        anyhow::bail!("outbound REJECT for {name}");
    }

    {
        let mut st = state.lock().await;
        if let Some(ip) = st.platform.as_ref().and_then(|p| p.zone.lookup_a(name)) {
            anyhow::ensure!(*st.dns_epoch.borrow() == epoch, DnsPaused);
            let exp = explain_dns_hit(&st, name, ip);
            let hit = CachedDns {
                rule_source: exp.rule_source.as_str().into(),
                matched_rule: exp.rule,
                ip,
                outbound: exp.outbound,
                upstream: "zone".into(),
                via_tunnel: false,
                via: "zone".into(),
                at: Instant::now(),
            };
            st.delivery.remember(name, &[ip]);
            st.dns_cache.insert(name.to_string(), hit.clone());
            return Ok(hit);
        }
    }
    let upstream = route.server.clone();
    let upstream_sa: std::net::SocketAddr = upstream
        .parse()
        .with_context(|| format!("parse upstream {upstream}"))?;

    // Compat: pave upstream DNS host when DODO_DNS_PAVE=1 (Capture already covers it).
    #[cfg(unix)]
    if dns_pave::pave_enabled() && route.via_tunnel && connected {
        if let std::net::IpAddr::V4(ip) = upstream_sa.ip() {
            let (helper, tun, no_helper) = {
                let st = state.lock().await;
                (st.helper_sock.clone(), st.tun_name.clone(), st.no_helper)
            };
            if !no_helper {
                if let Some(tun) = tun {
                    let dest = ip.to_string();
                    let _ = tokio::task::spawn_blocking(move || {
                        helper_client::ensure_host_route(&helper, dest, None, Some(tun))
                    })
                    .await;
                }
            }
        }
    }

    let mut effective_upstream = upstream.clone();
    let mut effective_via_tunnel = route.via_tunnel;
    let (mut ip, mut via, cnames) = if route.via_tunnel {
        if embedded && connected {
            let (res, via) = Box::pin(virtual_dns::lookup_a(state, name, upstream_sa)).await?;
            (res.ip, via, res.cnames)
        } else if connected && pump_up {
            // Capture/TUN first (hedged public DNS). Probe-stream fallback is
            // try_lock only so a busy ping/trace cannot queue page DNS.
            let hedge = dns_stub::public_dns_hedge(upstream_sa);
            match dns_stub::lookup_a_hedged_resolution(
                upstream_sa,
                &hedge,
                name,
                TUNNEL_DNS_WAIT,
                TUNNEL_DNS_HEDGE,
                None,
            )
            .await
            {
                Ok((res, used)) => (res.ip, format!("capture:{used}"), res.cnames),
                Err(e) => {
                    warn!(%name, %upstream, error = %e, "capture DNS failed");
                    log_dns_failure_snapshot(state).await;
                    match try_lookup_a_via_tunnel_upstream(state, name, &upstream).await {
                        Ok((res, via)) => {
                            info!(%name, %via, "capture DNS recovered via probe stream");
                            (res.ip, via, res.cnames)
                        }
                        Err(probe_e) => {
                            warn!(%name, error = %probe_e, "probe DNS fallback failed");
                            return Err(e);
                        }
                    }
                }
            }
        } else {
            // A stopped client does not own the OS resolver. Never repurpose
            // the profile's tunnel upstream as a physical DNS resolver.
            anyhow::ensure!(connected, "tunnel DNS unavailable while disconnected");
            let (res, via) = lookup_a_via_tunnel_upstream(state, name, &upstream).await?;
            (res.ip, via, res.cnames)
        }
    } else {
        let (ip, via) = lookup_a_direct(state, name, upstream_sa, &upstream, epoch).await?;
        (ip, via, Vec::new())
    };

    // When unpoisoned tunnel DNS proves an unpinned domain is hosted in CN
    // (either its resolved IP is CN or its authoritative CNAME chain hits a CN
    // CDN while overseas GeoDNS returned an edge IP), re-resolve via a configured
    // domestic DIRECT resolver so dual-region CDNs return a local CN node.
    if effective_via_tunnel {
        let direct_candidate = {
            let st = state.lock().await;
            let explicit_domain_rule = st
                .rules
                .match_fast(&dodo_core::MatchInput {
                    ip: None,
                    domain: Some(name),
                    country: None,
                })
                .is_some();
            let geo = st.delivery.geo();
            let tunnel_is_cn = geo
                .as_ref()
                .and_then(|g| g.country(std::net::IpAddr::V4(ip)))
                .as_deref()
                == Some("CN");
            let cname_is_cn = cnames.iter().any(|c| dodo_core::likely_cn_domain(c));
            if !explicit_domain_rule
                && st.rules.mode() == dodo_core::Mode::Rule
                && st.rules.has_geoip_outbound("CN", "DIRECT")
                && (tunnel_is_cn || cname_is_cn)
            {
                let direct_server = st
                    .config_doc
                    .outbounds
                    .iter()
                    .find(|o| {
                        o.kind == dodo_core::OutboundKind::Direct
                            || o.name.eq_ignore_ascii_case("DIRECT")
                    })
                    .and_then(|o| {
                        if o.use_system_dns {
                            st.system_dns.clone().or_else(|| o.dns_server.clone())
                        } else {
                            o.dns_server.clone().or_else(|| st.system_dns.clone())
                        }
                    })
                    .or_else(|| st.system_dns.clone())
                    .map(|s| dodo_core::normalize_dns_server(&s))
                    .filter(|s| s != &effective_upstream);
                let server_peer = st.server.and_then(server_v4).map(Into::into);
                direct_server.map(|srv| (srv, geo, server_peer))
            } else {
                None
            }
        };
        if let Some((direct_srv, geo, server_peer)) = direct_candidate
            && let Ok(direct_sa) = direct_srv.parse::<std::net::SocketAddr>()
            && let Ok(Ok((direct_ip, direct_via))) = tokio::time::timeout(
                Duration::from_millis(600),
                lookup_a_direct(state, name, direct_sa, &direct_srv, epoch),
            )
            .await
        {
            let valid_cn = !dodo_core::classify::is_reserved_dest(
                std::net::IpAddr::V4(direct_ip),
                server_peer,
            ) && geo.as_ref().is_none_or(|g| {
                g.country(std::net::IpAddr::V4(direct_ip)).as_deref() == Some("CN")
            });
            if valid_cn {
                ip = direct_ip;
                via = direct_via;
                effective_upstream = direct_srv;
                effective_via_tunnel = false;
            }
        }
    }

    let _ = notify_dns_answers_for_epoch(state, name, &[ip], Some(epoch)).await;

    let mut st = state.lock().await;
    anyhow::ensure!(*st.dns_epoch.borrow() == epoch, DnsPaused);
    let exp = explain_dns_hit(&st, name, ip);
    let hit = CachedDns {
        rule_source: exp.rule_source.as_str().into(),
        matched_rule: exp.rule,
        ip,
        outbound: exp.outbound,
        upstream: effective_upstream,
        via_tunnel: effective_via_tunnel,
        via,
        at: Instant::now(),
    };
    st.dns_cache.insert(name.to_string(), hit.clone());
    st.dns_neg.remove(&name.to_string());
    Ok(hit)
}

/// Extra snapshots are bounded across all DNS names, not one timer per name.
async fn log_dns_failure_snapshot(state: &SharedState) {
    let snapshot = {
        let mut st = state.lock().await;
        if st
            .last_dns_diagnostic
            .is_some_and(|at| at.elapsed() < Duration::from_secs(10))
        {
            return;
        }
        st.last_dns_diagnostic = Some(Instant::now());
        info!(session_gen = st.session_gen, connected = st.connected,
            want_connected = st.want_connected,
            pump_finished = ?st.pump.as_ref().map(|p| p.is_finished()),
            global_routes = st.global_routes, tun = ?st.tun_name,
            "[DODO-DIAG] DNS failure state");
        st.connection
            .clone()
            .map(|conn| (st.session_gen, conn, st.health.clone(), st.traffic.clone()))
    };
    if let Some((session, conn, health, traffic)) = snapshot {
        crate::diagnostics::log_snapshot("capture_dns_failure", session, &conn, &health, &traffic);
    }
}

/// Real OS resolver (getaddrinfo) — not the local fake-ip stub.
async fn lookup_a_system(name: &str) -> Result<std::net::Ipv4Addr> {
    let host = format!("{name}:0");
    let mut addrs = tokio::net::lookup_host(&host)
        .await
        .with_context(|| format!("system lookup_host {name}"))?;
    while let Some(sa) = addrs.next() {
        if let std::net::SocketAddr::V4(v4) = sa {
            return Ok(*v4.ip());
        }
    }
    anyhow::bail!("no A record from system resolver for {name}");
}

/// Remember A records for classify; pave host routes only when `DODO_DNS_PAVE=1`.
async fn do_notify_dns_answers(state: &SharedState, domain: &str, ips: &[String]) -> Result<()> {
    let parsed: Vec<std::net::Ipv4Addr> = ips.iter().filter_map(|s| s.parse().ok()).collect();
    notify_dns_answers_for_epoch(state, domain, &parsed, None).await
}

async fn notify_dns_answers_for_epoch(
    state: &SharedState,
    domain: &str,
    parsed: &[std::net::Ipv4Addr],
    epoch: Option<u64>,
) -> Result<()> {
    if parsed.is_empty() {
        return Ok(());
    }

    let st = state.lock().await;
    anyhow::ensure!(
        epoch.is_none_or(|expected| *st.dns_epoch.borrow() == expected),
        DnsPaused
    );
    anyhow::ensure!(!st.dns_paused(), DnsPaused);
    st.delivery.remember(domain, parsed);
    #[cfg(unix)]
    {
        let (to_pave, helper, tun) = {
            if !dns_pave::pave_enabled() || !st.connected || st.no_helper {
                return Ok(());
            }
            let Some(tun) = st.tun_name.clone() else {
                return Ok(());
            };
            let peer = st.server.and_then(server_v4);
            let to_pave =
                dns_pave::ips_to_pave(st.mode, &st.rules, &st.config_doc, domain, parsed, peer);
            (to_pave, st.helper_sock.clone(), tun)
        };
        drop(st);

        if to_pave.is_empty() {
            return Ok(());
        }
        tokio::task::spawn_blocking(move || dns_pave::pave_host_routes(&helper, &tun, &to_pave))
            .await
            .context("dns pave join")??;
    }
    Ok(())
}

#[derive(Debug)]
enum TraceKind {
    Domain(String),
    Ipv4(std::net::Ipv4Addr),
}

fn parse_trace_target(raw: &str) -> Result<TraceKind> {
    let s = raw.trim();
    if s.is_empty() {
        anyhow::bail!("empty target");
    }
    let s = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s);
    let s = s.split(['/', '?', '#']).next().unwrap_or(s).trim();
    let s = s.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = s.parse::<std::net::Ipv4Addr>() {
        return Ok(TraceKind::Ipv4(ip));
    }
    if let Some((host, port)) = s.rsplit_once(':') {
        if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
                return Ok(TraceKind::Ipv4(ip));
            }
            let name = host.trim_end_matches('.').to_ascii_lowercase();
            if !name.is_empty() {
                return Ok(TraceKind::Domain(name));
            }
        }
    }
    let name = s.trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() {
        anyhow::bail!("empty target");
    }
    Ok(TraceKind::Domain(name))
}

fn delivery_label(d: dodo_core::Delivery) -> String {
    match d {
        dodo_core::Delivery::Direct => "direct".into(),
        dodo_core::Delivery::Tunnel => "tunnel".into(),
        dodo_core::Delivery::Reject => "reject".into(),
    }
}

async fn do_trace_path(state: &SharedState, target: &str) -> Result<ControlResponse> {
    let started = Instant::now();
    ensure_system_dns(state).await;
    let kind = parse_trace_target(target)?;
    let (mode, connected, system_dns, server_peer) = {
        let st = state.lock().await;
        let peer = st.server.and_then(server_v4).map(Into::into);
        (st.mode, st.connected, st.system_dns.clone(), peer)
    };

    match kind {
        TraceKind::Ipv4(ip) => {
            let remembered = {
                let st = state.lock().await;
                st.delivery.name_for(ip)
            };
            let exp = {
                let st = state.lock().await;
                dodo_core::classify_geo_explain(
                    &st.config_doc,
                    &st.rules,
                    std::net::IpAddr::V4(ip),
                    remembered.as_deref(),
                    server_peer,
                    st.delivery.geo().as_deref(),
                )
            };
            Ok(ControlResponse::PathTrace {
                rule_source: Some(exp.rule_source.as_str().into()),
                target: ip.to_string(),
                kind: "ipv4".into(),
                mode,
                connected,
                delivery: delivery_label(exp.delivery),
                outbound: exp.outbound,
                ip: Some(ip.to_string()),
                country: exp.country,
                reserved: exp.reserved,
                reserved_why: exp.reserved_why,
                rule_kind: Some(exp.rule_kind),
                rule: exp.rule,
                likely_cn: remembered
                    .as_deref()
                    .is_some_and(dodo_core::likely_cn_domain),
                likely_cn_override: exp.likely_cn_override,
                dns_outbound: None,
                dns_upstream: None,
                dns_via: None,
                dns_via_tunnel: None,
                system_dns,
                elapsed_ms: started.elapsed().as_millis() as u64,
                error: None,
            })
        }
        TraceKind::Domain(name) => {
            let (dns_route, domain_match, mut changes) = {
                let st = state.lock().await;
                (
                    dodo_core::resolve_dns_route_with(
                        &st.config_doc,
                        &st.rules,
                        &name,
                        st.system_dns.as_deref(),
                    ),
                    dodo_core::explain_domain_match(&st.rules, &name),
                    st.dns_epoch.subscribe(),
                )
            };
            let epoch = *changes.borrow();
            let query = tokio::select! {
                biased;
                _ = changes.changed() => Err(anyhow::Error::new(DnsPaused)),
                result = dns_query_uncached(state, &name, epoch) => result,
            };
            let (ip, dns_via, dns_err) = match &query {
                Ok(hit) => (Some(hit.ip), Some(hit.via.clone()), None),
                Err(e) => (None, None, Some(format!("{e:#}"))),
            };
            let exp = if let Some(ip) = ip {
                let st = state.lock().await;
                Some(dodo_core::classify_geo_explain(
                    &st.config_doc,
                    &st.rules,
                    std::net::IpAddr::V4(ip),
                    Some(&name),
                    server_peer,
                    st.delivery.geo().as_deref(),
                ))
            } else {
                None
            };
            let delivery = exp
                .as_ref()
                .map(|e| delivery_label(e.delivery))
                .unwrap_or_else(|| {
                    if dns_route.reject {
                        "reject".into()
                    } else if dns_route.via_tunnel {
                        "tunnel".into()
                    } else {
                        "direct".into()
                    }
                });
            let outbound = exp
                .as_ref()
                .map(|e| e.outbound.clone())
                .unwrap_or_else(|| dns_route.outbound.clone());
            Ok(ControlResponse::PathTrace {
                rule_source: Some(
                    exp.as_ref()
                        .map_or(domain_match.source, |e| e.rule_source)
                        .as_str()
                        .into(),
                ),
                target: name.clone(),
                kind: "domain".into(),
                mode,
                connected,
                delivery,
                outbound,
                ip: ip.map(|a| a.to_string()),
                country: exp.as_ref().and_then(|e| e.country.clone()),
                reserved: exp.as_ref().is_some_and(|e| e.reserved),
                reserved_why: exp.as_ref().and_then(|e| e.reserved_why.clone()),
                rule_kind: Some(
                    exp.as_ref()
                        .map_or(domain_match.kind, |e| e.rule_kind.clone()),
                ),
                rule: exp.as_ref().map_or(domain_match.rule, |e| e.rule.clone()),
                likely_cn: dodo_core::likely_cn_domain(&name),
                likely_cn_override: exp.as_ref().is_some_and(|e| e.likely_cn_override),
                dns_outbound: Some(dns_route.outbound),
                dns_upstream: query
                    .as_ref()
                    .ok()
                    .map(|h| h.upstream.clone())
                    .or(Some(dns_route.server)),
                dns_via,
                dns_via_tunnel: query
                    .as_ref()
                    .ok()
                    .map(|h| h.via_tunnel)
                    .or(Some(dns_route.via_tunnel)),
                system_dns,
                elapsed_ms: started.elapsed().as_millis() as u64,
                error: dns_err,
            })
        }
    }
}

fn record_dns_hit(st: &mut AppState, name: &str, hit: &CachedDns) {
    let country = st
        .delivery
        .geo()
        .as_ref()
        .and_then(|g| g.country(std::net::IpAddr::V4(hit.ip)));
    let entry = st.dns_log.record(
        name,
        hit.ip,
        country,
        &hit.outbound,
        hit.via_tunnel,
        &hit.upstream,
        &hit.via,
    );
    entry.rule_source = Some(hit.rule_source.clone());
    entry.matched_rule.clone_from(&hit.matched_rule);
}

async fn dns_log_response(state: &SharedState) -> ControlResponse {
    let st = state.lock().await;
    let count = crate::dns_log::count_domain_rules(&st.config_doc);
    let entries = st
        .dns_log
        .snapshot()
        .into_iter()
        .map(|e| {
            let pin = crate::dns_log::covering_pin(&st.config_doc, &e.name);
            // Keep badges current after a pin, even before the next DNS lookup.
            let exp = explain_dns_hit(&st, &e.name, e.ip);
            dodo_bridge::control::DnsLogEntry {
                rule_source: Some(exp.rule_source.as_str().into()),
                matched_rule: exp.rule,
                name: e.name,
                suffix: e.suffix,
                ip: e.ip.to_string(),
                country: e.country,
                outbound: e.outbound,
                via_tunnel: e.via_tunnel,
                upstream: e.upstream,
                via: e.via,
                hits: e.hits,
                last_unix: e.last_unix,
                pinned_suffix: pin.as_ref().map(|(s, _)| s.clone()),
                pinned_outbound: pin.as_ref().map(|(_, o)| o.clone()),
            }
        })
        .collect();
    ControlResponse::DnsLog {
        entries,
        domain_rule_count: count,
        domain_rule_soft: crate::dns_log::DOMAIN_RULE_SOFT,
        domain_rule_max: crate::dns_log::DOMAIN_RULE_MAX,
    }
}

async fn do_pin_domain(
    state: &SharedState,
    suffix: &str,
    outbound: &str,
) -> Result<ControlResponse> {
    let suffix = crate::dns_log::normalize_pin_suffix(suffix)?;
    let outbound = crate::dns_log::normalize_pin_outbound(outbound)?;
    let cfg = {
        let st = state.lock().await;
        let mut cfg = st.config_doc.clone();
        crate::dns_log::pin_domain_rule(&mut cfg, &suffix, &outbound);
        cfg
    };
    let count = crate::dns_log::count_domain_rules(&cfg);
    apply_config(state, cfg, None).await?;
    info!(%suffix, %outbound, domain_rules = count, "pin_domain");
    Ok(ControlResponse::PinResult {
        suffix,
        outbound,
        domain_rule_count: count,
        domain_rule_soft: crate::dns_log::DOMAIN_RULE_SOFT,
        domain_rule_max: crate::dns_log::DOMAIN_RULE_MAX,
    })
}

async fn guarded_stub_lookup(
    state: &SharedState,
    stub: SocketAddr,
    domain: &str,
) -> Result<std::net::Ipv4Addr> {
    let mut changes = dns_subscription(state).await?;
    tokio::select! {
        biased;
        _ = changes.changed() => Err(anyhow::Error::new(DnsPaused)),
        result = dns_stub::lookup_a(stub, domain) => result,
    }
}

async fn do_route_decide(state: &SharedState, domain: &str) -> Result<ControlResponse> {
    let stub = {
        let st = state.lock().await;
        st.dns_stub
    };
    let ip = if let Some(stub) = stub {
        Some(guarded_stub_lookup(state, stub, domain).await?)
    } else {
        None
    };
    let outbound = {
        let st = state.lock().await;
        st.rules
            .match_route(&MatchInput {
                ip: ip.map(std::net::IpAddr::V4),
                domain: Some(domain),
                country: None,
            })
            .outbound
    };
    Ok(ControlResponse::RouteResult {
        domain: domain.to_string(),
        outbound,
        ip: ip.map(|a| a.to_string()),
        skipped: true,
        reply_hex: None,
    })
}

async fn do_route_probe(
    state: &SharedState,
    domain: &str,
    port: u16,
    payload: &str,
) -> Result<ControlResponse> {
    let stub = {
        let st = state.lock().await;
        st.dns_stub.context("route_probe requires --dns-stub")?
    };
    let ip = guarded_stub_lookup(state, stub, domain).await?;
    let outbound = {
        let st = state.lock().await;
        st.rules
            .match_route(&MatchInput {
                ip: Some(std::net::IpAddr::V4(ip)),
                domain: Some(domain),
                country: None,
            })
            .outbound
    };

    if outbound == "REJECT" {
        anyhow::bail!("outbound REJECT for {domain}");
    }
    if outbound == "DIRECT" {
        return Ok(ControlResponse::RouteResult {
            domain: domain.to_string(),
            outbound,
            ip: Some(ip.to_string()),
            skipped: true,
            reply_hex: None,
        });
    }
    // TUNNEL (or any other tunnel-like name): inject UDP probe.
    let dst = format!("{ip}:{port}");
    let reply_hex = do_debug_probe(state, &dst, payload).await?;
    Ok(ControlResponse::RouteResult {
        domain: domain.to_string(),
        outbound,
        ip: Some(ip.to_string()),
        skipped: false,
        reply_hex: Some(reply_hex),
    })
}

async fn do_eval_rule(
    state: &SharedState,
    domain: Option<&str>,
    ip: Option<&str>,
    country: Option<&str>,
) -> Result<String> {
    let ip_addr = match ip {
        Some(s) if !s.is_empty() => Some(
            s.parse::<std::net::IpAddr>()
                .with_context(|| format!("invalid ip: {s}"))?,
        ),
        _ => None,
    };
    let st = state.lock().await;
    let outcome = st.rules.match_route(&MatchInput {
        ip: ip_addr,
        domain,
        country,
    });
    Ok(outcome.outbound)
}

async fn do_debug_probe(state: &SharedState, dst: &str, payload: &str) -> Result<String> {
    let (dst_ip, dst_port) = parse_host_port(dst)?;
    let packet = dodo_core::build_udp_v4(&dodo_core::UdpV4Packet {
        src: "10.0.0.2".parse().expect("static"),
        dst: dst_ip,
        src_port: 40000,
        dst_port,
        payload: payload.as_bytes().to_vec(),
    })
    .context("build_udp_v4")?;
    let hex = tunnel::encode_hex(&packet);
    info!(%dst, bytes = payload.len(), "debug_probe");
    do_debug_inject(state, &hex).await
}

async fn do_debug_icmp_probe(state: &SharedState, dst: &str) -> Result<String> {
    use dodo_core::{
        ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, IcmpEchoV4Packet, build_icmp_echo_v4,
        parse_icmp_echo_v4,
    };

    let dst_ip: std::net::Ipv4Addr = dst
        .parse()
        .with_context(|| format!("dst must be ipv4, got {dst}"))?;
    let req = IcmpEchoV4Packet {
        src: "10.0.0.2".parse().expect("static"),
        dst: dst_ip,
        icmp_type: ICMP_ECHO_REQUEST,
        code: 0,
        identifier: 0xd0d0,
        sequence: 1,
        payload: b"ping-icmp".to_vec(),
    };
    let packet = build_icmp_echo_v4(&req).context("build_icmp_echo_v4")?;
    let hex = tunnel::encode_hex(&packet);
    info!(%dst, "debug_icmp_probe");
    let reply_hex = do_debug_inject(state, &hex).await?;
    let reply_ip = tunnel::decode_hex(&reply_hex).context("decode icmp reply hex")?;
    let reply = parse_icmp_echo_v4(&reply_ip).context("parse icmp reply")?;
    anyhow::ensure!(
        reply.icmp_type == ICMP_ECHO_REPLY,
        "expected echo reply, got type {}",
        reply.icmp_type
    );
    anyhow::ensure!(
        reply.identifier == req.identifier && reply.sequence == req.sequence,
        "icmp id/seq mismatch"
    );
    anyhow::ensure!(reply.payload == req.payload, "icmp payload mismatch");
    Ok(reply_hex)
}

async fn do_debug_tcp_probe(state: &SharedState, dst: &str, payload: &str) -> Result<String> {
    let (dst_ip, dst_port) = parse_host_port(dst)?;
    let src_ip: std::net::Ipv4Addr = "10.0.0.2".parse().expect("static");
    let src_port = 40_000u16;
    let client_isn = 1000u32;

    info!(%dst, bytes = payload.len(), "debug_tcp_probe");

    let pooled = state
        .lock()
        .await
        .connection
        .clone()
        .filter(|c| c.is_pool());
    if let Some(conn) = pooled {
        let (send, recv) = conn.open_bi().await?;
        let mut streams = TunnelStreams {
            send,
            recv,
            recv_buf: bytes::BytesMut::new(),
            capsules: false,
        };
        return debug_tcp_probe_on(
            &mut streams,
            dst_ip,
            dst_port,
            src_ip,
            src_port,
            client_isn,
            payload,
        )
        .await;
    }
    let payload = payload.to_string();
    let _gate = probe_io_gate().lock().await;
    let (mut streams, session_id) = take_probe_streams(state).await?;
    let result = debug_tcp_probe_on(
        &mut streams,
        dst_ip,
        dst_port,
        src_ip,
        src_port,
        client_isn,
        &payload,
    )
    .await;
    restore_probe_streams(state, streams, session_id).await;
    result
}

async fn debug_tcp_probe_on(
    streams: &mut TunnelStreams,
    dst_ip: std::net::Ipv4Addr,
    dst_port: u16,
    src_ip: std::net::Ipv4Addr,
    src_port: u16,
    client_isn: u32,
    payload: &str,
) -> Result<String> {
    use dodo_core::{TCP_ACK, TCP_PSH, TCP_SYN, TcpV4Packet, build_tcp_v4, view_tcp_v4};
    let capsules = streams.capsules;
    let syn = TcpV4Packet {
        src: src_ip,
        dst: dst_ip,
        src_port,
        dst_port,
        seq: client_isn,
        ack: 0,
        flags: TCP_SYN,
        window: 65535,
        payload: Vec::new(),
    };
    let syn_ip = build_tcp_v4(&syn).context("build SYN")?;
    tunnel::send_ip_frame_framed(&mut streams.send, &syn_ip, capsules, false).await?;
    let (ty, syn_ack_ip) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tunnel::read_one_frame_framed(&mut streams.recv, &mut streams.recv_buf, capsules),
    )
    .await
    .map_err(|_| anyhow::anyhow!("TCP SYN-ACK timed out"))??;
    anyhow::ensure!(ty == dodo_core::FRAME_TYPE_IP, "unexpected frame type");
    let syn_ack = view_tcp_v4(&syn_ack_ip).context("parse SYN-ACK")?;
    anyhow::ensure!(
        syn_ack.flags & (TCP_SYN | TCP_ACK) == (TCP_SYN | TCP_ACK),
        "expected SYN-ACK flags, got {:#x}",
        syn_ack.flags
    );
    let server_isn = syn_ack.seq;

    let ack = TcpV4Packet {
        src: src_ip,
        dst: dst_ip,
        src_port,
        dst_port,
        seq: client_isn.wrapping_add(1),
        ack: server_isn.wrapping_add(1),
        flags: TCP_ACK,
        window: 65535,
        payload: Vec::new(),
    };
    tunnel::send_ip_frame_framed(
        &mut streams.send,
        &build_tcp_v4(&ack).context("build ACK")?,
        capsules,
        false,
    )
    .await?;

    let data = TcpV4Packet {
        src: src_ip,
        dst: dst_ip,
        src_port,
        dst_port,
        seq: client_isn.wrapping_add(1),
        ack: server_isn.wrapping_add(1),
        flags: TCP_ACK | TCP_PSH,
        window: 65535,
        payload: payload.as_bytes().to_vec(),
    };
    tunnel::send_ip_frame_framed(
        &mut streams.send,
        &build_tcp_v4(&data).context("build data")?,
        capsules,
        false,
    )
    .await?;

    // Skip empty ACKs until we see payload (or timeout).
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            anyhow::bail!("TCP data reply timed out");
        }
        let (ty, reply_ip) = tokio::time::timeout(
            remain,
            tunnel::read_one_frame_framed(&mut streams.recv, &mut streams.recv_buf, capsules),
        )
        .await
        .map_err(|_| anyhow::anyhow!("TCP data reply timed out"))??;
        anyhow::ensure!(ty == dodo_core::FRAME_TYPE_IP, "unexpected frame type");
        let seg = view_tcp_v4(&reply_ip).context("parse TCP reply")?;
        if !seg.payload.is_empty() {
            anyhow::ensure!(
                seg.payload == payload.as_bytes(),
                "TCP echo mismatch: got {:?}",
                String::from_utf8_lossy(&seg.payload)
            );
            return Ok(tunnel::encode_hex(&reply_ip));
        }
    }
}

fn parse_host_port(s: &str) -> Result<(std::net::Ipv4Addr, u16)> {
    let (host, port_s) = s.rsplit_once(':').context("dst must be ipv4:port")?;
    let ip: std::net::Ipv4Addr = host.parse().context("dst ipv4")?;
    let port: u16 = port_s.parse().context("dst port")?;
    Ok((ip, port))
}

async fn do_debug_inject(state: &SharedState, hex: &str) -> Result<String> {
    let body = tunnel::decode_hex(hex).context("decode hex")?;
    let n = body.len();
    let _gate = probe_io_gate().lock().await;
    let (mut streams, session_id) = take_probe_streams(state).await?;
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        tunnel::inject_and_reply(&mut streams, &body),
    )
    .await;
    restore_probe_streams(state, streams, session_id).await;
    let reply = result
        .context("debug_inject timed out after 5s")?
        .context("inject_and_reply")?;
    let reply_hex = tunnel::encode_hex(&reply);
    debug!(
        bytes = n,
        reply_bytes = reply.len(),
        "debug_inject reply ok"
    );
    Ok(reply_hex)
}

#[cfg(unix)]
async fn maybe_flush_system_dns(helper_sock: PathBuf, no_helper: bool) {
    if no_helper {
        return;
    }
    if !crate::persist::load_prefs().flush_dns_on_start {
        info!("skip flush_dns_cache (prefs.flush_dns_on_start=false)");
        return;
    }
    match tokio::task::spawn_blocking(move || helper_client::flush_dns_cache(&helper_sock)).await {
        Ok(Ok(())) => info!("flush_dns_cache ok"),
        Ok(Err(e)) => warn!(error = %e, "flush_dns_cache skipped"),
        Err(e) => warn!(error = %e, "flush_dns_cache join"),
    }
}

#[cfg(unix)]
async fn do_get_netcfg(state: &SharedState) -> Result<ControlResponse> {
    let (helper_sock, no_helper) = {
        let st = state.lock().await;
        (st.helper_sock.clone(), st.no_helper)
    };
    if no_helper {
        anyhow::bail!("no helper (--no-helper); netcfg unavailable");
    }
    match helper_client::get_netcfg_async(helper_sock).await? {
        dodo_bridge::helper::HelperResponse::Netcfg { mock, dns, routes } => {
            Ok(ControlResponse::Netcfg { mock, dns, routes })
        }
        other => anyhow::bail!("unexpected helper reply: {other:?}"),
    }
}

#[cfg(test)]
mod trace_target_tests {
    use super::{DnsLeader, TraceKind, dns_inflight, parse_trace_target};

    #[tokio::test]
    async fn cancelled_dns_leader_releases_waiters_and_preserves_replacement() {
        let name = "cancelled-leader.test".to_owned();
        let (sender, mut receiver) = tokio::sync::broadcast::channel(1);
        dns_inflight()
            .lock()
            .unwrap()
            .insert(name.clone(), sender.clone());
        drop(DnsLeader {
            name: name.clone(),
            sender,
        });
        assert!(receiver.recv().await.unwrap().is_err());
        assert!(!dns_inflight().lock().unwrap().contains_key(&name));
        let (old, _) = tokio::sync::broadcast::channel(1);
        let (new, _) = tokio::sync::broadcast::channel(1);
        dns_inflight()
            .lock()
            .unwrap()
            .insert(name.clone(), new.clone());
        drop(DnsLeader {
            name: name.clone(),
            sender: old,
        });
        assert!(
            dns_inflight()
                .lock()
                .unwrap()
                .get(&name)
                .unwrap()
                .same_channel(&new)
        );
        dns_inflight().lock().unwrap().remove(&name);
    }

    #[test]
    fn parses_domain_url_and_port() {
        match parse_trace_target("https://api2.cursor.sh/path").unwrap() {
            TraceKind::Domain(d) => assert_eq!(d, "api2.cursor.sh"),
            other => panic!("{other:?}"),
        }
        match parse_trace_target("cursor.sh:443").unwrap() {
            TraceKind::Domain(d) => assert_eq!(d, "cursor.sh"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn parses_ipv4_and_port() {
        match parse_trace_target("8.8.8.8").unwrap() {
            TraceKind::Ipv4(ip) => assert_eq!(ip.to_string(), "8.8.8.8"),
            other => panic!("{other:?}"),
        }
        match parse_trace_target("1.1.1.1:53").unwrap() {
            TraceKind::Ipv4(ip) => assert_eq!(ip.to_string(), "1.1.1.1"),
            other => panic!("{other:?}"),
        }
    }

    pub(super) fn make_test_state() -> super::AppState {
        let cfg = super::ControlConfig {
            sock_path: std::path::PathBuf::from("/tmp/dodo-test-unused.sock"),
            server: Some("203.0.113.10:4433".parse().unwrap()),
            transport: Default::default(),
            transport_override: None,
            tcp_server: None,
            transport_key: "initial".into(),
            helper_sock: std::path::PathBuf::from("/tmp/dodo-helper-unused.sock"),
            no_helper: true,
            tun_mock_pair: None,
            apply_netcfg: false,
            no_tun_pump: true,
            initial_config: dodo_core::Config::example(),
            dns_stub: None,
            session_token: Some("old-session-tok".into()),
            username: Some("alice".into()),
            password: Some("super-secret-password".into()),
            tls: dodo_core::TlsSpec {
                mode: dodo_core::TlsMode::Inline,
                ca_pem: Some(
                    "-----BEGIN CERTIFICATE-----\ndummy\n-----END CERTIFICATE-----\n".into(),
                ),
                ..Default::default()
            },
            camouflage: "noop".into(),
            ech_enabled: false,
            ech_config_list_b64: None,
            sni: Some("vpn.real.example".into()),
            profile_yaml: None,
            replace: false,
            initial_config_path: None,
        };
        let mut st = super::AppState::new(&cfg);
        st.server_str = Some("203.0.113.10:4433".into());
        st
    }

    fn dns_test_state(mode: dodo_core::Mode, resolver: std::net::SocketAddr) -> super::SharedState {
        let mut st = make_test_state();
        let mut cfg = dodo_core::Config::example();
        cfg.mode = mode;
        cfg.dns.default.use_system = false;
        for outbound in &mut cfg.outbounds {
            outbound.dns_server = Some(resolver.to_string());
            outbound.use_system_dns = false;
        }
        st.rebuild_effective_rules(cfg).unwrap();
        st.system_dns = Some("127.0.0.1:1".into());
        st.connected = true;
        st.tcp_connect_active = true;
        st.connect_host = true;
        std::sync::Arc::new(tokio::sync::Mutex::new(st))
    }

    #[cfg(target_os = "macos")]
    async fn protected_desktop() -> (super::SharedState, tokio::net::UdpSocket) {
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let state = dns_test_state(dodo_core::Mode::Global, upstream.local_addr().unwrap());
        let (fd, _) = std::os::unix::net::UnixDatagram::pair().unwrap();
        {
            let mut st = state.lock().await;
            st.no_helper = false;
            st.no_tun_pump = false;
            st.apply_netcfg = true;
            st.global_routes = true;
            st.want_connected = true;
            st.session_was_up = true;
            st.tun_fd = Some(fd.into());
            st.tun_name = Some("mock0".into());
            st.dns_ifaces = Some(vec!["mock-iface".into()]);
        }
        (state, upstream)
    }

    #[cfg(target_os = "macos")]
    #[tokio::test(start_paused = true)]
    async fn quick_disconnect_connect_keeps_dns_closed_across_the_recorded_gap() {
        use super::{ControlRequest as Req, ControlResponse as Res, dispatch};
        let (state, upstream) = protected_desktop().await;
        let Res::DnsPolicy {
            dns_epoch,
            hold: false,
            ..
        } = dispatch(Req::GetDnsPolicy, &state).await.0
        else {
            panic!()
        };
        dispatch(Req::Disconnect, &state).await;
        tokio::task::yield_now().await;
        tokio::time::advance(std::time::Duration::from_millis(387)).await;
        assert!(matches!(
            dispatch(Req::GetDnsPolicy, &state).await.0,
            Res::DnsPolicy { hold: true, .. }
        ));
        for observed in [Some(dns_epoch), None] {
            let response = dispatch(
                Req::DnsQuery {
                    name: "gap.example".into(),
                    dns_epoch: observed,
                },
                &state,
            )
            .await
            .0;
            assert!(matches!(response, Res::Error{code,..} if code=="hold"));
        }
        assert!(
            super::do_resolve_dns(&state, "gap.example", true)
                .await
                .unwrap_err()
                .is::<super::DnsPaused>()
        );
        tokio::time::advance(std::time::Duration::from_millis(805)).await;
        state.lock().await.begin_connect();
        tokio::time::advance(std::time::Duration::from_secs(5)).await;
        tokio::task::yield_now().await;
        let st = state.lock().await;
        assert!(st.holding() && st.dns_paused() && st.tun_fd.is_some());
        assert!(st.dns_cache.is_empty());
        assert!(
            matches!(upstream.try_recv(&mut [0;512]),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock)
        );
    }

    #[cfg(target_os = "macos")]
    #[tokio::test(start_paused = true)]
    async fn explicit_disconnect_restores_idle_dns_after_grace() {
        let (state, _) = protected_desktop().await;
        super::dispatch(super::ControlRequest::Disconnect, &state).await;
        // The test uses no system helper or live networking.
        state.lock().await.no_helper = true;
        tokio::task::yield_now().await;
        tokio::time::advance(std::time::Duration::from_secs(3)).await;
        tokio::task::yield_now().await;
        let st = state.lock().await;
        assert!(!st.want_connected && !st.dns_paused());
        assert!(st.tun_fd.is_none() && st.dns_ifaces.is_none() && !st.global_routes);
    }

    #[tokio::test]
    async fn stale_stub_epoch_and_tunnel_to_direct_fallback_are_refused() {
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let state = dns_test_state(dodo_core::Mode::Global, upstream.local_addr().unwrap());
        let epoch = *state.lock().await.dns_epoch.borrow();
        state.lock().await.clear_transport();
        let err = super::do_dns_query_opts(&state, "old.example", true, Some(epoch))
            .await
            .unwrap_err();
        assert!(err.is::<super::DnsPaused>());
        let mut packet = [0; 512];
        tokio::select! {
            received=upstream.recv(&mut packet)=>panic!("disconnected client sent {received:?}"),
            result=super::do_dns_query(&state,"offline.example")=>assert!(result.is_err()),
            _=tokio::time::sleep(std::time::Duration::from_secs(1))=>panic!("query stalled"),
        }
        assert!(state.lock().await.dns_cache.is_empty());
    }

    #[tokio::test]
    async fn connecting_without_a_tun_does_not_send_proxy_dns() {
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let state = dns_test_state(dodo_core::Mode::Global, upstream.local_addr().unwrap());
        {
            let mut st = state.lock().await;
            st.clear_transport();
            st.want_connected = true;
            assert!(!st.holding());
        }
        let mut packet = [0; 512];
        tokio::select! {
            biased;
            received = upstream.recv(&mut packet) => panic!("PROXY query escaped during dial: {received:?}"),
            result = super::do_dns_query(&state, "cold.example") => {
                assert!(result.unwrap_err().is::<super::DnsPaused>());
            }
            _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => panic!("DNS did not fail closed"),
        }
        assert!(matches!(
            super::dispatch(super::ControlRequest::GetDnsPolicy, &state)
                .await
                .0,
            super::ControlResponse::DnsPolicy { hold: true, .. }
        ));
        assert!(state.lock().await.dns_cache.is_empty());
    }

    #[tokio::test]
    async fn fake_udp_first_flight_reuses_pending_lookup_and_refreshes_via_tunnel() {
        use crate::{
            packet_queue, proxy_test_support,
            session_slot::{ActiveSession, DatagramFlow},
            tunnel,
        };
        use dodo_core::{UdpV4Packet, build_udp_v4, parse_udp_v4};
        use std::{
            sync::{Arc, atomic::Ordering},
            time::Duration,
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            let (_ce, _se, client, server) = proxy_test_support::quic_pair(8).await;
            let state = dns_test_state(dodo_core::Mode::Global, "127.0.0.1:53".parse().unwrap());
            let streams = tunnel::open_tunnel(&client).await.unwrap();
            let (map, zone, health) = {
                let mut st = state.lock().await;
                st.tunnel = Some(streams);
                (st.fake_udp.clone(), st.fake_zone.clone(), st.health.clone())
            };
            let super::ControlResponse::DnsQueryResult { ips, .. } =
                super::do_dns_query(&state, "first-flight.test")
                    .await
                    .unwrap()
            else {
                panic!("expected synthetic answer")
            };
            let fake = ips[0].parse().unwrap();
            let (mut send, mut recv) = server.accept_bi().await.unwrap();
            let mut buf = bytes::BytesMut::new();
            let (tx, mut rx) =
                packet_queue::channel(8, Arc::new(tokio::sync::Semaphore::new(8192)), "test");
            let session = Arc::new(
                ActiveSession::new(tx, None, None, None, None)
                    .with_fake_udp(Some(map.clone()))
                    .with_fake_zone(Some(zone))
                    .with_connect_host(true),
            );
            for (local_port, target) in [(30001, "203.0.113.1"), (30002, "203.0.113.2")] {
                let flow = DatagramFlow {
                    local: "10.8.0.2".parse().unwrap(),
                    remote: fake,
                    local_port,
                    remote_port: 443,
                    protocol: 17,
                };
                assert!(map.outbound(flow).is_none());
                for seq in 1..=2 {
                    let mut packet = build_udp_v4(&UdpV4Packet {
                        src: flow.local,
                        dst: fake,
                        src_port: local_port,
                        dst_port: 443,
                        payload: vec![seq],
                    })
                    .unwrap();
                    assert!(map.defer(&session, &health, flow, &mut packet, map.generation()));
                }
                assert!(rx.try_recv().is_err());
                let (_, query) = tunnel::read_one_frame(&mut recv, &mut buf).await.unwrap();
                let req = parse_udp_v4(&query).unwrap();
                let real = target.parse().unwrap();
                let answer = build_udp_v4(&UdpV4Packet {
                    src: req.dst,
                    dst: req.src,
                    src_port: 53,
                    dst_port: req.src_port,
                    payload: dodo_dns_stub::build_a_response(&req.payload, &[real]),
                })
                .unwrap();
                tunnel::send_ip_frame(&mut send, &answer).await.unwrap();
                for seq in 1..=2 {
                    let wire = rx.recv().await.unwrap();
                    let p = parse_udp_v4(&wire.bytes).unwrap();
                    assert_eq!(
                        (p.dst, p.src_port, p.payload),
                        (real, local_port, vec![seq])
                    );
                }
                assert!(rx.try_recv().is_err());
                map.invalidate_answers();
                assert_eq!(map.outbound(flow).unwrap().remote, real);
            }
            assert_eq!(health.fake_udp_refreshes.load(Ordering::Relaxed), 1);
            assert_eq!(health.fake_udp_released.load(Ordering::Relaxed), 4);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn fake_dns_refresh_cannot_start_direct_after_disconnect() {
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let state = dns_test_state(dodo_core::Mode::Global, upstream.local_addr().unwrap());
        let name = "fake-refresh.test";
        let super::ControlResponse::DnsQueryResult { ips, .. } =
            super::do_dns_query(&state, name).await.unwrap()
        else {
            panic!("expected synthetic DNS")
        };
        let fake = ips[0].parse().unwrap();
        assert!(crate::session_slot::is_fake_ip(fake));
        // No yield between scheduling the lookup and losing the tunnel.
        state.try_lock().unwrap().clear_transport();
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(60),
                upstream.recv(&mut [0; 512])
            )
            .await
            .is_err()
        );
        let st = state.lock().await;
        assert!(st.fake_udp.lookup_real(fake).is_none());
        assert!(st.dns_cache.is_empty());
        assert!(
            !dns_inflight()
                .lock()
                .unwrap()
                .keys()
                .any(|key| key.ends_with(name))
        );
    }

    #[tokio::test]
    async fn stale_refresh_is_coalesced_and_cancelled_on_rule_change() {
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let state = dns_test_state(dodo_core::Mode::Off, upstream.local_addr().unwrap());
        let name = "stale-refresh.test";
        let old = super::CachedDns {
            ip: "192.0.2.5".parse().unwrap(),
            outbound: "DIRECT".into(),
            rule_source: "default".into(),
            matched_rule: None,
            upstream: upstream.local_addr().unwrap().to_string(),
            via_tunnel: false,
            via: "direct".into(),
            at: std::time::Instant::now() - super::DNS_CACHE_TTL,
        };
        state
            .lock()
            .await
            .dns_cache
            .insert(name.to_string(), old.clone());
        for _ in 0..2 {
            let super::ControlResponse::DnsQueryResult { ips, .. } =
                super::do_dns_query(&state, name).await.unwrap()
            else {
                panic!("expected stale answer")
            };
            assert_eq!(ips, [old.ip.to_string()]);
        }
        let mut query = [0; 512];
        let (size, addr) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            upstream.recv_from(&mut query),
        )
        .await
        .unwrap()
        .unwrap();
        state
            .lock()
            .await
            .rebuild_effective_rules(dodo_core::Config::default())
            .unwrap();
        let new_ip = "192.0.2.6".parse().unwrap();
        let answer = dodo_dns_stub::build_a_response(&query[..size], &[new_ip]);
        upstream.send_to(&answer, addr).await.unwrap();
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(60),
                upstream.recv(&mut [0; 512])
            )
            .await
            .is_err()
        );
        let st = state.lock().await;
        assert!(st.dns_cache.is_empty());
        assert!(st.delivery.name_for(new_ip).is_none());
        assert!(
            !dns_inflight()
                .lock()
                .unwrap()
                .keys()
                .any(|key| key.ends_with(name))
        );
    }

    #[tokio::test]
    async fn dns_cache_replaces_expired_answer_before_reply() {
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let state = dns_test_state(dodo_core::Mode::Off, upstream.local_addr().unwrap());
        let name = "expired-answer.test".to_string();
        for ip in ["192.0.2.5", "192.0.2.6"] {
            let answer = async {
                let mut query = [0; 512];
                let (size, addr) = upstream.recv_from(&mut query).await.unwrap();
                let answer =
                    dodo_dns_stub::build_a_response(&query[..size], &[ip.parse().unwrap()]);
                upstream.send_to(&answer, addr).await.unwrap();
            };
            let (response, ()) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                tokio::join!(super::do_dns_query(&state, &name), answer)
            })
            .await
            .unwrap();
            let super::ControlResponse::DnsQueryResult { ips, .. } = response.unwrap() else {
                panic!("expected a fresh answer")
            };
            assert_eq!(ips, [ip]);
            let mut st = state.lock().await;
            let hit = st.dns_cache.get_mut(&name).unwrap();
            assert_eq!(hit.ip.to_string(), ip);
            hit.at -= super::DNS_STALE_TTL;
        }
    }

    #[test]
    fn sid_switch_clears_secrets_and_preserves_live_owner() {
        let mut st = make_test_state();
        st.authorize("A", true).unwrap();
        st.want_connected = true;
        assert!(st.authorize("B", false).is_err());
        assert!(st.authorize("B", true).is_err());
        st.authorize("S-1-5-18", false).unwrap();
        assert_eq!(st.credential_owner_sid.as_deref(), Some("A"));
        assert!(st.password.is_some());
        st.want_connected = false;
        assert!(st.authorize("B", false).is_err());
        assert!(st.password.is_none() && st.session_token.is_none() && st.username.is_none());
        st.authorize("B", true).unwrap();
        assert_eq!(st.credential_owner_sid.as_deref(), Some("B"));
    }

    #[test]
    fn service_rejects_external_references_before_profile_verification() {
        use super::ControlRequest::*;
        let mut st = make_test_state();
        st.service_mode = true;
        assert!(
            st.validate_request(&LoadConfig {
                path: Some("private".into()),
                yaml: None
            })
            .is_err()
        );
        assert!(
            st.validate_request(&LoadConfig {
                path: None,
                yaml: Some("{}".into())
            })
            .is_ok()
        );
        for extra in ["tls: {mode: files, ca: private}", "rules_file: private"] {
            let req = ImportProfile {
                yaml: format!("remote: vpn.example:443\n{extra}"),
            };
            assert!(
                st.validate_request(&req)
                    .unwrap_err()
                    .to_string()
                    .contains("--issue-client-profile")
            );
        }
        assert!(
            st.validate_request(&ImportProfile {
                yaml:
                    "remote: vpn.example:443\ntls: {mode: inline, ca_pem: CA}\nrules: {mode: rule}"
                        .into()
            })
            .is_ok()
        );
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn rejects_stale_target_without_mutating_credentials() {
        let mut st = make_test_state();
        st.profile_yaml = Some("remote: new.example:443".into());
        let state = std::sync::Arc::new(tokio::sync::Mutex::new(st));
        let req = super::ControlRequest::SetCredentials {
            username: String::new(),
            password: String::new(),
            session_token: Some("ticket".into()),
            expected_profile_target: dodo_bridge::control::profile_credential_target(
                "remote: old.example:443",
            ),
        };
        let (resp, _) = super::dispatch(req, &state).await;
        assert!(
            matches!(resp, super::ControlResponse::Error { code, .. } if code == "profile_changed")
        );
        assert_eq!(
            state.lock().await.session_token.as_deref(),
            Some("old-session-tok")
        );
    }

    #[test]
    fn cloud_rules_survive_same_endpoint_only_and_refresh_delivery() {
        let mut st = make_test_state();
        let mut profile = dodo_core::ClientProfile::example();
        st.cloud_rules_endpoint = Some(profile.transport_key());
        st.cloud_rules_rev = 4;
        st.cloud_rules =
            dodo_core::CloudRulesFile::from_yaml_str("- DOMAIN-SUFFIX,cloud.test,Direct")
                .unwrap()
                .rules;
        let cfg = dodo_core::Config {
            mode: dodo_core::Mode::Rule,
            default_outbound: Some("REJECT".into()),
            ..Default::default()
        };
        let delivery = st.delivery.clone();
        let ip = "1.2.3.4".parse().unwrap();
        for (port, rev, expected) in [
            (4433, 4, dodo_core::Delivery::Direct),
            (4444, 0, dodo_core::Delivery::Reject),
        ] {
            profile.remote = format!("127.0.0.1:{port}");
            super::apply_imported_profile_to_state(
                &mut st,
                &profile,
                Some(profile.remote_addr().unwrap()),
                None,
                None,
            );
            st.dns_neg
                .insert("cloud.test".into(), std::time::Instant::now());
            let epoch = *st.dns_epoch.borrow();
            st.rebuild_effective_rules(cfg.clone()).unwrap();
            assert_eq!(st.cloud_rules_rev, rev);
            assert_eq!(delivery.classify(ip, Some("cloud.test")), expected);
            assert!(st.dns_neg.is_empty());
            assert_ne!(*st.dns_epoch.borrow(), epoch);
        }
    }

    #[test]
    fn import_profile_clears_credentials_when_remote_or_tls_changes() {
        let mut st = make_test_state();
        let mut evil_dev = dodo_core::ClientProfile::example();
        evil_dev.remote = "127.0.0.1:4433".into();
        evil_dev.tls = dodo_core::TlsSpec {
            mode: dodo_core::TlsMode::Dev,
            ..Default::default()
        };
        super::apply_imported_profile_to_state(
            &mut st,
            &evil_dev,
            Some("127.0.0.1:4433".parse().unwrap()),
            None,
            None,
        );
        assert!(
            st.password.is_none(),
            "dev-TLS profile switch must clear password"
        );
        assert!(
            st.session_token.is_none(),
            "dev-TLS profile switch must clear session_token"
        );

        // Also clear when switching to a different production CA / remote.
        let mut st2 = make_test_state();
        let mut other_prod = dodo_core::ClientProfile::example();
        other_prod.remote = "198.51.100.20:4433".into();
        other_prod.sni = Some("other.example".into());
        other_prod.tls = dodo_core::TlsSpec {
            mode: dodo_core::TlsMode::Inline,
            ca_pem: Some("-----BEGIN CERTIFICATE-----\nother\n-----END CERTIFICATE-----\n".into()),
            ..Default::default()
        };
        super::apply_imported_profile_to_state(
            &mut st2,
            &other_prod,
            Some("198.51.100.20:4433".parse().unwrap()),
            None,
            None,
        );
        assert!(
            st2.password.is_none(),
            "remote/CA switch must clear prior password"
        );
        assert!(
            st2.session_token.is_none(),
            "remote/CA switch must clear prior token"
        );
    }

    #[test]
    fn import_profile_keeps_password_only_when_same_non_dev_identity_or_explicitly_provided() {
        let mut st = make_test_state();
        let mut same = dodo_core::ClientProfile::example();
        same.remote = "203.0.113.10:4433".into();
        same.sni = Some("vpn.real.example".into());
        same.tls = st.tls.clone();
        super::apply_imported_profile_to_state(
            &mut st,
            &same,
            Some("203.0.113.10:4433".parse().unwrap()),
            None,
            None,
        );
        assert_eq!(st.password.as_deref(), Some("super-secret-password"));
        assert_eq!(st.session_token.as_deref(), Some("old-session-tok"));

        let mut new_with_pass = dodo_core::ClientProfile::example();
        new_with_pass.remote = "198.51.100.99:4433".into();
        new_with_pass.auth.password = Some("new-pw".into());
        super::apply_imported_profile_to_state(
            &mut st,
            &new_with_pass,
            Some("198.51.100.99:4433".parse().unwrap()),
            None,
            None,
        );
        assert_eq!(st.password.as_deref(), Some("new-pw"));
        assert!(st.session_token.is_none());
    }

    #[tokio::test]
    async fn tunnel_latency_probe_reaches_session_check_in_release() {
        let state = std::sync::Arc::new(tokio::sync::Mutex::new(make_test_state()));
        let request = super::ControlRequest::DebugIcmpProbe {
            dst: "1.1.1.1".into(),
        };
        let (response, _) = super::dispatch(request, &state).await;
        assert!(
            matches!(&response, super::ControlResponse::Error { code, message }
                if code == "debug_icmp_probe_failed" && message == "not connected"),
            "{response:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn handle_client_rejects_oversized_control_line() {
        let (server_stream, client_stream) = tokio::net::UnixStream::pair().unwrap();
        let state = std::sync::Arc::new(tokio::sync::Mutex::new(make_test_state()));
        let (shutdown_tx, _shutdown_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(super::handle_client(server_stream, state, shutdown_tx));

        let (mut cread, mut cwrite) = client_stream.into_split();
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let big = format!(
            "{{\"op\":\"put_config_yaml\",\"yaml\":\"{}\"}}\n",
            "x".repeat(super::MAX_CONTROL_LINE_BYTES + 1024)
        );
        let _ = cwrite.write_all(big.as_bytes()).await;
        let mut resp = String::new();
        tokio::io::BufReader::new(&mut cread)
            .read_line(&mut resp)
            .await
            .unwrap();
        assert!(resp.contains("request_too_large"), "got {resp}");
        assert!(task.await.unwrap().is_err());
    }
}

#[cfg(windows)]
pub async fn run(cfg: ControlConfig) -> Result<()> {
    run_windows(cfg, None, || Ok(())).await
}
#[cfg(windows)]
pub(crate) async fn run_windows(
    cfg: ControlConfig,
    stop: Option<watch::Receiver<bool>>,
    ready: impl FnOnce() -> Result<()>,
) -> Result<()> {
    use crate::win;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
    let path = &cfg.sock_path;
    let name = dodo_bridge::control::windows_pipe_path(path)?;
    if cfg.replace {
        lifecycle::replace_existing(
            path,
            Duration::from_millis(lifecycle::CLIENT_REPLACE_GRACE_MS),
        )?;
    }
    let lock = InstanceLock::try_acquire(path)?;
    lifecycle::write_pidfile(path, std::process::id())?;
    let mut listener = win::pipe(&name, true)?;
    let mut st = AppState::new(&cfg);
    st.service_mode = stop.is_some();
    if st.password.is_some() || st.session_token.is_some() {
        st.credential_owner_sid = Some(dodo_bridge::control::current_user_sid()?);
        st.profile_yaml = st
            .profile_yaml
            .as_deref()
            .map(crate::persist::public_profile)
            .transpose()?;
    }
    st.no_helper = true;
    st.apply_netcfg = false;
    let platform = if !cfg.no_helper && !cfg.no_tun_pump {
        let provider = Arc::new(win::netcfg::WinPlatformProvider::new()?);
        embedded::attach(&mut st, provider.clone(), provider.protector.clone());
        Some(provider)
    } else {
        None
    };
    drop(cfg);
    let state = Arc::new(Mutex::new(st));
    let (shutdown, mut rx) = watch::channel(false);
    let mut tasks = tokio::task::JoinSet::new();
    if let Some(provider) = platform {
        let mut monitor = win::netcfg::Monitor::new()?;
        let shared = state.clone();
        tasks.spawn(async move {
            loop {
                monitor.changed().await;
                if let Some((prefixes, changed)) = provider.refresh() {
                    if let Err(err) = embedded::network_changed(&shared, prefixes, changed).await {
                        warn!(%err,"network change");
                    }
                }
            }
        });
    }
    win::evidence::refresh();
    let mut reconnect = shutdown.subscribe();
    let shared = state.clone();
    tasks.spawn(async move {
        auto_reconnect_loop(shared, &mut reconnect).await;
    });
    let mut watch = shutdown.subscribe();
    let shared = state.clone();
    tasks.spawn(async move {
        config_file_watch_loop(shared, &mut watch).await;
    });
    let signal = async move {
        if let Some(mut stop) = stop {
            let _ = stop.wait_for(|v| *v).await;
        } else {
            use tokio::signal::windows::*;
            let (mut c, mut close, mut brk, mut os) =
                (ctrl_c()?, ctrl_close()?, ctrl_break()?, ctrl_shutdown()?);
            tokio::select! {_=c.recv()=>{},_=close.recv()=>{},_=brk.recv()=>{},_=os.recv()=>{}}
        }
        Ok::<_, io::Error>(())
    };
    tokio::pin!(signal);
    let mut poll = tokio::time::interval(Duration::from_millis(100));
    ready()?;
    let result: Result<()> = async {
        loop {
            tokio::select! {
                _ = rx.changed() => break,
                result = &mut signal => { result?; break },
                _ = poll.tick() => if lock.wait_for_replace(Duration::ZERO)? { break },
                Some(joined) = tasks.join_next() => {
                    if let Err(e) = joined { warn!(%e, "control task failed"); }
                }
                connected = listener.connect() => {
                    // Keep the pipe name continuously owned, including during request dispatch.
                    let next = win::pipe(&name, false)?;
                    let stream = std::mem::replace(&mut listener, next);
                    if let Err(e) = connected {
                        warn!(%e, "pipe connect");
                        continue;
                    }
                    let mut pid = 0;
                    if unsafe { GetNamedPipeClientProcessId(stream.as_raw_handle(), &mut pid) } != 0 {
                        win::evidence::client(pid);
                        debug!(pid, "pipe connected");
                    }
                    let shared = state.clone();
                    let tx = shutdown.clone();
                    tasks.spawn(async move {
                        if let Err(e) = handle_client(stream, shared, tx).await {
                            debug!(%e, "pipe client closed");
                        }
                    });
                }
            }
        }
        Ok(())
    }.await;
    drop(listener);
    shutdown.send_replace(true);
    {
        let mut st = state.lock().await;
        st.want_connected = false;
        st.session_was_up = false;
        st.connect_revision = st.connect_revision.wrapping_add(1);
        st.connect_cancel.notify_waiters();
    }
    tasks.shutdown().await;
    teardown_session(&state).await;
    result
}
#[cfg(windows)]
async fn do_get_netcfg(_: &SharedState) -> Result<ControlResponse> {
    Ok(crate::win::netcfg::snapshot())
}
