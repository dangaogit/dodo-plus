//! In-process control for a VPN service. The host owns profile/credential
//! persistence. Never write imported secrets to desktop sidecars.
use super::*;
use crate::tun_io::{TunDevice, TunFraming};
use dodo_core::{ClientProfile, capacity::ClientCapacity, profile::TransportMode};
use std::net::Ipv4Addr;
use tokio::sync::oneshot;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunRequest {
    pub direct: Vec<String>,
    pub exceptions: Vec<String>,
    pub mtu: u32,
    pub capture_ipv6: bool,
    pub ipv6_lan_bypass: bool,
    #[cfg(windows)]
    pub server_ipv4: Option<Ipv4Addr>,
    #[cfg(windows)]
    pub flush_dns: bool,
    pub underlying: Vec<String>,
}
#[cfg(unix)]
pub type PlatformTunFd = std::os::fd::OwnedFd;
#[cfg(windows)]
pub type PlatformTunFd = crate::tun_io::WindowsTunHandle;
pub struct PlatformTun {
    pub name: String,
    pub fd: PlatformTunFd,
    pub local: Ipv4Addr,
    pub peer: Ipv4Addr,
}
pub trait PlatformTunProvider: Send + Sync {
    fn establish(&self, spec: &TunRequest) -> Result<PlatformTun>;
    fn release(&self);
    fn same_tun(&self, old: &TunRequest, new: &TunRequest) -> bool {
        old == new
    }
    #[cfg(windows)]
    fn current_subnet(&self) -> Option<dodo_core::TunSubnet> {
        None
    }
}
pub(crate) struct TunRelease(Arc<dyn PlatformTunProvider>, Option<oneshot::Sender<()>>);
impl Drop for TunRelease {
    fn drop(&mut self) {
        self.0.release();
        if let Some(tx) = self.1.take() {
            let _ = tx.send(());
        }
    }
}
pub(super) struct Platform {
    provider: Arc<dyn PlatformTunProvider>,
    pub zone: Arc<dodo_dns_stub::Zone>,
    pub capacity: ClientCapacity,
    pub released: Option<oneshot::Receiver<()>>,
    underlying: Vec<String>,
    active: Option<(TunRequest, VirtualDns)>,
    tcp_connect: bool,
    connect_host: bool,
    pub parked: Option<TunnelStreams>,
    pub path_probe: bool,
    pub recovery: Option<JoinHandle<()>>,
    recovery_pending: bool,
    mtu: u32,
}
impl Platform {
    pub(super) fn local_ip(&self) -> Ipv4Addr {
        self.active
            .as_ref()
            .map_or(Ipv4Addr::new(10, 8, 0, 2), |(_, dns)| dns.local)
    }
    fn request(
        &self,
        cfg: &Config,
        cloud: &[dodo_core::CloudDomainRule],
        ipv6: dodo_core::profile::Ipv6Policy,
        _server: Option<SocketAddr>,
    ) -> TunRequest {
        TunRequest {
            direct: cfg.capture_direct_cidrs_with_cloud(cloud),
            exceptions: cfg.capture_exception_cidrs_with_cloud(cloud),
            mtu: self.mtu,
            capture_ipv6: ipv6.capture,
            ipv6_lan_bypass: ipv6.lan_bypass,
            #[cfg(windows)]
            server_ipv4: _server.and_then(server_v4),
            #[cfg(windows)]
            flush_dns: crate::persist::load_prefs().flush_dns_on_start,
            underlying: self.underlying.clone(),
        }
    }
    pub fn forget_tun(&mut self) {
        self.active = None;
    }
}

pub struct EmbeddedClient {
    state: SharedState,
    dir: PathBuf,
    shutdown: watch::Sender<bool>,
}
impl Drop for EmbeddedClient {
    fn drop(&mut self) {
        self.shutdown.send_replace(true);
    }
}

impl EmbeddedClient {
    /// Construct inside the host's multithreaded Tokio runtime.
    pub fn new(
        protector: Arc<dyn dodo_core::SocketProtector>,
        provider: Arc<dyn PlatformTunProvider>,
        zone: dodo_dns_stub::Zone,
        dir: PathBuf,
    ) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut st = AppState::new(&ControlConfig {
            sock_path: Default::default(),
            server: None,
            transport: Default::default(),
            transport_override: None,
            tcp_server: None,
            transport_key: String::new(),
            helper_sock: Default::default(),
            no_helper: true,
            tun_mock_pair: None,
            apply_netcfg: false,
            no_tun_pump: false,
            initial_config: Config::example(),
            dns_stub: None,
            session_token: None,
            username: None,
            password: None,
            tls: Default::default(),
            camouflage: String::new(),
            ech_enabled: false,
            ech_config_list_b64: None,
            sni: None,
            profile_yaml: None,
            replace: false,
            initial_config_path: None,
        });
        // Android starts on real DNS, independently of ConnectHost support.
        st.fake_ip_enabled = false;
        st.fake_udp.set_enabled(false);
        st.socket_protector = Some(protector);
        st.platform = Some(Platform {
            provider,
            zone: Arc::new(zone),
            capacity: crate::persist::EMBEDDED_DIR
                .sync_scope(dir.clone(), crate::persist::load_prefs)
                .capacity,
            released: None,
            underlying: vec![],
            active: None,
            tcp_connect: false,
            connect_host: false,
            parked: None,
            path_probe: false,
            recovery: None,
            recovery_pending: false,
            mtu: dodo_core::tun_mtu(),
        });
        let state = Arc::new(Mutex::new(st));
        let (shutdown, mut rx) = watch::channel(false);
        let shared = state.clone();
        tokio::spawn(crate::persist::EMBEDDED_DIR.scope(dir.clone(), async move {
            auto_reconnect_loop(shared, &mut rx).await
        }));
        Self {
            state,
            shutdown,
            dir,
        }
    }
    pub async fn apply_profile(
        &self,
        profile: ClientProfile,
        username: Option<String>,
        password: Option<String>,
    ) -> Result<()> {
        let cfg = profile.load_rules()?;
        let cfg = if cfg.rules.is_empty() {
            let disk = crate::persist::EMBEDDED_DIR
                .sync_scope(self.dir.clone(), crate::persist::load_disk_rules)?;
            crate::persist::prefer_rules(Some(cfg), disk)
        } else {
            cfg
        };
        let rules = RuleEngine::from_config(&cfg)?;
        let server = profile.remote_addr()?;
        let tcp = profile
            .transport
            .tls_tcp_remote
            .as_ref()
            .map(|_| profile.tls_tcp_addr(server))
            .transpose()?;
        let yaml = serde_yaml::to_string(&profile)?;
        let lifecycle = self.state.lock().await.lifecycle.clone();
        let _lock = lifecycle.lock().await;
        let mut st = self.state.lock().await;
        anyhow::ensure!(
            !st.want_connected && !st.connected,
            "disconnect before importing a profile"
        );
        st.username = None;
        st.password = None;
        st.session_token = None;
        apply_imported_profile_to_state(&mut st, &profile, Some(server), tcp, None);
        st.no_helper = true;
        st.no_tun_pump = false;
        st.apply_netcfg = false;
        st.transport_override = crate::persist::EMBEDDED_DIR
            .sync_scope(self.dir.clone(), crate::persist::load_prefs)
            .transport_by_profile
            .get(&st.transport_key)
            .copied();
        st.profile_yaml = Some(yaml);
        st.username = username.or(st.username.take());
        st.password = password.or(st.password.take());
        crate::flight_recorder::protect(
            st.password
                .iter()
                .chain(st.session_token.iter())
                .chain(st.tls.key_pem.iter())
                .cloned(),
        );
        st.dns_log.clear();
        st.delivery = DeliveryHandle::from_parts(cfg.clone(), rules.clone(), st.delivery.geo());
        st.rebuild_effective_rules(cfg)?;
        st.last_error = None;
        Ok(())
    }
    pub async fn request(&self, req: ControlRequest) -> ControlResponse {
        match req {
            ControlRequest::SetCredentials {
                username, password, ..
            } => {
                crate::flight_recorder::protect([password.clone()]);
                let mut st = self.state.lock().await;
                st.username = Some(username);
                st.password = Some(password);
                return ControlResponse::Ok;
            }
            ControlRequest::ImportProfile { .. }
            | ControlRequest::ListProfiles
            | ControlRequest::SaveProfile { .. }
            | ControlRequest::SelectProfile { .. }
            | ControlRequest::DeleteProfile { .. }
            | ControlRequest::SetPrefs { .. }
            | ControlRequest::LoadConfig { .. }
            | ControlRequest::ReloadConfig => {
                return ControlResponse::Error {
                    code: "embedded".into(),
                    message: "use embedded configuration methods".into(),
                };
            }
            _ => {}
        }
        let lifecycle = matches!(req, ControlRequest::Connect | ControlRequest::Disconnect);
        let resp = crate::persist::EMBEDDED_DIR
            .scope(self.dir.clone(), Box::pin(dispatch(req, &self.state)))
            .await
            .0;
        if lifecycle {
            self.state.lock().await.last_error = match &resp {
                ControlResponse::Error { message, .. } => {
                    Some(crate::flight_recorder::redact(message))
                }
                _ => None,
            };
        }
        resp
    }
    pub async fn virtual_dns_ip(&self) -> Option<Ipv4Addr> {
        let st = self.state.lock().await;
        Some(st.platform.as_ref()?.active.as_ref()?.1.peer)
    }
    pub async fn capacity(&self) -> ClientCapacity {
        self.state
            .lock()
            .await
            .platform
            .as_ref()
            .unwrap()
            .capacity
            .clone()
    }
    pub async fn preferences(
        &self,
        mode: Option<TransportMode>,
        capacity: ClientCapacity,
    ) -> Result<()> {
        capacity.validate()?;
        let mut st = self.state.lock().await;
        if mode == Some(TransportMode::TlsTcp) {
            anyhow::ensure!(st.tcp_server.is_some(), "profile has no TCP endpoint");
        }
        if st
            .connection
            .as_ref()
            .is_some_and(|c| c.mode() == TransportMode::TlsTcp)
            && let Some(n) = capacity.tcp_channels
        {
            anyhow::ensure!(
                n <= st.health.limits.peer_tcp_channels,
                "TCP channels exceed peer limit"
            );
        }
        crate::persist::EMBEDDED_DIR.sync_scope(self.dir.clone(), || {
            let mut prefs = crate::persist::load_prefs();
            prefs.capacity = capacity.clone();
            if let Some(mode) = mode {
                prefs
                    .transport_by_profile
                    .insert(st.transport_key.clone(), mode);
            }
            crate::persist::write_prefs(&prefs)
        })?;
        st.transport_override = mode.or(st.transport_override);
        st.platform.as_mut().unwrap().capacity = capacity;
        Ok(())
    }
    pub async fn reload_geoip(&self, geo: GeoDb) {
        self.state.lock().await.delivery.set_geo(Arc::new(geo));
    }
    /// Refresh platform-only settings (e.g. per-app VPN) on the live capture.
    pub async fn reestablish_tun(&self) -> Result<()> {
        let lifecycle = self.state.lock().await.lifecycle.clone();
        let _lock = lifecycle.lock().await;
        let mut st = self.state.lock().await;
        if st.mode == Mode::Off || !(st.connected || st.holding()) {
            return Ok(());
        }
        let Some((spec, _)) = &st.platform.as_ref().unwrap().active else {
            return Ok(());
        };
        let spec = spec.clone();
        record_tun_state(&st, "before_tun_rebuild");
        let released = replace_tun(&self.state, &mut st, spec, None)?;
        drop(st);
        // Pending reads/writes may still own the old descriptor until woken.
        if let Some(done) = released {
            let _ = done.await;
        }
        Ok(())
    }
    pub async fn set_dns_preferences(
        &self,
        fake_ip: bool,
        reliable_udp: bool,
        resolver_changed: bool,
    ) {
        let mut st = self.state.lock().await;
        st.reliable_udp = reliable_udp;
        if st.fake_ip_enabled != fake_ip || resolver_changed {
            st.fake_ip_enabled = fake_ip;
            st.fake_udp.set_enabled(fake_ip);
            st.system_dns = crate::system_dns::discover();
            st.invalidate_lookups();
            st.fake_udp.invalidate_answers();
        }
    }

    pub async fn repair_dns(&self) -> Result<()> {
        let mut st = self.state.lock().await;
        anyhow::ensure!(st.connected && !st.dns_paused(), "VPN not connected");
        // Record the failing state before invalidation, even when a retry
        // succeeds before the next periodic flight sample.
        let before = st.health.snapshot(true).path_stats;
        let datagrams = st
            .connection
            .as_ref()
            .and_then(|c| c.h3_datagram_stats())
            .map(crate::diagnostics::h3_datagram_sample);
        let session_gen = st.session_gen;
        st.invalidate_lookups();
        st.fake_udp.invalidate_answers();
        st.delivery.reset_decisions();
        st.tunnel_dns = None;
        st.system_dns = crate::system_dns::discover();
        st.health
            .dns
            .repairs
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        drop(st);
        crate::flight_recorder::record(
            "dns_repair",
            serde_json::json!({"session_gen":session_gen,"before":before,"h3_datagram":datagrams}),
        );
        Ok(())
    }

    pub async fn network_changed(&self, prefixes: Vec<String>, handover: bool) -> Result<()> {
        network_changed(&self.state, prefixes, handover).await
    }
    /// A recovered network can have exactly the same handle and prefixes.
    /// Never block the platform callback while a stale UDP socket times out.
    pub async fn network_recovered(&self) {
        let mut st = self.state.lock().await;
        if !st.want_connected || !st.session_was_up {
            return;
        }
        let Some(conn) = st.connection.clone().filter(|_| st.connected) else {
            // Wake an existing retry and interrupt a dial on the obsolete path.
            st.connect_revision = st.connect_revision.wrapping_add(1);
            st.connect_cancel.notify_waiters();
            st.reconnect_nudge.notify_one();
            return;
        };
        let session = st.session_gen;
        let state = self.state.clone();
        let lifecycle = st.lifecycle.clone();
        let platform = st.platform.as_mut().unwrap();
        if platform
            .recovery
            .as_ref()
            .is_some_and(|job| !job.is_finished())
        {
            // A reply already in flight cannot prove the next path is healthy.
            platform.recovery_pending = true;
            return;
        }
        let path_probe = platform.path_probe;
        platform.recovery_pending = false;
        platform.recovery = Some(tokio::spawn(async move {
            loop {
                let started = Instant::now();
                let ok = matches!(
                    tokio::time::timeout(
                        Duration::from_millis(1500),
                        probe_path(&conn, path_probe)
                    )
                    .await,
                    Ok(Ok(()))
                );
                crate::flight_recorder::record(
                    "mobile_path_probe",
                    serde_json::json!({
                        "session_gen":session,"ok":ok,"elapsed_ms":started.elapsed().as_millis() as u64
                    }),
                );
                let _operation = lifecycle.lock().await;
                let mut st = state.lock().await;
                if !st.want_connected || st.session_gen != session {
                    return;
                }
                let platform = st.platform.as_mut().unwrap();
                if ok && std::mem::take(&mut platform.recovery_pending) {
                    continue;
                }
                platform.recovery.take();
                if !ok {
                    // The same network handle can mask a new physical path.
                    // Retire old DIRECT flows along with the transport.
                    restart_on_new_path(&state, &mut st);
                }
                return;
            }
        }));
    }

    pub async fn shutdown(&self) {
        self.shutdown.send_replace(true);
        self.request(ControlRequest::Disconnect).await;
    }
}

async fn probe_path(conn: &Connection, path_probe: bool) -> Result<()> {
    if path_probe {
        // A non-pipelined H2/H3 open requires a successful HTTP response.
        let (mut request, _) = conn.open_stream(dodo_transport::StreamKind::Ping).await?;
        let _ = request.finish();
        return Ok(());
    }
    // Legacy peers do not accept another PING. Use the same server-side
    // echo as the mobile latency tool on an isolated reliable IP stream.
    let mut stream = tunnel::open_tunnel(conn).await?;
    let packet = dodo_core::build_icmp_echo_v4(&dodo_core::IcmpEchoV4Packet {
        src: Ipv4Addr::new(10, 0, 0, 2),
        dst: Ipv4Addr::new(192, 0, 2, 1),
        icmp_type: dodo_core::ICMP_ECHO_REQUEST,
        code: 0,
        identifier: 0xd0d0,
        sequence: 1,
        payload: b"path".to_vec(),
    })?;
    let reply = tunnel::inject_and_reply(&mut stream, &packet).await?;
    anyhow::ensure!(
        reply == packet || Some(reply) == dodo_core::echo_reply_v4(&packet)?,
        "invalid path reply"
    );
    Ok(())
}

fn opts(st: &AppState, dns: VirtualDns) -> tun_pump::PumpOpts {
    tun_pump::PumpOpts {
        tun_framing: TunFraming::RawL3,
        socket_protector: st.socket_protector.clone(),
        virtual_dns: Some(dns),
        traffic: st.traffic.clone(),
        health: st.health.clone(),
        delivery: st.delivery.clone(),
        ifindex: None,
        quic: st.connection.clone(),
        tcp_connect: st.platform.as_ref().unwrap().tcp_connect,
        connect_host: st.platform.as_ref().unwrap().connect_host,
        fake_zone: Some(st.fake_zone.clone()),
        fake_udp: Some(st.fake_udp.clone()),
        sni_peek: st
            .profile_yaml
            .as_deref()
            .and_then(|s| ClientProfile::from_yaml_str(s).ok())
            .is_none_or(|p| p.delivery.sni_peek),
    }
}
// Closing a session can wake pending readers with errors. Keep a sample
// before that happens, even if the report is exported after disconnect.
pub(super) fn record_tun_state(st: &AppState, kind: &str) {
    if st.platform.is_none() || st.pump_session.is_none() {
        return;
    }
    let network = crate::network_evidence::platform_network_snapshot();
    crate::flight_recorder::record(
        kind,
        serde_json::json!({
            "session_gen": st.session_gen,
            "connected": st.connected,
            "path_stats": st.health.snapshot(st.connected).path_stats,
            "vpn_observation": network.pointer("/applied_vpn_summary_json/observation"),
        }),
    );
}

fn stop_reader(st: &mut AppState) {
    if let Some(s) = st.pump_session.take() {
        s.slot.clear();
    }
    if let Some(task) = st.pump.take() {
        task.abort();
    }
    st.tun_name = None;
}
fn start_reader(
    state: &SharedState,
    st: &mut AppState,
    tun: Arc<TunDevice>,
    dns: VirtualDns,
    streams: Option<TunnelStreams>,
) {
    let (task, session) = tun_pump::start_capture(tun, streams, opts(st, dns));
    session_lifecycle::watch_capture(state.clone(), session.clone());
    st.pump_session = Some(session);
    st.pump = Some(task);
}
fn replace_tun(
    state: &SharedState,
    st: &mut AppState,
    spec: TunRequest,
    streams: Option<TunnelStreams>,
) -> Result<Option<oneshot::Receiver<()>>> {
    let platform = st.platform.as_ref().unwrap();
    let tun = platform
        .provider
        .establish(&spec)
        .context("platform TUN establish")?;
    let (tx, rx) = oneshot::channel();
    let release = TunRelease(platform.provider.clone(), Some(tx));
    let fd = crate::tun_io::TunFd::platform(tun.fd, release).context("platform TUN fd")?;
    let dns = VirtualDns {
        state: Arc::downgrade(state),
        zone: platform.zone.clone(),
        peer: tun.peer,
        local: tun.local,
    };
    let streams = streams.or_else(|| st.platform.as_mut().unwrap().parked.take());
    if streams.is_none()
        && let Some(session) = &st.pump_session
    {
        session.tun.switch(Some(fd));
    } else {
        stop_reader(st);
        let device = Arc::new(TunDevice::platform());
        device.switch(Some(fd));
        start_reader(state, st, device, dns.clone(), streams);
    }
    let platform = st.platform.as_mut().unwrap();
    let released = platform.released.replace(rx);
    platform.active = Some((spec, dns));
    st.tun_name = Some(tun.name);
    Ok(released)
}
pub(super) fn install(
    state: &SharedState,
    st: &mut AppState,
    streams: TunnelStreams,
    tcp: bool,
    connect_host: bool,
    datagrams: bool,
) -> Result<()> {
    let platform = st.platform.as_mut().unwrap();
    platform.tcp_connect = tcp;
    platform.connect_host = connect_host;

    platform.mtu = dodo_core::tun_mtu::datagram_mtu(
        dodo_core::tun_mtu(),
        st.connection
            .as_ref()
            .filter(|_| datagrams)
            .and_then(|c| c.max_datagram_size()),
    );
    if st.mode == Mode::Off {
        platform.parked = Some(streams);
        return Ok(());
    }
    let spec = platform.request(&st.config_doc, &st.cloud_rules, st.ipv6, st.server);
    if let Some((old, dns)) = &mut platform.active
        && platform.provider.same_tun(old, &spec)
        && let Some(session) = &st.pump_session
    {
        *old = spec;
        let dns = dns.clone();
        session.install(streams, &opts(st, dns));
        return Ok(());
    }
    replace_tun(state, st, spec, Some(streams)).map(drop)
}
pub(super) async fn sync_cloud_tun(state: &SharedState, session_id: u64) -> Result<()> {
    let lifecycle = state.lock().await.lifecycle.clone();
    let _lock = lifecycle.lock().await;
    let mut st = state.lock().await;
    if st.session_gen != session_id || st.mode == Mode::Off || !(st.connected || st.holding()) {
        return Ok(());
    }
    let Some(platform) = st.platform.as_ref() else {
        return Ok(());
    };
    let spec = platform.request(&st.config_doc, &st.cloud_rules, st.ipv6, st.server);
    if platform
        .active
        .as_ref()
        .is_some_and(|(old, _)| platform.provider.same_tun(old, &spec))
    {
        return Ok(());
    }
    let released = replace_tun(state, &mut st, spec, None)?;
    drop(st);
    if let Some(done) = released {
        let _ = done.await;
    }
    Ok(())
}
pub(super) async fn apply_rules(state: &SharedState, cfg: Config) -> Result<()> {
    RuleEngine::from_config(&cfg)?;
    let lifecycle = state.lock().await.lifecycle.clone();
    let _lock = lifecycle.lock().await;
    let mut st = state.lock().await;
    let platform = st.platform.as_ref().unwrap();
    let spec = platform.request(&cfg, &st.cloud_rules, st.ipv6, st.server);
    let mut released = None;
    if cfg.mode == Mode::Off {
        if let Some(session) = &st.pump_session {
            session.tun.switch(None);
        }
        st.tun_name = None;
        let platform = st.platform.as_mut().unwrap();
        platform.forget_tun();
        released = platform.released.take();
    } else if st.want_connected
        && st.session_was_up
        && platform
            .active
            .as_ref()
            .is_none_or(|(old, _)| !platform.provider.same_tun(old, &spec))
    {
        released = replace_tun(state, &mut st, spec, None)?;
    }
    let persisted = crate::persist::write_rules_yaml(&serde_yaml::to_string(&cfg)?);
    #[cfg(windows)]
    if persisted.is_ok() && crate::persist::EMBEDDED_DIR.try_with(|_| ()).is_err() {
        crate::persist::sync_rules_into_profile(&cfg)?;
        if let Some(yaml) = &mut st.profile_yaml {
            let mut profile = ClientProfile::from_yaml_str(yaml)?;
            profile.rules = Some(cfg.clone());
            *yaml = crate::persist::public_profile(&dodo_core::client_profile_to_yaml(&profile)?)?;
        }
    }
    st.rebuild_effective_rules(cfg)?;
    #[cfg(windows)]
    if let Ok(path) = &persisted
        && st.last_config_path.as_ref() == Some(path)
    {
        st.config_mtime = std::fs::metadata(path).and_then(|m| m.modified()).ok();
    }
    drop(st);
    if let Some(done) = released {
        let _ = done.await;
    }
    persisted.map(|_| ())
}

pub(super) async fn network_changed(
    state: &SharedState,
    prefixes: Vec<String>,
    handover: bool,
) -> Result<()> {
    let lifecycle = {
        let mut st = state.lock().await;
        let primary = crate::system_dns::discover();
        let dns_changed = st.system_dns != primary;
        st.system_dns = primary;
        let platform = st.platform.as_mut().unwrap();
        let handover = handover || platform.underlying != prefixes;
        platform.underlying = prefixes;
        if !handover {
            if dns_changed {
                st.invalidate_lookups();
                st.fake_udp.invalidate_answers();
            }
            return Ok(());
        }
        st.invalidate_dns();
        if !st.want_connected || !st.session_was_up {
            return Ok(());
        }
        st.connect_revision = st.connect_revision.wrapping_add(1);
        st.connect_cancel.notify_waiters();
        st.lifecycle.clone()
    };
    let _lock = lifecycle.lock().await;
    let mut st = state.lock().await;
    if !st.want_connected {
        return Ok(());
    }
    restart_on_new_path(state, &mut st);
    Ok(())
}

fn restart_on_new_path(state: &SharedState, st: &mut AppState) {
    st.clear_transport();
    // Reuse the descriptor but retire every old DIRECT mapping, including
    // deferred SNI flows. A changed subnet is replanned on redial.
    if st.mode == Mode::Off {
        stop_reader(st);
    } else if let Some(session) = &st.pump_session {
        let tun = session.tun.clone();
        #[cfg(windows)]
        if let Some(platform) = &mut st.platform
            && let Some(tun) = platform.provider.current_subnet()
            && let Some((spec, dns)) = &mut platform.active
        {
            dns.local = tun.local_ip;
            dns.peer = tun.peer_dns_ip;
            spec.underlying.clone_from(&platform.underlying);
        }
        let dns = st
            .platform
            .as_ref()
            .unwrap()
            .active
            .as_ref()
            .unwrap()
            .1
            .clone();
        let name = st.tun_name.take();
        stop_reader(st);
        st.tun_name = name;
        start_reader(state, st, tun, dns, None);
    }
    st.reconnect_nudge.notify_one();
}

#[cfg(windows)]
pub(super) fn attach(
    st: &mut AppState,
    provider: Arc<dyn PlatformTunProvider>,
    protector: Arc<dyn dodo_core::SocketProtector>,
) {
    st.no_helper = true;
    st.socket_protector = Some(protector);
    st.platform = Some(Platform {
        provider,
        zone: Arc::new(dodo_dns_stub::Zone::new()),
        capacity: crate::persist::load_prefs().capacity,
        released: None,
        underlying: vec![],
        active: None,
        tcp_connect: false,
        connect_host: false,
        parked: None,
        path_probe: false,
        recovery: None,
        recovery_pending: false,
        mtu: dodo_core::tun_mtu(),
    });
}
