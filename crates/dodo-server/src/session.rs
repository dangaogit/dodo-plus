//! Per-connection session: PING/PONG, AUTH/SESSION, then tunnel datapath.

use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::Duration;

use anyhow::{Context, Result};
use dodo_transport::{Connection, RecvStream, SendStream, StreamKind};
use tracing::{info, warn};

use crate::capacity::{PreauthPermit, ServerRuntime};
use crate::datapath::{self, DatapathMode};
use crate::session_registry::SessionRegistry;

/// Handshake + PING/ATTACH + AUTH/SESSION combined deadline.
pub const PREAUTH_TIMEOUT: Duration = Duration::from_secs(10);
/// Post-auth control request (e.g. pool CREATE/REPLACE) deadline.
pub const CONTROL_ACCEPT_TIMEOUT: Duration = Duration::from_secs(15);
const PREAUTH_BODY_LIMIT: usize = 2048;
const ARGON2_MAX_CONCURRENT: usize = 4;
const UDP_POOL_FEATURE: &str = "udp_pool_v1";

/// Count pending and active CONNECTs across the owner's current and draining
/// members. A smaller share only gates new requests, never an admitted flow.
struct ConnectPermit(Arc<AtomicUsize>);

impl ConnectPermit {
    fn try_acquire(
        connects: &Arc<AtomicUsize>,
        total: usize,
        fair_clients: Option<usize>,
        online: usize,
    ) -> Option<Self> {
        let limit = match fair_clients {
            // Keep small manual limits usable when there are more owners
            // than slots. The process-wide semaphore still enforces total.
            Some(threshold) if online > threshold => (total / online).max(1),
            _ => total,
        };
        connects
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                (count < limit).then_some(count + 1)
            })
            .ok()?;
        Some(Self(connects.clone()))
    }
}

impl Drop for ConnectPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

// Covers timeout/cancellation and failures while sending AUTH_OK as well as normal exit.
struct Registration {
    registry: SessionRegistry,
    key: String,
    connection: Connection,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.registry
            .unregister(&self.key, self.connection.stable_id());
    }
}

struct PoolCleanup {
    runtime: std::sync::Arc<crate::capacity::ServerRuntime>,
    id: Option<usize>,
}
impl Drop for PoolCleanup {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            self.runtime.pools.lock().unwrap().remove(id);
        }
    }
}

struct CloseOnExit(Connection, Arc<AtomicBool>);
impl Drop for CloseOnExit {
    fn drop(&mut self) {
        info!(connection_id=self.0.stable_id(),peer=%self.0.remote_address(),transport=?self.0.mode(),
            stats=?self.0.quic_stats(),h3_datagram=?self.0.h3_datagram_stats(),reason=?self.0.close_reason(),
            "[DODO-DIAG] server session ending");
        if self.1.load(Ordering::Acquire) {
            self.0.close(0u32.into(), b"session ended");
        } else {
            self.0.close(0u32.into(), b"");
        }
    }
}

/// Who may register a session after PING.
#[derive(Debug, Clone)]
pub struct AuthGate {
    /// username → argon2id PHC hash
    pub users: Vec<(String, String)>,
    /// Pre-shared tokens (machine accounts). Empty + `allow_any_token` = stub mode.
    pub tokens: Vec<String>,
    /// When true and `tokens`/`users` empty, accept any SESSION token (explicit dev stub).
    pub allow_any_token: bool,
    argon2_budget: Arc<tokio::sync::Semaphore>,
}

impl AuthGate {
    pub fn allow_any() -> Self {
        Self {
            users: Vec::new(),
            tokens: Vec::new(),
            allow_any_token: true,
            argon2_budget: Arc::new(tokio::sync::Semaphore::new(ARGON2_MAX_CONCURRENT)),
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn from_profile(auth: &dodo_core::ServerAuthSpec) -> Self {
        Self::from_accounts(&auth.users, &auth.tokens)
    }

    /// Enabled users only. A disabled account is absent, so AUTH fails and a reload can kick it.
    pub fn from_accounts(users: &[dodo_core::AuthUser], tokens: &[String]) -> Self {
        Self {
            users: users
                .iter()
                .filter(|u| u.enabled)
                .map(|u| (u.name.clone(), u.password_hash.clone()))
                .collect(),
            tokens: tokens.to_vec(),
            allow_any_token: false,
            argon2_budget: Arc::new(tokio::sync::Semaphore::new(ARGON2_MAX_CONCURRENT)),
        }
    }

    fn check_token(&self, token: &str) -> bool {
        if self.allow_any_token && self.tokens.is_empty() && self.users.is_empty() {
            return true;
        }
        dodo_core::verify_token_constant_time(&self.tokens, token)
    }

    async fn check_password(&self, username: &str, password: &str) -> bool {
        if password.is_empty() || password.len() > dodo_core::MAX_PASSWORD_LEN {
            return false;
        }
        let hash = self
            .users
            .iter()
            .find(|(name, _)| name == username)
            .map(|(_, hash)| hash.clone());
        let Ok(Ok(_permit)) =
            tokio::time::timeout(Duration::from_secs(5), self.argon2_budget.acquire()).await
        else {
            return false;
        };
        let pass = password.to_owned();
        tokio::task::spawn_blocking(move || {
            dodo_core::verify_password_constant_time(hash.as_deref(), &pass)
        })
        .await
        .unwrap_or(false)
    }
}

/// Live account table. AUTH reads a snapshot; reload replaces the gate.
#[derive(Clone)]
pub struct SharedAuth {
    inner: Arc<std::sync::RwLock<AuthGate>>,
}

impl SharedAuth {
    pub fn new(gate: AuthGate) -> Self {
        Self {
            inner: Arc::new(std::sync::RwLock::new(gate)),
        }
    }

    pub fn snapshot(&self) -> AuthGate {
        self.inner.read().expect("auth gate").clone()
    }

    pub fn replace(&self, gate: AuthGate) {
        *self.inner.write().expect("auth gate") = gate;
    }
}

/// Session keys that must be closed because the account was removed, disabled, or its secret changed.
pub fn revoked_session_keys(old: &AuthGate, new: &AuthGate) -> Vec<String> {
    let mut keys = Vec::new();
    for (name, hash) in &old.users {
        match new.users.iter().find(|(n, _)| n == name) {
            Some((_, new_hash)) if new_hash == hash => {}
            _ => keys.push(name.clone()),
        }
    }
    for token in &old.tokens {
        if !new.tokens.iter().any(|t| t == token) {
            keys.push(token.clone());
        }
    }
    keys
}

/// Handle one accepted QUIC connection.
///
/// Stream layout:
/// 1. First `accept_bi` → PING/PONG
/// 2. If `registry` is `Some`, next `accept_bi` → `AUTH user pass` or `SESSION token`
/// 3. Further streams → tunnel
#[cfg(test)]
pub async fn handle_conn(
    incoming: quinn::Incoming,
    mode: DatapathMode,
    registry: Option<SessionRegistry>,
    gate: Option<SharedAuth>,
    runtime: Arc<ServerRuntime>,
) -> Result<()> {
    handle_conn_with_preauth(
        incoming,
        mode,
        registry,
        gate,
        runtime,
        tokio::time::Instant::now() + PREAUTH_TIMEOUT,
        None,
    )
    .await
}

pub async fn handle_conn_with_preauth(
    incoming: quinn::Incoming,
    mode: DatapathMode,
    registry: Option<SessionRegistry>,
    gate: Option<SharedAuth>,
    runtime: Arc<ServerRuntime>,
    preauth_deadline: tokio::time::Instant,
    preauth: Option<PreauthPermit>,
) -> Result<()> {
    let peer = incoming.remote_address();
    let start = std::time::Instant::now();
    info!(%peer, "[DODO-DIAG] server QUIC incoming");
    let conn = match tokio::time::timeout_at(preauth_deadline, async {
        let conn = match incoming.await {
            Ok(c) => c,
            Err(e) => {
                warn!(%peer, elapsed_ms=start.elapsed().as_millis() as u64, error=?e, "[DODO-DIAG] server QUIC handshake failed");
                return Err(e).context("handshake");
            }
        };
        info!(%peer, connection_id=conn.stable_id(), elapsed_ms=start.elapsed().as_millis() as u64, "[DODO-DIAG] server QUIC handshake complete");
        let alpn = conn
            .handshake_data()
            .and_then(|h| h.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
            .and_then(|h| h.protocol);
        info!(%peer, alpn = ?alpn.as_deref().map(String::from_utf8_lossy), "negotiated QUIC protocol");
        match alpn.as_deref() {
            Some(b"h3") => {
                match dodo_transport::accept_h3(
                    conn.clone(),
                    dodo_transport::Limits {
                        max_streams: runtime.limits.capabilities.max_bidi_streams,
                        stream_window: runtime.limits.stream_window_bytes,
                        connection_window: runtime.limits.connection_window_bytes,
                        ..Default::default()
                    },
                )
                .await
                {
                    Ok(h3) => Ok(Some(h3)),
                    Err(e) => {
                        conn.close(0x100u32.into(), b"");
                        Err(e)
                    }
                }
            }
            Some(b"dodo/0") => Ok(Some(conn.into())),
            _ => {
                conn.close(0x100u32.into(), b"");
                Ok(None)
            }
        }
    })
    .await
    {
        Ok(Ok(Some(conn))) => conn,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(e)) => return Err(e),
        Err(_) => anyhow::bail!("pre-auth QUIC handshake timed out"),
    };
    handle_session_with_preauth(
        conn,
        mode,
        registry,
        gate,
        runtime,
        preauth_deadline,
        preauth,
    )
    .await
}

#[cfg(test)]
pub async fn handle_session(
    conn: Connection,
    mode: DatapathMode,
    registry: Option<SessionRegistry>,
    gate: Option<SharedAuth>,
    runtime: Arc<ServerRuntime>,
) -> Result<()> {
    handle_session_with_preauth(
        conn,
        mode,
        registry,
        gate,
        runtime,
        tokio::time::Instant::now() + PREAUTH_TIMEOUT,
        None,
    )
    .await
}

pub async fn handle_session_with_preauth(
    conn: Connection,
    mode: DatapathMode,
    registry: Option<SessionRegistry>,
    gate: Option<SharedAuth>,
    runtime: Arc<ServerRuntime>,
    preauth_deadline: tokio::time::Instant,
    mut preauth: Option<PreauthPermit>,
) -> Result<()> {
    let authenticated = Arc::new(AtomicBool::new(false));
    let _close = CloseOnExit(conn.clone(), authenticated.clone());
    let udp_pool_supported = conn.protocol() == "h2"
        && mode == DatapathMode::Udp
        && registry.is_some()
        && runtime.limits.max_tunnel_streams >= 2
        && runtime.limits.capabilities.max_tcp_channels > 0;
    let mut sweeper: Option<Arc<dodo_core::sweep::SessionSweeper>> = None;
    let remote = conn.remote_address().to_string();
    info!(%remote, ?mode, session_auth = registry.is_some(), "accepted");

    let _pool_cleanup = PoolCleanup {
        runtime: runtime.clone(),
        id: (conn.mode() == dodo_core::profile::TransportMode::TlsTcp).then(|| conn.stable_id()),
    };

    let preauth_result = tokio::time::timeout_at(preauth_deadline, async {
        let (mut send, mut recv) = conn
            .accept_stream(StreamKind::Ping)
            .await
            .context("accept_bi ping")?;
        let data = recv.read_to_end(PREAUTH_BODY_LIMIT).await?;
        let text = std::str::from_utf8(&data)?;
        let member = if let Some(ticket) = text.trim().strip_prefix("ATTACH ") {
            anyhow::ensure!(
                conn.mode() == dodo_core::profile::TransportMode::TlsTcp,
                "TCP attach required"
            );
            let online = registry.as_ref().map_or(0, SessionRegistry::len);
            let group = runtime.pools.lock().unwrap().attach_with_budget(ticket, conn.clone(), Some(&runtime), online)?;
            conn.set_receive_window(runtime.limits.connection_window_bytes);
            send.write_all(b"ATTACHED\n").await?;
            send.finish()?;
            Some(group)
        } else {
            let token = text.strip_prefix("PING ").context("expected PING")?.trim();
            anyhow::ensure!(!token.contains(char::is_whitespace), "invalid ping token");
            // Only well-formed UUID correlation IDs, never arbitrary peer text or AUTH.
            if uuid::Uuid::parse_str(token).is_ok() {
                info!(ping_id=token, connection_id=conn.stable_id(), peer=%conn.remote_address(), "[DODO-DIAG] server protocol ping");
            }
            let mut capabilities = runtime.limits.capabilities.clone();
            if conn.protocol() == "dodo/0" {
                capabilities.max_proxy_flows = runtime.limits.legacy_proxy_flows;
                capabilities.max_bidi_streams =
                    capabilities.max_proxy_flows + dodo_core::capacity::CONTROL_STREAMS;
            }
            if conn.protocol() != "dodo/0" {
                capabilities
                    .features
                    .push(dodo_transport::PATH_PROBE_FEATURE.into());
                capabilities.features.push(dodo_transport::CLOUD_RULES_FEATURE.into());
                capabilities.features.push(dodo_transport::CONNECT_HOST_FEATURE.into());
                capabilities.features.push("tcp_connect".into());
                if mode == DatapathMode::Udp {
                    capabilities.features.push("udp_datagram".into());
                }
            }
            if udp_pool_supported {
                capabilities.features.push(UDP_POOL_FEATURE.into());
            }
            if conn.protocol() == "h2" {
                capabilities
                    .features
                    .push(dodo_transport::POOL_ROTATE_FEATURE.into());
                if runtime.elastic_enabled() && registry.is_some() {
                    capabilities.features.push(dodo_transport::POOL_FAIR_FEATURE.into());
                }
            }
            // Old readers explicitly reject version 2, despite accepting unknown fields.
            // H3 identifies an upgraded peer; legacy QUIC and H2 keep a v1 envelope.
            if conn.protocol() != "h3" {
                capabilities.version = 1;
            }
            send.write_all(capabilities.pong(token).as_bytes()).await?;
            send.finish()?;
            None
        };

        let logical = if member.is_none() && registry.is_none() {
            Some(
                runtime
                    .logical_sessions
                    .clone()
                    .try_acquire_owned()
                    .context("logical session capacity exhausted")?,
            )
        } else {
            None
        };

        let registration = if let Some(ref reg) = registry.as_ref().filter(|_| member.is_none()) {
            let gate = gate
                .as_ref()
                .context("session auth misconfigured: missing auth gate")?
                .snapshot();
            let (mut send, mut recv) = conn
                .accept_stream(StreamKind::Auth)
                .await
                .context("accept_bi session")?;
            let registration =
                register_session(&mut send, &mut recv, reg, &gate, &remote, &conn, &runtime).await?;
            Some(registration)
        } else {
            None
        };

        Ok::<_, anyhow::Error>((member, logical, registration))
    })
    .await;

    let (member, _logical, _registration) = match preauth_result {
        Ok(Ok(parts)) => parts,
        Ok(Err(e)) => {
            warn!(error = %e, "session rejected");
            conn.close(0u32.into(), b"");
            return Ok(());
        }
        Err(_) => {
            warn!(
                remote = %conn.remote_address(),
                "pre-auth session timed out; closing half-open"
            );
            conn.close(0u32.into(), b"");
            anyhow::bail!("pre-auth session timed out");
        }
    };

    authenticated.store(true, Ordering::Release);
    conn.mark_authenticated();
    // Keep the initial H2 credit until CREATE or the first data stream
    // establishes the role. Already advertised credit cannot be retracted.
    drop(preauth.take());

    struct EvidenceTask(tokio::task::JoinHandle<()>);
    impl Drop for EvidenceTask {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let observed = conn.clone();
    let resources = runtime.clone();
    let _evidence = EvidenceTask(tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let closed = tokio::select! { _=tick.tick()=>false, _=observed.closed()=>true };
            info!(connection_id=observed.stable_id(), peer=%observed.remote_address(), transport=?observed.mode(),closed,
                stats=?observed.quic_stats(),h3_datagram=?observed.h3_datagram_stats(),
                reason=?observed.close_reason(),fd=?dodo_core::fd_pressure::process_fd_snapshot(),
                runtime_tasks=tokio::runtime::Handle::current().metrics().num_alive_tasks(),
                session_sweepers=dodo_core::sweep::ACTIVE_SESSION_SWEEPERS.load(std::sync::atomic::Ordering::Relaxed),
                free_transports=resources.transport_connections.available_permits(),free_sessions=resources.logical_sessions.available_permits(),
                free_outbound=resources.outbound_sockets.available_permits(),free_dns=resources.dns_pending.available_permits(),
                "[DODO-DIAG] server transport snapshot");
            if closed {
                break;
            }
        }
    }));

    let mut streams = tokio::task::JoinSet::new();
    let elastic = member.as_ref().is_some_and(|g| g.is_extra(&conn));
    let local_streams = std::sync::Arc::new(tokio::sync::Semaphore::new(
        runtime.limits.capabilities.max_bidi_streams as usize,
    ));
    let connects = member
        .as_ref()
        .map_or_else(|| Arc::new(AtomicUsize::new(0)), |g| g.connects.clone());
    let cloud_slot = Arc::new(tokio::sync::Semaphore::new(1));
    let udp_lane = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
    loop {
        let accepted = tokio::select! {
            accepted = conn.accept_pending(StreamKind::Ip) => accepted,
            _ = async { match &member { Some(g) => { g.owner.closed().await; }, None => std::future::pending::<()>().await } } => break,
            _ = streams.join_next(), if !streams.is_empty() => continue,
        };
        match accepted {
            Ok(pending) => {
                let kind = pending.kind();
                if elastic && !matches!(kind, StreamKind::Connect(_) | StreamKind::ConnectHost(_)) {
                    let _ = pending.respond(403, Some("connect-only")).await;
                    continue;
                }
                if kind == StreamKind::Ping {
                    if member.is_some() {
                        let _ = pending.respond(404, None).await;
                    } else if let Ok((mut reply, _request)) = pending.respond(200, None).await {
                        let _ = reply.finish();
                    }
                    continue;
                }
                if kind == StreamKind::CloudRules {
                    // A bare dev PING and an attached data member never own a registration.
                    if member.is_some() || _registration.is_none() {
                        let _ = pending.respond(403, None).await;
                        continue;
                    }
                    let Ok(permit) = cloud_slot.clone().try_acquire_owned() else {
                        let _ = pending.respond(429, None).await;
                        continue;
                    };
                    let mut rx = runtime.cloud_rules.subscribe();
                    let owner = conn.clone();
                    streams.spawn(async move {
                        let _permit = permit;
                        let Ok((mut send, _request)) = pending.respond(200, None).await else {
                            return;
                        };
                        loop {
                            let snapshot = rx.borrow_and_update().clone();
                            let Ok(frame) = snapshot.encode_frame() else {
                                return;
                            };
                            if send.write_all(&frame).await.is_err() {
                                return;
                            }
                            tokio::select! {
                                changed = rx.changed() => if changed.is_err() { return },
                                _ = owner.closed() => return,
                            }
                        }
                    });
                    continue;
                }
                if kind == StreamKind::UdpLane {
                    let Some(group) = member.as_ref().filter(|group| {
                        conn.protocol() == "h2" && mode == DatapathMode::Udp && group.udp_enabled()
                    }) else {
                        let _ = pending.respond(403, Some("udp-pool-member-required")).await;
                        continue;
                    };
                    let (Ok(lane), Ok(group_stream)) = (
                        udp_lane.clone().try_acquire_owned(),
                        group.streams.clone().try_acquire_owned(),
                    ) else {
                        let _ = pending.respond(503, Some("capacity")).await;
                        continue;
                    };
                    let Ok(udp) = group.udp(&runtime) else {
                        let _ = pending.respond(503, Some("capacity")).await;
                        continue;
                    };
                    let Ok(process_stream) = udp.reserve_lane(&runtime) else {
                        let _ = pending.respond(503, Some("capacity")).await;
                        continue;
                    };
                    let connection_id = conn.stable_id();
                    let owner_id = group.owner.stable_id();
                    streams.spawn(async move {
                        let _permits = (lane, group_stream, process_stream);
                        let result = async {
                            let (send, recv) = pending.respond(200, None).await?;
                            info!(connection_id, owner_id, "UDP pool lane admitted");
                            udp.handle_lane(send, recv).await
                        }
                        .await;
                        if let Err(error) = result {
                            warn!(%error, "UDP pool lane failed");
                        }
                    });
                    continue;
                }
                if matches!(kind, StreamKind::Connect(_) | StreamKind::ConnectHost(_)) {
                    let group = member
                        .clone()
                        .or_else(|| runtime.pools.lock().unwrap().group(conn.stable_id()));
                    if member.is_none() && group.is_none() {
                        conn.set_receive_window(runtime.limits.connection_window_bytes);
                    }
                    let budget = group.as_ref().map_or(&local_streams, |g| &g.streams);
                    let Ok(permit) = budget.clone().try_acquire_owned() else {
                        let _ = pending.respond(503, Some("capacity")).await;
                        continue;
                    };
                    let online = match (runtime.fair_clients, registry.as_ref()) {
                        (Some(_), Some(registry)) => registry.len(),
                        _ => 0,
                    };
                    let Some(connect) = ConnectPermit::try_acquire(
                        &connects,
                        runtime.limits.max_tcp_connections as usize,
                        runtime.fair_clients,
                        online,
                    ) else {
                        let _ = pending.respond(503, Some("capacity")).await;
                        continue;
                    };
                    let runtime = runtime.clone();
                    streams.spawn(async move {
                        let _permits = (permit, connect);
                        let result = match kind {
                            StreamKind::Connect(dst) => {
                                datapath::connect_stream(pending, dst, runtime).await
                            }
                            StreamKind::ConnectHost(target) => {
                                datapath::connect_host_stream(pending, target, runtime).await
                            }
                            _ => unreachable!(),
                        };
                        if let Err(e) = result {
                            warn!(error = %e, "CONNECT stream failed");
                        }
                    });
                    continue;
                }
                if kind == StreamKind::Pool
                    && member.is_none()
                    && conn.mode() == dodo_core::profile::TransportMode::TlsTcp
                {
                    let result = tokio::time::timeout(CONTROL_ACCEPT_TIMEOUT, async {
                        let (mut send, mut recv) = pending.respond(200, None).await?;
                        let data = recv.read_to_end(1024).await?;
                        let text = std::str::from_utf8(&data)?;
                        if let Some(n) = text.trim().strip_prefix("SHARE ") {
                            let registration = _registration
                                .as_ref()
                                .context("authenticated pool required")?;
                            let online = registration.registry.len();
                            let reply = runtime.pools.lock().unwrap().share(
                                conn.stable_id(),
                                n.parse()?,
                                &runtime,
                                online,
                            )?;
                            send.write_all(reply.as_bytes()).await?;
                            send.finish()?;
                            return Ok(());
                        }
                        let tickets = if let Some(n) = text.trim().strip_prefix("CREATE ") {
                            anyhow::ensure!(
                                streams.is_empty(),
                                "create pool before opening data streams"
                            );
                            // Control connection only carries DNS/control once data members attach.
                            conn.set_receive_window(
                                runtime.limits.connection_window_bytes.min(256 * 1024),
                            );
                            runtime.pools.lock().unwrap().create_with_udp(
                                conn.clone(),
                                n.parse()?,
                                runtime.limits.capabilities.max_tcp_channels as usize,
                                runtime.limits.capabilities.max_bidi_streams as usize,
                                udp_pool_supported && _registration.is_some(),
                                connects.clone(),
                            )?
                        } else if let Some(slot) = text.trim().strip_prefix("REPLACE ") {
                            vec![
                                runtime
                                    .pools
                                    .lock()
                                    .unwrap()
                                    .replace_ticket(conn.stable_id(), slot.parse()?)?,
                            ]
                        } else if let Some(slot) = text.trim().strip_prefix("ROTATE ") {
                            vec![
                                runtime
                                    .pools
                                    .lock()
                                    .unwrap()
                                    .rotate_ticket(conn.stable_id(), slot.parse()?)?,
                            ]
                        } else {
                            anyhow::bail!("invalid pool request")
                        };
                        send.write_all(format!("POOL {}\n", tickets.join(" ")).as_bytes())
                            .await?;
                        send.finish()?;
                        Ok::<_, anyhow::Error>(())
                    })
                    .await;
                    if !matches!(result, Ok(Ok(()))) {
                        conn.close(1u32.into(), b"pool request rejected");
                        break;
                    }
                    continue;
                }
                if !matches!(kind, StreamKind::Ip | StreamKind::IpCapsule) {
                    conn.close(1u32.into(), b"invalid stream kind");
                    break;
                }
                let group = member
                    .clone()
                    .or_else(|| runtime.pools.lock().unwrap().group(conn.stable_id()));
                if member.is_none() && group.is_none() {
                    conn.set_receive_window(runtime.limits.connection_window_bytes);
                }
                let budget = group.as_ref().map_or(&local_streams, |g| &g.streams);
                let Ok(permit) = budget.clone().try_acquire_owned() else {
                    if conn.protocol() == "dodo/0" {
                        if let Ok((mut send, _)) = pending.respond(200, None).await {
                            let _ = send.reset(0u32.into());
                        }
                    } else {
                        streams.spawn(async move {
                            let _ = pending.respond(503, Some("capacity")).await;
                        });
                    }
                    continue;
                };
                let runtime = runtime.clone();
                let datagrams = (conn.protocol() == "h3" && kind == StreamKind::IpCapsule)
                    .then(|| conn.clone());
                let maintenance = sweeper
                    .get_or_insert_with(dodo_core::sweep::SessionSweeper::new)
                    .clone();
                streams.spawn(async move {
                    let _permit = permit;
                    let result = async {
                        let (send, recv) = pending.respond(200, None).await?;
                        datapath::handle_tunnel_framed(
                            mode,
                            send,
                            recv,
                            runtime,
                            kind == StreamKind::IpCapsule,
                            datagrams,
                            Some(maintenance),
                        )
                        .await
                    }
                    .await;
                    if let Err(e) = result {
                        warn!(error = %e, "tunnel stream failed");
                    }
                });
            }
            Err(e) => {
                info!(error = %e, "no more bi-streams (connection closed)");
                break;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
async fn accept_control_bi_for(
    budget: Duration,
    conn: &Connection,
    stage: &'static str,
) -> Result<(SendStream, RecvStream)> {
    match tokio::time::timeout(
        budget,
        conn.accept_stream(if stage == "ping" {
            StreamKind::Ping
        } else {
            StreamKind::Auth
        }),
    )
    .await
    {
        Ok(Ok(streams)) => Ok(streams),
        Ok(Err(e)) => Err(e).context(format!("accept_bi {stage}")),
        Err(_) => {
            warn!(
                stage,
                remote = %conn.remote_address(),
                "control accept_bi timed out; closing half-open"
            );
            conn.close(0u32.into(), b"");
            anyhow::bail!("accept_bi {stage} timed out")
        }
    }
}

async fn send_auth_error(send: &mut SendStream, msg: &[u8]) {
    if send.write_all(msg).await.is_ok() {
        let _ = send.finish();
        // Allow transport drivers (e.g. H2) to flush the rejection frame before
        // handle_session_with_preauth tears down the unauthenticated connection.
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn register_session(
    send: &mut SendStream,
    recv: &mut RecvStream,
    registry: &SessionRegistry,
    gate: &AuthGate,
    remote: &str,
    conn: &Connection,
    runtime: &ServerRuntime,
) -> Result<Registration> {
    let data = recv
        .read_to_end(PREAUTH_BODY_LIMIT)
        .await
        .context("read session")?;
    let text = String::from_utf8_lossy(&data);
    let line = text
        .split('\n')
        .next()
        .unwrap_or("")
        .trim_end_matches(['\r', '\n']);
    let peer_ip = conn.remote_address().ip();

    let session_key = if let Some(rest) = line.strip_prefix("AUTH ") {
        let mut parts = rest.splitn(2, ' ');
        let user = parts.next().unwrap_or("");
        let pass = parts.next().unwrap_or("");
        if user.is_empty() || user.chars().any(char::is_whitespace) || pass.is_empty() {
            runtime.record_auth_failure(peer_ip);
            send_auth_error(send, b"AUTH_ERR bad_request\n").await;
            anyhow::bail!("expected AUTH <user> <pass>");
        }
        if runtime.is_auth_rate_limited(peer_ip) {
            send_auth_error(send, b"AUTH_ERR rate_limited\n").await;
            anyhow::bail!("auth rate limited");
        }
        if !gate.check_password(user, pass).await {
            runtime.record_auth_failure(peer_ip);
            send_auth_error(send, b"AUTH_ERR unauthorized\n").await;
            anyhow::bail!("unauthorized");
        }
        runtime.clear_auth_failures(peer_ip);
        // Session key is the username (unique per login).
        user.to_string()
    } else if let Some(tok) = line
        .strip_prefix("SESSION ")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if runtime.is_auth_rate_limited(peer_ip) {
            send_auth_error(send, b"SESSION_ERR rate_limited\n").await;
            anyhow::bail!("auth rate limited");
        }
        if !gate.check_token(tok) {
            runtime.record_auth_failure(peer_ip);
            send_auth_error(send, b"SESSION_ERR unauthorized\n").await;
            anyhow::bail!("unauthorized token");
        }
        runtime.clear_auth_failures(peer_ip);
        crate::session_registry::hash_session_token(tok)
    } else {
        runtime.record_auth_failure(peer_ip);
        send_auth_error(send, b"SESSION_ERR expected AUTH|SESSION\n").await;
        anyhow::bail!("expected AUTH or SESSION");
    };

    match registry.register(session_key.clone(), remote.to_string(), conn.clone()) {
        Ok(()) => {
            let registration = Registration {
                registry: registry.clone(),
                key: session_key.clone(),
                connection: conn.clone(),
            };
            if line.starts_with("AUTH ") {
                send.write_all(b"AUTH_OK\n").await?;
            } else {
                send.write_all(b"SESSION_OK\n").await?;
            }
            send.finish()?;
            info!(%session_key, %remote, "session registered");
            Ok(registration)
        }
        Err(e) => {
            let msg = if line.starts_with("AUTH ") {
                format!("AUTH_ERR {e}\n")
            } else {
                format!("SESSION_ERR {e}\n")
            };
            send_auth_error(send, msg.as_bytes()).await;
            anyhow::bail!("{e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    mod udp_pool_tests {
        include!("udp_pool_tests.rs");
    }

    use dodo_core::ipv4_udp::{UdpV4Packet, build_udp_v4, parse_udp_v4};
    use dodo_core::quic_tls::{ALPN_DODO_0, generate_dev_cert, server_config};
    use dodo_core::tunnel_frame::{FRAME_TYPE_IP, decode, encode};
    use quinn::{ClientConfig, Endpoint, ServerConfig as QuinnServerConfig};
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{
        ClientConfig as RustlsClientConfig, DigitallySignedStruct, Error as TlsError,
        SignatureScheme,
    };
    use tokio::net::UdpSocket;

    #[derive(Debug)]
    struct SkipServerVerification;

    impl ServerCertVerifier for SkipServerVerification {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, TlsError> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    fn insecure_client_config() -> Arc<RustlsClientConfig> {
        let mut cfg = RustlsClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![ALPN_DODO_0.to_vec()];
        Arc::new(cfg)
    }

    async fn start_test_server(mode: DatapathMode) -> (Endpoint, SocketAddr) {
        start_protocol_server(mode, true).await
    }
    async fn start_protocol_server(mode: DatapathMode, legacy: bool) -> (Endpoint, SocketAddr) {
        let dev = generate_dev_cert("localhost").expect("dev cert");
        let mut tls = (*server_config(dev).expect("tls")).clone();
        tls.alpn_protocols = dodo_core::quic_tls::server_alpns(legacy);
        let tls = Arc::new(tls);
        let runtime = crate::capacity::ServerRuntime::new(
            dodo_core::capacity::ServerCapacity::default().resolve(
                &dodo_core::capacity::Resources {
                    memory_bytes: 8 * 1024 * 1024 * 1024,
                    fd_soft: 4096,
                    fd_open: 32,
                },
            ),
        );
        let mut transport = quinn::TransportConfig::default();
        dodo_core::quic_limits::apply_transport_limits(
            &mut transport,
            runtime.limits.capabilities.max_bidi_streams,
            runtime.limits.stream_window_bytes,
            runtime.limits.connection_window_bytes,
        );
        let mut server_cfg = QuinnServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).expect("quic server"),
        ));
        server_cfg.transport_config(Arc::new(transport));

        let endpoint = Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).expect("bind");
        let addr = endpoint.local_addr().unwrap();
        let ep = endpoint.clone();
        tokio::spawn(async move {
            while let Some(incoming) = ep.accept().await {
                let runtime = runtime.clone();
                tokio::spawn(async move {
                    let _ = handle_conn(incoming, mode, None, None, runtime).await;
                });
            }
        });
        (endpoint, addr)
    }

    async fn connect_client(addr: SocketAddr) -> Connection {
        let client_ep = Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
        let quic_cfg =
            quinn::crypto::rustls::QuicClientConfig::try_from(insecure_client_config()).unwrap();
        client_ep
            .connect_with(ClientConfig::new(Arc::new(quic_cfg)), addr, "localhost")
            .unwrap()
            .await
            .expect("handshake")
            .into()
    }

    #[derive(Clone, Copy)]
    enum Proto {
        Quic,
        H2,
        H3,
    }
    async fn test_session(proto: Proto, mode: DatapathMode, addr: SocketAddr) -> Connection {
        match proto {
            Proto::Quic => connect_client(addr).await,
            Proto::H2 => h2_test_session(mode).await,
            Proto::H3 => {
                let ep = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
                let mut tls = (*insecure_client_config()).clone();
                tls.alpn_protocols = vec![b"h3".to_vec()];
                let cfg = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
                let c = ep
                    .connect_with(ClientConfig::new(Arc::new(cfg)), addr, "localhost")
                    .unwrap()
                    .await
                    .unwrap();
                dodo_transport::connect_h3(c, "localhost".into())
                    .await
                    .unwrap()
            }
        }
    }

    #[tokio::test]
    async fn server_accepts_h3_and_dodo0_on_same_port() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (_ep, addr) = start_test_server(DatapathMode::Echo).await;
        for proto in [Proto::H3, Proto::Quic] {
            let c = test_session(proto, DatapathMode::Echo, addr).await;
            ping(&c, "dual-protocol").await;
            if c.protocol() == "h3" {
                // The loopback dev server accepts IP streams after PING only.
                let error = c.open_stream(StreamKind::CloudRules).await.unwrap_err();
                assert!(error.to_string().contains("403"), "{error}");
            }
            c.close(0u32.into(), b"done");
        }
    }

    #[tokio::test]
    async fn legacy_client_offering_both_alpns_can_use_its_original_wire_protocol() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (_server, addr) = start_test_server(DatapathMode::Echo).await;
        let endpoint = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let mut tls = (*insecure_client_config()).clone();
        tls.alpn_protocols = vec![b"h3".to_vec(), ALPN_DODO_0.to_vec()];
        let tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let quic = endpoint
            .connect_with(ClientConfig::new(Arc::new(tls)), addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        let hello = quic
            .handshake_data()
            .unwrap()
            .downcast::<quinn::crypto::rustls::HandshakeData>()
            .unwrap();
        assert_eq!(hello.protocol.as_deref(), Some(ALPN_DODO_0));
        let conn = Connection::from(quic);
        ping(&conn, "legacy-upgrade").await;
    }
    #[tokio::test]
    async fn legacy_disabled_rejects_dodo0() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (_ep, addr) = start_protocol_server(DatapathMode::Echo, false).await;
        let ep = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let cfg =
            quinn::crypto::rustls::QuicClientConfig::try_from(insecure_client_config()).unwrap();
        let error = ep
            .connect_with(ClientConfig::new(Arc::new(cfg)), addr, "localhost")
            .unwrap()
            .await
            .unwrap_err();
        assert!(
            matches!(&error, quinn::ConnectionError::ConnectionClosed(e) if u64::from(e.error_code) == 0x178),
            "{error:?}"
        );
        let c = test_session(Proto::H3, DatapathMode::Echo, addr).await;
        ping(&c, "h3-only").await;
    }
    #[tokio::test]
    async fn h3_supports_1008_live_tunnels_and_control_reserve() {
        live_tunnels(Proto::H3).await;
    }
    #[tokio::test]
    #[ignore = "capacity acceptance opens >2000 TCP sockets; run with nofile >=4096"]
    async fn h3_tcp_egress_at_1008_live_streams() {
        tcp_egress_capacity(Proto::H3).await;
    }

    async fn h2_test_session(mode: DatapathMode) -> Connection {
        h2_test_session_with_runtime(mode).await.0
    }
    async fn h2_test_session_with_runtime(
        mode: DatapathMode,
    ) -> (Connection, Arc<crate::capacity::ServerRuntime>) {
        let runtime = h2_test_runtime(8);
        let client = pooled_h2_session(mode, runtime.clone(), None).await;
        (client, runtime)
    }

    fn h2_test_runtime(clients: usize) -> Arc<crate::capacity::ServerRuntime> {
        let limits = dodo_core::capacity::ServerCapacity::default().resolve(
            &dodo_core::capacity::Resources {
                memory_bytes: 8 * 1024 * 1024 * 1024,
                fd_soft: 8192,
                fd_open: 32,
            },
        );
        crate::capacity::ServerRuntime::with_clients(limits, clients)
    }

    async fn pooled_h2_session(
        mode: DatapathMode,
        runtime: Arc<crate::capacity::ServerRuntime>,
        registry: Option<SessionRegistry>,
    ) -> Connection {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let spec = dodo_core::TlsSpec::default();
        let (client, server) = tokio::join!(
            dodo_transport::dial_h2(
                addr,
                "localhost",
                dodo_transport::client_tls(&spec).unwrap(),
                dodo_transport::Limits::default()
            ),
            async {
                dodo_transport::accept_h2(
                    listener.accept().await.unwrap().0,
                    dodo_transport::server_tls(&spec).unwrap(),
                    dodo_transport::Limits::default(),
                )
                .await
            }
        );
        let gate = registry
            .as_ref()
            .map(|_| SharedAuth::new(AuthGate::allow_any()));
        let server = server.unwrap();
        for permit in runtime
            .try_transport(dodo_core::profile::TransportMode::TlsTcp)
            .unwrap()
        {
            server.retain_resource_permit(permit).unwrap();
        }
        tokio::spawn(async move { handle_session(server, mode, registry, gate, runtime).await });
        client.unwrap()
    }

    #[tokio::test]
    async fn connect_splices_after_target_admission_and_preserves_half_close() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        tokio::time::timeout(Duration::from_secs(10), async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (_endpoint, addr) = start_test_server(DatapathMode::Udp).await;
            for proto in [Proto::H2, Proto::H3] {
                let c = test_session(proto, DatapathMode::Udp, addr).await;
                ping(&c, "connect-splice").await;
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let std::net::SocketAddr::V4(dst) = listener.local_addr().unwrap() else {
                    unreachable!()
                };
                let (mut send, mut recv) = c.open_stream(StreamKind::Connect(dst)).await.unwrap();
                let (mut target, _) = listener.accept().await.unwrap();
                send.write_all(b"request").await.unwrap();
                send.finish().unwrap();
                let mut data = Vec::new();
                target.read_to_end(&mut data).await.unwrap();
                assert_eq!(data, b"request");
                target.write_all(b"response after EOF").await.unwrap();
                target.shutdown().await.unwrap();
                assert_eq!(recv.read_to_end(100).await.unwrap(), b"response after EOF");
                drop(listener);
                let error = c.open_stream(StreamKind::Connect(dst)).await.unwrap_err();
                let error = error
                    .downcast_ref::<dodo_transport::ConnectError>()
                    .unwrap();
                assert_eq!(error.status, 502);
                assert_eq!(error.reason.as_deref(), Some("refused"));
                c.close(0u32.into(), b"done");
            }
        })
        .await
        .unwrap();
    }

    async fn pool_request(conn: &Connection, kind: StreamKind, line: &str) -> String {
        let (mut send, mut recv) = conn.open_stream(kind).await.unwrap();
        send.write_all(line.as_bytes()).await.unwrap();
        send.finish().unwrap();
        String::from_utf8(recv.read_to_end(4096).await.unwrap()).unwrap()
    }

    #[tokio::test]
    async fn eight_owners_fit_while_all_sixteen_extra_members_drain() {
        use dodo_core::capacity::{Resources, ServerCapacity};
        use tokio::io::AsyncReadExt;
        tokio::time::timeout(Duration::from_secs(20), async {
            let limits = ServerCapacity::default().resolve_for_clients(
                &Resources {
                    memory_bytes: 1080400 * 1024,
                    fd_soft: 65536,
                    fd_open: 164,
                },
                8,
            );
            let runtime = ServerRuntime::with_clients(limits, 8);
            let registry = SessionRegistry::new(8);
            let dial =
                || pooled_h2_session(DatapathMode::Udp, runtime.clone(), Some(registry.clone()));
            let attach = async |ticket: &str| {
                let c = dial().await;
                assert_eq!(
                    pool_request(&c, StreamKind::Ping, &format!("ATTACH {ticket}\n")).await,
                    "ATTACHED\n"
                );
                c
            };
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let SocketAddr::V4(dst) = listener.local_addr().unwrap() else {
                unreachable!()
            };
            let mut owners = Vec::new();
            let mut members = Vec::new();
            let mut active = Vec::new();
            for n in 1..=8 {
                let owner = dial().await;
                let pong = pool_request(&owner, StreamKind::Ping, "PING elastic\n").await;
                assert!(pong.contains(dodo_transport::POOL_FAIR_FEATURE));
                assert_eq!(
                    pool_request(&owner, StreamKind::Auth, &format!("SESSION seat-{n}\n")).await,
                    "SESSION_OK\n"
                );
                let tickets = pool_request(&owner, StreamKind::Pool, "CREATE 4\n").await;
                for ticket in tickets.strip_prefix("POOL ").unwrap().split_whitespace() {
                    members.push(attach(ticket).await);
                }
                owners.push(owner);
                if n <= 4 {
                    for current in 4..8 {
                        let offer = pool_request(
                            &owners[n - 1],
                            StreamKind::Pool,
                            &format!("SHARE {current}\n"),
                        )
                        .await;
                        let c = attach(offer.trim().strip_prefix("SHARE 8 ").unwrap()).await;
                        let (tx, rx) = c.open_stream(StreamKind::Connect(dst)).await.unwrap();
                        let (target, _) = listener.accept().await.unwrap();
                        active.push((c, tx, rx, target));
                    }
                } else {
                    let target = 32 / n;
                    for owner in &owners[..4] {
                        assert_eq!(
                            pool_request(owner, StreamKind::Pool, "SHARE 8\n").await,
                            format!("SHARE {target}\n")
                        );
                    }
                }
                assert_eq!(registry.len(), n);
            }
            assert_eq!(members.len(), 32);
            assert_eq!(active.len(), 16);
            assert_eq!(runtime.transport_connections.available_permits(), 2);
            let ninth = dial().await;
            ping(&ninth, "ninth").await;
            let response = pool_request(&ninth, StreamKind::Auth, "SESSION ninth\n").await;
            assert!(response.contains("session limit reached"), "{response}");
            assert_eq!(registry.len(), 8);
            for (_, tx, _, target) in &mut active {
                tx.write_all(b"live").await.unwrap();
                let mut data = [0; 4];
                target.read_exact(&mut data).await.unwrap();
                assert_eq!(&data, b"live");
            }
            for (c, _, _, _) in active {
                c.close(0u32.into(), b"drained");
            }
            for i in 5..=8 {
                registry.kick(&format!("seat-{i}")).unwrap();
            }
            while runtime.tunnel_streams.available_permits()
                != runtime.limits.max_tunnel_streams as usize
            {
                tokio::task::yield_now().await;
            }
            let offer = pool_request(&owners[0], StreamKind::Pool, "SHARE 4\n").await;
            assert!(offer.starts_with("SHARE 8 "), "{offer}");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn connect_share_tracks_authenticated_owners_and_preserves_existing_streams() {
        use tokio::io::AsyncReadExt;
        async fn rejected(conn: &Connection, kind: StreamKind) {
            let err = conn.open_stream(kind).await.unwrap_err();
            let err = err.downcast_ref::<dodo_transport::ConnectError>().unwrap();
            assert_eq!(err.status, 503);
            assert_eq!(err.reason.as_deref(), Some("capacity"));
        }

        tokio::time::timeout(Duration::from_secs(10), async {
            let mut runtime = h2_test_runtime(8);
            let rt = Arc::get_mut(&mut runtime).unwrap();
            rt.limits.max_tcp_connections = 10;
            rt.tcp_connections = Arc::new(tokio::sync::Semaphore::new(10));
            let registry = SessionRegistry::new(8);
            let dial =
                || pooled_h2_session(DatapathMode::Udp, runtime.clone(), Some(registry.clone()));
            let login = async |i| {
                let c = dial().await;
                ping(&c, "fair").await;
                let line = format!("SESSION fair-{i}\n");
                assert_eq!(
                    pool_request(&c, StreamKind::Auth, &line).await,
                    "SESSION_OK\n"
                );
                c
            };
            let mut owners = Vec::new();
            for i in 0..4 {
                owners.push(login(i).await);
            }
            let tickets = pool_request(&owners[0], StreamKind::Pool, "CREATE 2\n").await;
            let mut members = Vec::new();
            for ticket in tickets
                .trim()
                .strip_prefix("POOL ")
                .unwrap()
                .split_whitespace()
            {
                let c = dial().await;
                let line = format!("ATTACH {ticket}\n");
                assert_eq!(
                    pool_request(&c, StreamKind::Ping, &line).await,
                    "ATTACHED\n"
                );
                members.push(c);
            }
            assert_eq!(registry.len(), 4);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let SocketAddr::V4(dst) = listener.local_addr().unwrap() else {
                unreachable!()
            };
            let ip = StreamKind::Connect(dst);
            let host = StreamKind::ConnectHost(
                dodo_transport::ConnectHost::new("127.0.0.1", dst.port()).unwrap(),
            );

            // Four owners may borrow capacity. All three streams count against
            // one owner, even when opened on different physical connections.
            let (mut tx, _rx) = members[0].open_stream(ip.clone()).await.unwrap();
            let (mut target, _) = listener.accept().await.unwrap();
            let _second = members[1].open_stream(host.clone()).await.unwrap();
            let _third = members[0].open_stream(ip.clone()).await.unwrap();
            owners.push(login(4).await);
            rejected(&members[1], ip.clone()).await;
            rejected(&owners[0], host.clone()).await;
            let _other = owners[1].open_stream(ip.clone()).await.unwrap();
            for i in 5..8 {
                owners.push(login(i).await);
            }
            assert_eq!(registry.len(), 8);
            rejected(&owners[1], host.clone()).await;
            tx.write_all(b"live").await.unwrap();
            let mut buf = [0; 4];
            target.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"live");

            for i in 4..8 {
                registry.kick(&format!("fair-{i}")).unwrap();
            }
            let _resumed = members[1].open_stream(host).await.unwrap();
        })
        .await
        .unwrap();
    }

    #[test]
    fn connect_share_accounts_for_borrowed_slots_until_drop() {
        let count = Arc::new(AtomicUsize::new(0));
        let mut held = Vec::new();
        for (online, limit) in [(4, 1214), (5, 242), (6, 202), (7, 173), (8, 151)] {
            held.truncate(limit);
            while let Some(permit) = ConnectPermit::try_acquire(&count, 1214, Some(4), online) {
                held.push(permit);
            }
            assert_eq!(held.len(), limit);
            held.pop();
            assert!(ConnectPermit::try_acquire(&count, 1214, Some(4), online).is_some());
        }
        drop(held);
        assert_eq!(count.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn connect_budgets_reset_and_release() {
        use tokio::io::AsyncReadExt;
        tokio::time::timeout(Duration::from_secs(10), async {
            let (c, runtime) = h2_test_session_with_runtime(DatapathMode::Udp).await;
            ping(&c, "connect-budget").await;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let std::net::SocketAddr::V4(dst) = listener.local_addr().unwrap() else {
                unreachable!()
            };
            for budget in [
                &runtime.tcp_connections,
                &runtime.outbound_sockets,
                &runtime.outbound_memory,
            ] {
                let count = budget.available_permits();
                let held = budget
                    .clone()
                    .acquire_many_owned(count as u32)
                    .await
                    .unwrap();
                let error = c.open_stream(StreamKind::Connect(dst)).await.unwrap_err();
                assert_eq!(
                    error
                        .downcast_ref::<dodo_transport::ConnectError>()
                        .unwrap()
                        .status,
                    503
                );
                assert!(
                    tokio::time::timeout(Duration::from_millis(20), listener.accept())
                        .await
                        .is_err()
                );
                drop(held);
                assert_eq!(budget.available_permits(), count);
            }
            let tcp_before = runtime.tcp_connections.available_permits();
            let socket_before = runtime.outbound_sockets.available_permits();
            let memory_before = runtime.tunnel_streams.available_permits();
            let weighted_before = runtime.outbound_memory.available_permits();
            let (mut send, _recv) = c.open_stream(StreamKind::Connect(dst)).await.unwrap();
            let (mut target, _) = listener.accept().await.unwrap();
            assert_eq!(runtime.tcp_connections.available_permits(), tcp_before - 1);
            assert_eq!(
                runtime.outbound_memory.available_permits(),
                weighted_before - (dodo_core::capacity::CONNECT_FLOW_BYTES / 1024) as usize
            );
            assert_eq!(runtime.tunnel_streams.available_permits(), memory_before);
            assert_eq!(
                runtime.outbound_sockets.available_permits(),
                socket_before - 1
            );
            send.reset(0u32.into()).unwrap();
            let error = target.read(&mut [0; 1]).await.unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
            while runtime.tcp_connections.available_permits() != tcp_before {
                tokio::task::yield_now().await;
            }
            assert_eq!(runtime.outbound_sockets.available_permits(), socket_before);
            assert_eq!(runtime.tunnel_streams.available_permits(), memory_before);
            assert_eq!(runtime.outbound_memory.available_permits(), weighted_before);
            c.close(0u32.into(), b"done");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires isolated container blackhole at DODO_TEST_BLACKHOLE"]
    async fn connect_timeout_3s_returns_502_and_releases_permits() {
        let dst = std::env::var("DODO_TEST_BLACKHOLE")
            .expect("controlled blackhole destination")
            .parse()
            .unwrap();
        let (client, runtime) = h2_test_session_with_runtime(DatapathMode::Udp).await;
        ping(&client, "blackhole").await;
        let before = (
            runtime.tcp_connections.available_permits(),
            runtime.outbound_sockets.available_permits(),
            runtime.tunnel_streams.available_permits(),
        );
        let start = std::time::Instant::now();
        let error = tokio::time::timeout(
            Duration::from_secs(5),
            client.open_stream(StreamKind::Connect(dst)),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(start.elapsed() >= Duration::from_millis(2900));
        assert!(start.elapsed() < Duration::from_secs(4));
        let error = error
            .downcast_ref::<dodo_transport::ConnectError>()
            .unwrap();
        assert_eq!(error.status, 502);
        assert_eq!(error.reason.as_deref(), Some("timeout"));
        assert_eq!(
            (
                runtime.tcp_connections.available_permits(),
                runtime.outbound_sockets.available_permits(),
                runtime.tunnel_streams.available_permits()
            ),
            before
        );
        client.close(0u32.into(), b"done");
    }

    #[tokio::test]
    #[ignore = "capacity acceptance opens >2000 TCP sockets; run with nofile >=4096"]
    async fn connect_egress_at_1008_live_streams() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        tokio::time::timeout(Duration::from_secs(60), async {
            let (_endpoint, addr) = start_test_server(DatapathMode::Udp).await;
            for proto in [Proto::H2, Proto::H3] {
                let c = test_session(proto, DatapathMode::Udp, addr).await;
                ping(&c, "connect-1008").await;
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let std::net::SocketAddr::V4(dst) = listener.local_addr().unwrap() else {
                    unreachable!()
                };
                let targets = tokio::spawn(async move {
                    let mut tasks = tokio::task::JoinSet::new();
                    for _ in 0..1008 {
                        let (mut socket, _) = listener.accept().await.unwrap();
                        tasks.spawn(async move {
                            let mut data = [0; 1];
                            socket.read_exact(&mut data).await.unwrap();
                            socket.write_all(&data).await.unwrap();
                            assert_eq!(socket.read(&mut data).await.unwrap(), 0);
                            socket.shutdown().await.unwrap();
                        });
                    }
                    while let Some(done) = tasks.join_next().await {
                        done.unwrap();
                    }
                });
                let mut streams = Vec::new();
                for i in 0..1008 {
                    let (mut send, mut recv) =
                        c.open_stream(StreamKind::Connect(dst)).await.unwrap();
                    send.write_all(&[i as u8]).await.unwrap();
                    let mut reply = [0; 1];
                    recv.read_exact(&mut reply).await.unwrap();
                    assert_eq!(reply, [i as u8]);
                    streams.push((send, recv));
                }
                assert_eq!(streams.len(), 1008);
                for (mut send, mut recv) in streams {
                    send.finish().unwrap();
                    assert_eq!(recv.read(&mut [0; 1]).await.unwrap(), None);
                }
                targets.await.unwrap();
                c.close(0u32.into(), b"done");
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn old_registration_drop_cannot_remove_replacement() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (_endpoint, addr) = start_test_server(DatapathMode::Echo).await;
        let registry = SessionRegistry::new(1);
        let old = connect_client(addr).await;
        registry
            .register("same".into(), "old".into(), old.clone())
            .unwrap();
        let old = Registration {
            registry: registry.clone(),
            key: "same".into(),
            connection: old,
        };
        let new = connect_client(addr).await;
        registry
            .register("same".into(), "new".into(), new.clone())
            .unwrap();
        let new = Registration {
            registry: registry.clone(),
            key: "same".into(),
            connection: new,
        };
        drop(old);
        assert_eq!(registry.len(), 1);
        assert_eq!(registry.list()[0].remote, "new");
        drop(new);
        assert_eq!(registry.len(), 0);
    }

    async fn ping(conn: &Connection, token: &str) {
        let (mut send, mut recv) = conn.open_stream(StreamKind::Ping).await.unwrap();
        send.write_all(format!("PING {token}\n").as_bytes())
            .await
            .unwrap();
        send.finish().unwrap();
        let pong = recv.read_to_end(64 * 1024).await.unwrap();
        assert!(String::from_utf8_lossy(&pong).contains(token));
    }

    #[tokio::test]
    #[ignore = "capacity acceptance opens >2000 TCP sockets; run with nofile >=4096"]
    async fn tcp_egress_at_1008_live_streams() {
        tcp_egress_capacity(Proto::Quic).await;
    }

    #[tokio::test]
    #[ignore = "capacity acceptance opens >2000 TCP sockets; run with nofile >=4096"]
    async fn h2_tcp_egress_at_1008_live_streams() {
        tcp_egress_capacity(Proto::H2).await;
    }

    async fn tcp_egress_capacity(proto: Proto) {
        use dodo_core::ipv4_tcp::{
            TCP_ACK, TCP_PSH, TCP_SYN, TcpV4Packet, build_tcp_v4, parse_tcp_v4,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        async fn packet(recv: &mut RecvStream) -> TcpV4Packet {
            let mut header = [0; 4];
            recv.read_exact(&mut header).await.unwrap();
            let len = u32::from_be_bytes(header) as usize;
            assert!((1..=65537).contains(&len));
            let mut frame = vec![0; len];
            recv.read_exact(&mut frame).await.unwrap();
            assert_eq!(frame[0], FRAME_TYPE_IP);
            parse_tcp_v4(&frame[1..]).unwrap()
        }
        assert!(dodo_core::capacity::Resources::detect().fd_soft >= 4096);
        tokio::time::timeout(std::time::Duration::from_secs(60), async {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let echo = tokio::spawn(async move {
                let mut workers = tokio::task::JoinSet::new();
                loop {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    workers.spawn(async move {
                        let mut buf = [0; 1024];
                        while let Ok(n) = socket.read(&mut buf).await {
                            if n == 0 || socket.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });
            let (_server, addr) = start_test_server(DatapathMode::Udp).await;
            let conn = test_session(proto, DatapathMode::Udp, addr).await;
            ping(&conn, "tcp-capacity").await;
            let mut live = Vec::new();
            for i in 0..1008 {
                let syn = TcpV4Packet {
                    src: Ipv4Addr::new(10, 8, 0, 2),
                    dst: Ipv4Addr::LOCALHOST,
                    src_port: 40000 + i,
                    dst_port: port,
                    seq: 100,
                    ack: 0,
                    flags: TCP_SYN,
                    window: 65535,
                    payload: vec![],
                };
                let (mut send, mut recv) = conn.open_bi().await.unwrap();
                send.write_all(&encode(FRAME_TYPE_IP, &build_tcp_v4(&syn).unwrap()).unwrap())
                    .await
                    .unwrap();
                let reply = packet(&mut recv).await;
                assert_eq!(reply.flags, TCP_SYN | TCP_ACK);
                // Complete each handshake before retaining 1008 live sockets.
                // Delaying ACK until the entire batch opens invites legitimate
                // SYN-ACK retransmissions, especially with HTTP request setup.
                let mut ack = syn.clone();
                ack.seq = syn.seq.wrapping_add(1);
                ack.ack = reply.seq.wrapping_add(1);
                ack.flags = TCP_ACK;
                send.write_all(&encode(FRAME_TYPE_IP, &build_tcp_v4(&ack).unwrap()).unwrap())
                    .await
                    .unwrap();
                live.push((send, recv, syn, reply.seq));
            }
            // All real outbound sockets remain open before any application payload.
            for (mut send, mut recv, mut request, server_seq) in live {
                request.seq += 1;
                request.ack = server_seq.wrapping_add(1);
                request.flags = TCP_ACK | TCP_PSH;
                request.payload = b"1008-live-tcp".to_vec();
                send.write_all(&encode(FRAME_TYPE_IP, &build_tcp_v4(&request).unwrap()).unwrap())
                    .await
                    .unwrap();
                loop {
                    let reply = packet(&mut recv).await;
                    if !reply.payload.is_empty() {
                        assert_eq!(reply.payload, request.payload);
                        break;
                    }
                    if reply.flags == TCP_SYN | TCP_ACK {
                        assert_eq!(reply.seq, server_seq);
                        assert_eq!(reply.ack, request.seq);
                    } else {
                        assert_eq!(reply.flags, TCP_ACK);
                    }
                }
                send.finish().unwrap();
            }
            conn.close(0u32.into(), b"done");
            echo.abort();
            let _ = echo.await;
        })
        .await
        .expect("1008 TCP egress connections must all echo successfully");
    }

    #[tokio::test]
    async fn advertised_capacity_supports_1008_live_tunnels_and_control_reserve() {
        live_tunnels(Proto::Quic).await;
    }

    #[tokio::test]
    async fn h2_supports_1008_live_tunnels_and_control_reserve() {
        live_tunnels(Proto::H2).await;
    }

    async fn live_tunnels(proto: Proto) {
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let (_server_ep, addr) = start_test_server(DatapathMode::Echo).await;
            let conn = test_session(proto, DatapathMode::Echo, addr).await;
            let (mut send, mut recv) = conn.open_stream(StreamKind::Ping).await.unwrap();
            send.write_all(b"PING capacity-test\n").await.unwrap();
            send.finish().unwrap();
            let pong = recv.read_to_end(4096).await.unwrap();
            let caps = dodo_core::capacity::ServerCapabilities::from_pong(
                std::str::from_utf8(&pong).unwrap(),
                "capacity-test",
            )
            .unwrap()
            .unwrap();
            assert_eq!(caps.max_bidi_streams, 1024);
            if conn.protocol() != "dodo/0" {
                assert!(
                    caps.features
                        .iter()
                        .any(|f| f == dodo_transport::PATH_PROBE_FEATURE)
                );
                let (mut request, mut response) = conn.open_stream(StreamKind::Ping).await.unwrap();
                let _ = request.finish();
                assert!(response.read_to_end(1).await.unwrap().is_empty());
            }
            assert_eq!(caps.max_proxy_flows, 1008);
            let frame = encode(FRAME_TYPE_IP, b"capacity-echo").unwrap();
            let mut live = Vec::new();
            for _ in 0..1008 {
                let (mut send, mut recv) = conn.open_bi().await.unwrap();
                send.write_all(&frame).await.unwrap();
                let mut reply = vec![0; frame.len()];
                recv.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply, frame);
                live.push((send, recv));
            }
            // The main tunnel/control reserve is still usable with 1008 flows open.
            let (mut extra_send, mut extra_recv) = conn.open_bi().await.unwrap();
            extra_send.write_all(&frame).await.unwrap();
            let mut reply = vec![0; frame.len()];
            extra_recv.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, frame);
            for (mut send, mut recv) in live {
                send.write_all(&frame).await.unwrap();
                recv.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply, frame);
                send.finish().unwrap();
            }
            conn.close(0u32.into(), b"done");
        })
        .await
        .expect("1008 live tunnel round trips timed out");
    }

    #[tokio::test]
    async fn ping_then_tunnel_echo() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let (_server_ep, addr) = start_test_server(DatapathMode::Echo).await;
        let conn = connect_client(addr).await;

        ping(&conn, "test-token").await;

        let body = b"\x45\x00echo-me";
        let frame = encode(FRAME_TYPE_IP, body).unwrap();
        let (mut tsend, mut trecv) = conn.open_bi().await.unwrap();
        tsend.write_all(&frame[..3]).await.unwrap();
        tsend.write_all(&frame[3..]).await.unwrap();
        tsend.finish().unwrap();
        let echoed = trecv.read_to_end(64 * 1024).await.unwrap();
        assert_eq!(echoed, frame);

        conn.close(0u32.into(), b"done");
        let _ = conn.closed().await;
    }

    #[tokio::test]
    async fn ping_then_tunnel_udp_forward() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let echo = UdpSocket::bind("127.0.0.1:0").await.expect("bind echo");
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                match echo.recv_from(&mut buf).await {
                    Ok((n, peer)) => {
                        let _ = echo.send_to(&buf[..n], peer).await;
                    }
                    Err(_) => break,
                }
            }
        });

        let (_server_ep, addr) = start_test_server(DatapathMode::Udp).await;
        let conn = connect_client(addr).await;
        ping(&conn, "udp-token").await;

        let req = UdpV4Packet {
            src: Ipv4Addr::new(10, 8, 0, 2),
            dst: Ipv4Addr::new(127, 0, 0, 1),
            src_port: 41_000,
            dst_port: echo_addr.port(),
            payload: b"hello-udp".to_vec(),
        };
        let ip_body = build_udp_v4(&req).unwrap();
        let frame = encode(FRAME_TYPE_IP, &ip_body).unwrap();
        let (mut tsend, mut trecv) = conn.open_bi().await.unwrap();
        tsend.write_all(&frame).await.unwrap();
        tsend.finish().unwrap();

        let reply_buf = trecv.read_to_end(64 * 1024).await.unwrap();
        let (ty, body, consumed) = decode(&reply_buf).expect("decode reply frame");
        assert_eq!(ty, FRAME_TYPE_IP);
        assert_eq!(consumed, reply_buf.len());
        let parsed = parse_udp_v4(body).expect("parse reply IP");
        assert_eq!(parsed.src, req.dst);
        assert_eq!(parsed.dst, req.src);
        assert_eq!(parsed.src_port, req.dst_port);
        assert_eq!(parsed.dst_port, req.src_port);
        assert_eq!(parsed.payload, b"hello-udp");

        conn.close(0u32.into(), b"done");
        let _ = conn.closed().await;
    }

    #[tokio::test]
    async fn control_accept_times_out_and_closes() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dev = generate_dev_cert("localhost").expect("dev cert");
        let tls = server_config(dev).expect("tls");
        let server_cfg = QuinnServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).expect("quic server"),
        ));
        let endpoint = Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).expect("bind");
        let addr = endpoint.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let incoming = endpoint.accept().await.expect("incoming");
            let conn: Connection = incoming.await.expect("handshake").into();
            let started = std::time::Instant::now();
            let err =
                super::accept_control_bi_for(std::time::Duration::from_millis(80), &conn, "ping")
                    .await
                    .expect_err("half-open must time out");
            assert!(
                started.elapsed() < std::time::Duration::from_secs(2),
                "timeout must not wait for idle"
            );
            let msg = format!("{err:#}");
            assert!(msg.contains("timed out"), "{msg}");
            let _ = conn.closed().await;
        });
        let conn = connect_client(addr).await;
        server.await.expect("server task");
        let _ = conn.closed().await;
    }

    #[tokio::test]
    async fn auth_password_preserves_spaces_and_constant_time_token_and_rate_limiter() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let runtime = h2_test_runtime(4);
        let password_with_spaces = " lead and trail ";
        let hash = dodo_core::hash_password(password_with_spaces).unwrap();
        let gate = SharedAuth::new(AuthGate::from_profile(&dodo_core::ServerAuthSpec {
            require_session: true,
            users_file: None,
            users: vec![dodo_core::AuthUser {
                name: "alice".into(),
                password_hash: hash,
                enabled: true,
            }],
            tokens: vec!["raw-secret-bearer-token".into()],
        }));
        let registry = SessionRegistry::new(4);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let spec = dodo_core::TlsSpec::default();
        let srv_spec = spec.clone();
        let reg_srv = registry.clone();
        let gate_srv = gate.clone();
        let rt_srv = runtime.clone();
        let accept_task = tokio::spawn(async move {
            for _ in 0..12 {
                let (tcp, _) = listener.accept().await.unwrap();
                let conn = dodo_transport::accept_h2(
                    tcp,
                    dodo_transport::server_tls(&srv_spec).unwrap(),
                    dodo_transport::Limits::default(),
                )
                .await
                .unwrap();
                let reg = reg_srv.clone();
                let gate = gate_srv.clone();
                let rt = rt_srv.clone();
                tokio::spawn(async move {
                    let _ =
                        handle_session(conn, DatapathMode::Echo, Some(reg), Some(gate), rt).await;
                });
            }
        });

        let dial_and_auth = |auth_line: String| {
            let client_tls = dodo_transport::client_tls(&spec).unwrap();
            async move {
                let c = dodo_transport::dial_h2(
                    addr,
                    "localhost",
                    client_tls,
                    dodo_transport::Limits::default(),
                )
                .await
                .unwrap();
                let (mut ps, mut pr) = c.open_stream(StreamKind::Ping).await.unwrap();
                ps.write_all(b"PING auth-test\n").await.unwrap();
                ps.finish().unwrap();
                let _ = pr.read_to_end(2048).await.unwrap();
                let (mut s, mut r) = c.open_stream(StreamKind::Auth).await.unwrap();
                s.write_all(auth_line.as_bytes()).await.unwrap();
                s.finish().unwrap();
                let reply = String::from_utf8(r.read_to_end(2048).await.unwrap()).unwrap();
                (c, reply)
            }
        };

        // 1) Password with leading and trailing spaces succeeds without .trim() corruption.
        let (c_ok, reply) = dial_and_auth(format!("AUTH alice {password_with_spaces}\n")).await;
        assert_eq!(reply, "AUTH_OK\n");
        c_ok.close(0u32.into(), b"done");

        // 2) Valid bearer token is hashed in SessionRegistry::list, and kick accepts both hash & raw.
        let (c_tok, reply) = dial_and_auth("SESSION raw-secret-bearer-token\n".into()).await;
        assert_eq!(reply, "SESSION_OK\n");
        let list = registry.list();
        assert_eq!(list.len(), 1);
        assert!(list[0].token.starts_with("tok:"), "{list:?}");
        assert!(!list[0].token.contains("raw-secret-bearer-token"));
        let kicked = registry.kick("raw-secret-bearer-token").unwrap();
        assert_eq!(kicked.token, list[0].token);
        assert_eq!(registry.len(), 0);
        drop(c_tok);

        let (c_tok2, reply2) = dial_and_auth("SESSION raw-secret-bearer-token\n".into()).await;
        assert_eq!(reply2, "SESSION_OK\n");
        let list2 = registry.list();
        assert_eq!(list2.len(), 1);
        let kicked2 = registry.kick(&list2[0].token).unwrap();
        assert_eq!(kicked2.token, list2[0].token);
        assert_eq!(registry.len(), 0);
        drop(c_tok2);

        // 3) 8 failed auth attempts trigger rate limiting for 60s before Argon2.
        for _ in 0..8 {
            let (_c, reply) = dial_and_auth("AUTH alice wrong\n".into()).await;
            assert_eq!(reply, "AUTH_ERR unauthorized\n");
        }
        let (_c_blocked, reply) = dial_and_auth("AUTH alice  lead and trail \n".into()).await;
        assert_eq!(reply, "AUTH_ERR rate_limited\n");

        accept_task.await.unwrap();
    }

    #[tokio::test]
    async fn preauth_timeout_closes_with_empty_reason_and_releases_preauth_permit() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dev = generate_dev_cert("localhost").expect("dev cert");
        let mut tls = (*server_config(dev).expect("tls")).clone();
        tls.alpn_protocols = dodo_core::quic_tls::server_alpns(false);
        let server_cfg = QuinnServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls)).expect("quic"),
        ));
        let endpoint = Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).expect("bind");
        let addr = endpoint.local_addr().unwrap();

        let runtime = h2_test_runtime(1);
        let preauth_sem = Arc::new(tokio::sync::Semaphore::new(1));
        let preauth_ips = crate::capacity::PreauthIpLimiter::new(1);
        let sem_srv = preauth_sem.clone();
        let ips_srv = preauth_ips.clone();
        let rt_srv = runtime.clone();
        let server = tokio::spawn(async move {
            let incoming = endpoint.accept().await.unwrap();
            let ip_guard = ips_srv.try_acquire(incoming.remote_address().ip()).unwrap();
            let permit = PreauthPermit::new(sem_srv.try_acquire_owned().unwrap(), ip_guard);
            let deadline = tokio::time::Instant::now() + Duration::from_millis(80);
            let _ = handle_conn_with_preauth(
                incoming,
                DatapathMode::Echo,
                Some(SessionRegistry::new(1)),
                Some(SharedAuth::new(AuthGate::allow_any())),
                rt_srv,
                deadline,
                Some(permit),
            )
            .await;
        });

        let ep = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let mut client_tls = (*insecure_client_config()).clone();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let client_cfg = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
        let quic = ep
            .connect_with(ClientConfig::new(Arc::new(client_cfg)), addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        let probe = quic.clone();
        let client = dodo_transport::connect_h3(quic, "localhost".into())
            .await
            .unwrap();
        let (raw_err, close) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(probe.closed(), client.closed())
        })
        .await
        .unwrap();
        assert!(
            matches!(
                raw_err,
                quinn::ConnectionError::ApplicationClosed(ref app)
                    if app.error_code.into_inner() == 0x100 && app.reason.is_empty()
            ),
            "{raw_err:?}"
        );
        assert_eq!(close.application_code, Some(0));
        assert!(
            !close.message.contains("timeout") && !close.message.contains("rejected"),
            "{close:?}"
        );
        server.await.unwrap();
        assert_eq!(preauth_sem.available_permits(), 1);
        assert!(
            preauth_ips
                .try_acquire("127.0.0.1".parse().unwrap())
                .is_some()
        );
    }

    #[tokio::test]
    async fn h3_cancelled_ip_stream_does_not_kill_active_connect_downloads() {
        use std::future::Future;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (_endpoint, addr) = start_test_server(DatapathMode::Udp).await;
        let c = test_session(Proto::H3, DatapathMode::Udp, addr).await;
        ping(&c, "dns-hedge-cancel").await;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let std::net::SocketAddr::V4(dst) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        let (mut css_send, mut css_recv) = c.open_stream(StreamKind::Connect(dst)).await.unwrap();
        let (mut origin, _) = listener.accept().await.unwrap();
        css_send
            .write_all(b"GET /static/main.css\r\n\r\n")
            .await
            .unwrap();

        // Simulate virtual_dns::lookup_a cancelling an in-flight 400ms H3
        // POST /dodo/v1/ip hedge stream right after HEADERS are queued.
        for _ in 0..8 {
            let mut opening = Box::pin(c.open_stream(StreamKind::Ip));
            std::future::poll_fn(|cx| {
                let _ = opening.as_mut().poll(cx);
                std::task::Poll::Ready(())
            })
            .await;
            drop(opening);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            c.close_reason().is_none(),
            "cancelled H3 /dodo/v1/ip stream tore down entire QUIC session: {:?}",
            c.close_reason()
        );

        let mut req = [0u8; 24];
        origin.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"GET /static/main.css\r\n\r\n");
        origin.write_all(b"body{color:#fff}").await.unwrap();
        origin.shutdown().await.unwrap();
        css_send.finish().unwrap();
        assert_eq!(css_recv.read_to_end(64).await.unwrap(), b"body{color:#fff}");
        c.close(0u32.into(), b"done");
    }

    #[tokio::test]
    async fn h3_short_lived_ip_streams_do_not_steal_capsule_datagrams() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (_endpoint, addr) = start_test_server(DatapathMode::Udp).await;
        let c = test_session(Proto::H3, DatapathMode::Udp, addr).await;
        ping(&c, "datagram-isolation").await;

        // Main tunnel stream owns HTTP/3 Datagrams and reliable capsule fallback.
        let (mut cap_send, mut cap_recv) = c.open_stream(StreamKind::IpCapsule).await.unwrap();
        // Idle secondary StreamKind::Ip stream (mirrors session_lifecycle probe_streams).
        let (_probe_send, _probe_recv) = c.open_stream(StreamKind::Ip).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let std::net::SocketAddr::V4(echo_addr) = echo.local_addr().unwrap() else {
            unreachable!()
        };
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            for _ in 0..16 {
                let (_, peer) = echo.recv_from(&mut buf).await.unwrap();
                // >1500B IP packet exceeds H3 protected-datagram IP_MTU and falls back to stream.
                echo.send_to(&vec![0x5au8; 1520], peer).await.unwrap();
            }
        });

        let mut cap_buf = bytes::BytesMut::new();
        for seq in 0..8u16 {
            let pkt = build_udp_v4(&UdpV4Packet {
                src: Ipv4Addr::new(10, 8, 0, 2),
                dst: *echo_addr.ip(),
                src_port: 45000 + seq,
                dst_port: echo_addr.port(),
                payload: b"client-hello".to_vec(),
            })
            .unwrap();
            // Busy-keep main capsule stream reader while datagrams arrive so an
            // unguarded secondary StreamKind::Ip waiter would steal read_datagram().
            let filler = dodo_core::capsule::encode_ip(&pkt, false).unwrap();
            cap_send.write_bytes(filler).await.unwrap();
            c.send_datagram_ref(&pkt).unwrap();
            // Expect BOTH the capsule-sent reply and the datagram-sent reply (2 replies) on cap_recv!
            for _ in 0..2 {
                let reply = tokio::time::timeout(Duration::from_millis(400), async {
                    loop {
                        if let Ok(Some((_, body))) = dodo_core::capsule::decode_ip(&mut cap_buf) {
                            return body.to_vec();
                        }
                        let mut chunk = [0u8; 4096];
                        tokio::select! {
                            d = c.recv_datagram() => return d.unwrap().to_vec(),
                            r = cap_recv.read(&mut chunk) => {
                                let n = r.unwrap().expect("capsule stream open");
                                cap_buf.extend_from_slice(&chunk[..n]);
                            }
                        }
                    }
                })
                .await
                .expect("oversized UDP reply was stolen and stranded on unread StreamKind::Ip");
                let parsed = parse_udp_v4(&reply).unwrap();
                assert_eq!(parsed.payload.len(), 1520);
            }
        }
        echo_task.await.unwrap();
        c.close(0u32.into(), b"done");
    }
}
