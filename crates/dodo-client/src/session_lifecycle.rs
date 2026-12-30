//! Connection lifecycle and capture ownership.
use super::*;
use dodo_core::CloudRulesWireSnapshot;
use dodo_transport::RecvStream;
use std::{future::Future, pin::Pin};

// Allow the desktop's separate Disconnect and Connect commands to reuse a
// healthy capture. Close the transport immediately. A second Disconnect,
// profile replacement or shutdown always releases the capture immediately.
const DNS_GRACE: Duration = Duration::from_secs(2);

pub(super) fn begin_disconnect(state: &SharedState, st: &mut AppState) -> bool {
    let grace = st.connected
        && st.managed_dns()
        && st.keep_capture()
        && st.dns_ifaces.is_some()
        && st.global_routes;
    st.want_connected = false;
    st.connect_revision = st.connect_revision.wrapping_add(1);
    st.connect_cancel.notify_waiters();
    st.session_was_up = false;
    if !grace {
        st.dns_transition = DnsTransition::Resetting;
        st.invalidate_dns();
        return false;
    }
    st.dns_transition = DnsTransition::Grace;
    st.clear_transport();
    let state = state.clone();
    let revision = st.connect_revision;
    tokio::spawn(async move {
        tokio::time::sleep(DNS_GRACE).await;
        finish_dns_grace(&state, Some(revision)).await;
    });
    true
}

pub(super) async fn finish_dns_grace(state: &SharedState, revision: Option<u64>) {
    let lifecycle = {
        let st = state.lock().await;
        if st.dns_transition != DnsTransition::Grace {
            return;
        }
        st.lifecycle.clone()
    };
    let _operation = lifecycle.lock().await;
    {
        let mut st = state.lock().await;
        if st.dns_transition != DnsTransition::Grace
            || st.want_connected
            || revision.is_some_and(|rev| rev != st.connect_revision)
        {
            return;
        }
        st.dns_transition = DnsTransition::Resetting;
    }
    teardown_session_locked(state).await;
}

pub(super) async fn teardown_session(state: &SharedState) {
    let lifecycle = state.lock().await.lifecycle.clone();
    let _operation = lifecycle.lock().await;
    teardown_session_locked(state).await;
}

async fn teardown_session_locked(state: &SharedState) {
    state.lock().await.dns_transition = DnsTransition::Resetting;
    release_session(state).await;
    let mut st = state.lock().await;
    st.dns_transition = DnsTransition::Normal;
    st.invalidate_dns();
}

async fn release_session(state: &SharedState) {
    #[cfg(windows)]
    let pump = state.lock().await.clear_session();
    #[cfg(unix)]
    let (helper_sock, no_helper, apply_netcfg, pump) = {
        let mut st = state.lock().await;
        let helper_sock = st.helper_sock.clone();
        let no_helper = st.no_helper;
        let apply_netcfg = st.apply_netcfg || st.global_routes;
        let pump = st.clear_session();
        (helper_sock, no_helper, apply_netcfg, pump)
    };
    // Bounded wait: a wedged pump must not block SIGTERM past replace grace.
    if let Some(h) = pump {
        if tokio::time::timeout(std::time::Duration::from_secs(2), h)
            .await
            .is_err()
        {
            warn!("tun pump join timed out during teardown");
        }
    }
    let released = state
        .lock()
        .await
        .platform
        .as_mut()
        .and_then(|p| p.released.take());
    if let Some(done) = released {
        let _ = done.await;
    }
    #[cfg(unix)]
    {
        if no_helper {
            return;
        }
        // Always ResetNetcfg when this client applies Capture — even if tun_name was
        // cleared or connect failed after hijack. Helper owner-watch is the backstop.
        if apply_netcfg {
            let helper = helper_sock.clone();
            let reset = async {
                helper_client::clear_netcfg_on_disconnect(
                    helper.clone(),
                    Vec::new(),
                    String::new(),
                )
                .await;
                helper_client::destroy_tun_async(helper).await;
            };
            if tokio::time::timeout(std::time::Duration::from_secs(8), reset)
                .await
                .is_err()
            {
                warn!("helper teardown timed out after 8s");
            }
        } else {
            let _ = tokio::time::timeout(
                Duration::from_secs(8),
                helper_client::destroy_tun_async(helper_sock),
            )
            .await;
        }
    }
}

async fn retire_transport_locked(state: &SharedState) {
    {
        let mut st = state.lock().await;
        if st.keep_capture() {
            st.clear_transport();
            info!(tun_name = ?st.tun_name, "holding capture while transport reconnects");
            return;
        }
    }
    teardown_session_locked(state).await;
}

pub(super) fn watch_capture(state: SharedState, capture: tun_pump::PumpSession) {
    let slot = capture.slot.clone();
    let mut stopped = capture.stopped.clone();
    // The monitor must not retain the TUN while waiting for the lifecycle lock.
    drop(capture);
    tokio::spawn(async move {
        while !*stopped.borrow() {
            if stopped.changed().await.is_err() {
                break;
            }
        }
        let lifecycle = state.lock().await.lifecycle.clone();
        let _operation = lifecycle.lock().await;
        {
            let mut st = state.lock().await;
            if !st
                .pump_session
                .as_ref()
                .is_some_and(|current| current.slot.same_capture(&slot))
            {
                return;
            }
            st.last_error = Some("TUN pump stopped; capture reset".into());
        }
        teardown_session_locked(&state).await;
        let st = state.lock().await;
        if crate::reconnect::should_auto_reconnect(
            st.want_connected,
            st.connected,
            st.session_was_up,
        ) {
            st.reconnect_nudge.notify_one();
        }
    });
}

#[cfg(unix)]
pub(super) async fn sync_global_routes(state: &SharedState) -> Result<()> {
    if state.lock().await.platform.is_some() {
        return Ok(());
    }
    let (want, have, helper, no_helper, tun, server, gateway, direct_cidrs, tunnel_cidrs, ipv6) = {
        let st = state.lock().await;
        let want = delivery::want_capture(
            st.mode,
            st.connected || st.holding(),
            st.tun_name.is_some(),
            st.no_helper,
            st.no_tun_pump,
        );
        let have = st.global_routes;
        let gateway = std::env::var("DODO_ROUTE_GATEWAY")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| dodo_helper::netcfg::detect_default_gateway().ok())
            .unwrap_or_else(|| "mock-gw".into());
        (
            want,
            have,
            st.helper_sock.clone(),
            st.no_helper,
            st.tun_name.clone(),
            st.server
                .and_then(|s| server_v4(s).map(|ip| ip.to_string())),
            gateway,
            st.config_doc
                .capture_direct_cidrs_with_cloud(&st.cloud_rules),
            st.config_doc
                .capture_exception_cidrs_with_cloud(&st.cloud_rules),
            st.ipv6,
        )
    };
    if no_helper {
        return Ok(());
    }
    // Re-apply while Capture is on so reload / rule edits re-diff bypass CIDRs.
    if want {
        let Some(tun) = tun else { return Ok(()) };
        let server = server.unwrap_or_else(|| "198.51.100.1".into());
        // Loopback server: still record exclude in mock; real skip unless DODO_ROUTE_DEST.
        let server = std::env::var("DODO_ROUTE_DEST")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or(server);
        helper_client::apply_global_routes_async(
            helper.clone(),
            tun.clone(),
            server,
            gateway.clone(),
            direct_cidrs,
            tunnel_cidrs,
        )
        .await?;
        if let Err(e) = helper_client::sync_ipv6_capture_async(helper, tun, gateway, ipv6).await {
            warn!(error = %e, "IPv6 capture unavailable; raw IPv6 leakage protection is not guaranteed");
        }
        let mut st = state.lock().await;
        st.global_routes = true;
        if !have {
            info!("global split-default routes applied");
        }
    } else if have {
        if let Err(e) = helper_client::clear_ipv6_capture_async(helper.clone()).await {
            warn!(error = %e, "clear IPv6 capture failed");
        }
        helper_client::clear_global_routes_async(helper, server).await;
        let mut st = state.lock().await;
        st.global_routes = false;
        info!("global split-default routes cleared");
    }
    Ok(())
}

#[cfg(windows)]
pub(super) async fn sync_global_routes(state: &SharedState) -> Result<()> {
    // The provider commits the plan synchronously during establish. Recheck
    // the physical interface after a redial even if notifications coalesced.
    if state.lock().await.platform.is_some() {
        crate::win::netcfg::recheck();
    }
    Ok(())
}

pub(super) async fn do_reconnect(state: &SharedState) -> Result<ControlResponse> {
    {
        let mut st = state.lock().await;
        #[cfg(windows)]
        if let Err(e) = st.authorize(&caller_sid(), false) {
            return Ok(denied(e));
        }
        if st.server.is_none() && st.profile_yaml.is_none() {
            return Ok(ControlResponse::Error {
                code: dodo_bridge::control::ERR_NO_PROFILE.into(),
                message: "请先导入配置，或显式指定 --server".into(),
            });
        }
        st.connect_revision = st.connect_revision.wrapping_add(1);
        st.connect_cancel.notify_waiters();
        st.begin_connect();
    }
    {
        let lifecycle = state.lock().await.lifecycle.clone();
        let _operation = lifecycle.lock().await;
        retire_transport_locked(state).await;
    }
    match do_connect(state).await {
        Ok(resp) => {
            let mut st = state.lock().await;
            st.last_error = None;
            Ok(resp)
        }
        Err(e) => {
            let retry = {
                let mut st = state.lock().await;
                st.last_error = Some(format!("{e:#}"));
                crate::reconnect::should_auto_reconnect(
                    st.want_connected,
                    st.connected,
                    st.session_was_up,
                )
            };
            if retry {
                state.lock().await.reconnect_nudge.notify_one();
            }
            Err(e)
        }
    }
}

pub(super) async fn do_connect(state: &SharedState) -> Result<ControlResponse> {
    let (lifecycle, revision) = {
        let st = state.lock().await;
        (st.lifecycle.clone(), st.connect_revision)
    };
    let _operation = lifecycle.lock().await;
    {
        let st = state.lock().await;
        if revision != st.connect_revision || !st.want_connected {
            return Ok(st.state_response());
        }
    }
    let cancel = state.lock().await.connect_cancel.clone();
    let cancelled = cancel.notified();
    tokio::pin!(cancelled);
    cancelled.as_mut().enable();
    {
        let st = state.lock().await;
        if revision != st.connect_revision || !st.want_connected {
            return Ok(st.state_response());
        }
    }
    let pending = {
        let st = state.lock().await;
        if st.server.is_none() {
            st.profile_yaml.clone()
        } else {
            None
        }
    };
    if let Some(yaml) = pending {
        let lookup = tokio::task::spawn_blocking(move || -> Result<_> {
            let profile = dodo_core::ClientProfile::from_yaml_str(&yaml)?;
            let server = profile.remote_addr()?;
            let tcp = profile
                .transport
                .tls_tcp_remote
                .as_ref()
                .map(|_| profile.tls_tcp_addr(server))
                .transpose()?;
            Ok((server, tcp))
        });
        let resolved = tokio::select! {
            result = lookup => result.context("endpoint resolver").and_then(|r| r),
            _ = &mut cancelled => anyhow::bail!("connect cancelled"),
        };
        let mut st = state.lock().await;
        if revision != st.connect_revision || !st.want_connected {
            return Ok(st.state_response());
        }
        match resolved {
            Ok((server, tcp)) => {
                st.server = Some(server);
                st.tcp_server = tcp;
            }
            Err(e) => {
                if !st.session_was_up {
                    st.want_connected = false;
                }
                return Err(e);
            }
        }
    }
    let (target, mode) = {
        let st = state.lock().await;
        crate::flight_recorder::protect(
            st.password
                .iter()
                .chain(st.session_token.iter())
                .chain(st.tls.key_pem.iter())
                .cloned(),
        );
        (
            st.diagnostic_target()
                .context("no_profile: import a profile or pass --server")?,
            st.transport_mode(),
        )
    };
    let attempt = uuid::Uuid::new_v4().to_string();
    let started = Instant::now();
    let result = crate::flight_recorder::ATTEMPT.scope(attempt.clone(), async {
    crate::flight_recorder::record("connect_attempt_begin", serde_json::json!({"revision":revision,"transport":mode,"quic_peer":target.peer,"tcp_peer":target.tcp_peer}));
    crate::network_evidence::trigger(target.clone(), "connect_attempt");
    if mode == dodo_core::profile::TransportMode::Quic {
        // Capture setup must not hold up cancellation or transport establishment.
        tokio::spawn(crate::network_evidence::observe_icmp(target.clone()));
    }
    // Do not cancel a blocking helper mutation halfway through: cleanup
    // must run after it, never race an orphaned DNS hijack.
    #[cfg(target_os = "macos")]
    {
        let preflight = {
            let st = state.lock().await;
            (st.managed_dns() && !st.connected && !st.holding()).then(|| st.helper_sock.clone())
        };
        if let Some(helper) = preflight {
            ensure_system_dns(state).await;
            helper_client::guard_dns_for_dial(helper).await?;
        }
    }
    tokio::select! {
        biased;
        _ = &mut cancelled => Err(anyhow::anyhow!("connect cancelled")),
        result = connect_session(state, revision) => result,
    }
    }).await;
    crate::flight_recorder::record(
        "connect_attempt_end",
        serde_json::json!({"attempt_id":attempt,"transport":mode,
        "elapsed_ms":started.elapsed().as_millis() as u64,"ok":result.is_ok(),"error":result.as_ref().err().map(|e| format!("{e:#}"))}),
    );
    if result.is_err() {
        if state.lock().await.connect_revision == revision {
            crate::flight_recorder::incident("connect_failed");
            crate::network_evidence::trigger(target, "connect_failed");
        }
        retire_transport_locked(state).await;
        let mut st = state.lock().await;
        if revision == st.connect_revision && !st.session_was_up {
            st.want_connected = false;
        }
    }
    result
}

async fn connect_session(state: &SharedState, revision: u64) -> Result<ControlResponse> {
    // Fast path: already connected.
    {
        let mut st = state.lock().await;
        let live = st.connected && st.connection.is_some();
        if live {
            st.want_connected = true;
            st.session_was_up = true;
            return Ok(st.state_response());
        }
    }

    let retained_capture = state.lock().await.holding();
    if retained_capture {
        // Refresh the physical gateway and server exclusion before any redial.
        sync_global_routes(state).await?;
    }
    #[cfg(unix)]
    let (helper_sock, no_helper) = {
        let st = state.lock().await;
        (st.helper_sock.clone(), st.no_helper)
    };
    #[cfg(unix)]
    maybe_flush_system_dns(helper_sock.clone(), no_helper).await;

    let (server, transport_mode) = {
        let st = state.lock().await;
        let mode = st.transport_mode();
        let server = if mode == dodo_core::profile::TransportMode::TlsTcp {
            st.tcp_server
                .context("tls_tcp requires transport.tls_tcp_remote")?
        } else {
            st.server
                .context("no_profile: import a profile or pass --server")?
        };
        (server, mode)
    };

    // Each QUIC stage has its own 8s budget so a slow handshake does not steal ping/auth time.
    let protector = state.lock().await.socket_protector.clone();
    let dial_started = Instant::now();
    #[cfg(windows)]
    let mut capacity = crate::persist::load_prefs().capacity;
    #[cfg(unix)]
    let mut capacity = state
        .lock()
        .await
        .platform
        .as_ref()
        .map(|p| p.capacity.clone())
        .unwrap_or_else(|| crate::persist::load_prefs().capacity);
    if capacity.stream_window_kib.is_none() && std::env::var_os("DODO_QUIC_STREAM_WINDOW").is_some()
    {
        capacity.stream_window_kib =
            Some(dodo_core::quic_limits::quic_stream_window_bytes() / 1024);
    }
    capacity.validate()?;
    let resources = dodo_core::capacity::Resources::detect();
    let initial_limits = capacity.resolve(&resources, None);
    anyhow::ensure!(
        initial_limits.transport_connections > 0 && initial_limits.proxy_flows > 0,
        "insufficient FD/memory headroom for a tunnel connection"
    );
    info!(%server, "[DODO-DIAG] connect begin");
    let (tls, camouflage_spec, ech_enabled, ech_b64, sni, username, password, session_tok) = {
        let st = state.lock().await;
        (
            st.tls.clone(),
            st.camouflage.clone(),
            st.ech_enabled,
            st.ech_config_list_b64.clone(),
            st.sni.clone(),
            st.username.clone(),
            st.password.clone(),
            st.session_token.clone(),
        )
    };
    let camouflage = dodo_core::camouflage_parse(&camouflage_spec);
    let ech_bytes = ech_b64.as_deref().filter(|s| !s.is_empty()).and_then(|s| {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.decode(s).ok()
    });
    let ech_grease = ech_enabled || camouflage.prefer_ech_grease();
    let quic_protocol = state
        .lock()
        .await
        .profile_yaml
        .as_deref()
        .and_then(|yaml| dodo_core::ClientProfile::from_yaml_str(yaml).ok())
        .map(|p| p.transport.quic_protocol)
        .unwrap_or_default();
    let handshake_budget = if transport_mode == dodo_core::profile::TransportMode::Quic {
        quic::STAGE_TIMEOUT * 2
    } else {
        quic::STAGE_TIMEOUT
    };
    quic::ensure_safe_client_tls(server, &tls)?;
    let (endpoint, conn) = quic::await_stage_for(handshake_budget, "handshake", server, async {
        if transport_mode == dodo_core::profile::TransportMode::TlsTcp {
            let name = sni
                .as_deref()
                .or_else(|| camouflage.sni_hint())
                .unwrap_or("localhost");
            let conn = dodo_transport::dial_h2_with_protector(
                server,
                name,
                dodo_transport::client_tls(&tls)?,
                dodo_transport::Limits {
                    max_streams: initial_limits.transport_streams,
                    stream_window: initial_limits.stream_window_bytes,
                    connection_window: 64 * 1024,
                    data_frame_budget: dodo_transport::Limits::data_frame_budget_for_window(
                        initial_limits.connection_window_bytes,
                    ),
                },
                protector.as_deref(),
            )
            .await?;
            return Ok((None, conn));
        }
        let (endpoint, conn) = quic::dial_profile(
            server,
            &tls,
            &*camouflage,
            ech_grease,
            ech_bytes.as_deref(),
            sni.as_deref(),
            Some(&initial_limits),
            quic_protocol,
            protector.as_deref(),
        )
        .await?;
        Ok((Some(endpoint), conn))
    })
    .await?;
    info!(
        %server,
        connection_id = conn.stable_id(),
        elapsed_ms = dial_started.elapsed().as_millis() as u64,
        stage = "ping",
        "[DODO-DIAG] connect stage"
    );
    let ping_started = Instant::now();
    let (token, peer_capacity) =
        quic::await_stage("ping", server, quic::ping_capacity(&conn)).await?;
    let ping_elapsed = ping_started.elapsed();
    let transport_profile = state
        .lock()
        .await
        .profile_yaml
        .as_deref()
        .and_then(|yaml| dodo_core::ClientProfile::from_yaml_str(yaml).ok())
        .map(|p| p.transport)
        .unwrap_or_default();
    // Reliable UDP is a connection-level opt-in. Leave H2 capsules and
    // the profile's explicit "off" policy unchanged.
    let reliable_udp = conn.protocol() == "h3" && state.lock().await.reliable_udp;
    let udp_datagram = !reliable_udp
        && transport_profile.udp_datagram.enabled(
            conn.protocol(),
            peer_capacity
                .as_ref()
                .map_or(&[], |p| p.features.as_slice()),
        );
    let tcp_connect = transport_profile.tcp_mode.use_connect(
        conn.protocol(),
        peer_capacity
            .as_ref()
            .map_or(&[], |p| p.features.as_slice()),
    )?;
    let connect_host = tcp_connect
        && peer_capacity.as_ref().is_some_and(|p| {
            p.features
                .iter()
                .any(|f| f == dodo_transport::CONNECT_HOST_FEATURE)
        });
    let capacity_limits = crate::tcp_pool::resolve_limits(
        &capacity,
        &resources,
        peer_capacity.as_ref(),
        conn.protocol(),
        udp_datagram,
        ping_elapsed,
    );
    let capacity_limits = if tcp_connect {
        capacity_limits.for_tcp_connect(&resources)
    } else {
        capacity_limits
    };
    anyhow::ensure!(
        capacity_limits.proxy_flows > 0,
        "insufficient memory for tunnel TCP relay"
    );
    info!(
        ?capacity_limits,
        ping_elapsed_ms = ping_elapsed.as_millis() as u64,
        "[DODO-DIAG] negotiated datapath capacity"
    );
    info!(
        %server,
        stage = "auth",
        elapsed_ms = dial_started.elapsed().as_millis() as u64,
        "[DODO-DIAG] connect stage"
    );
    let user = username.as_deref().unwrap_or("").trim();
    let pass = password.as_deref().unwrap_or("");
    let open_dev = matches!(tls.mode, TlsMode::Dev) && server.ip().is_loopback();
    if !user.is_empty() {
        if pass.is_empty() {
            anyhow::bail!(
                "profile has username `{user}` but no password; set credentials before connect"
            );
        }
        quic::await_stage("auth", server, quic::auth_roundtrip(&conn, user, pass)).await?;
        info!(user = %user, "AUTH registered");
    } else if let Some(ref sess) = session_tok {
        quic::await_stage("auth", server, quic::session_roundtrip(&conn, sess)).await?;
        info!("SESSION registered");
    } else if open_dev {
        // DEBUG shell local dodo-server has no --require-session; allow bare PING.
        info!(%server, "AUTH skipped (dev loopback open endpoint)");
    } else {
        anyhow::bail!(
            "credentials required before connect (username/password or session token); \
             open endpoints are only allowed for tls.mode=dev on loopback"
        );
    }
    let conn = if transport_mode == dodo_core::profile::TransportMode::TlsTcp {
        let max = capacity_limits.peer_tcp_channels;
        if let Some(requested) = capacity.tcp_channels {
            anyhow::ensure!(
                max > 0,
                "server does not support TCP data channels; select automatic for legacy compatibility"
            );
            anyhow::ensure!(
                requested <= max,
                "requested {requested} data channels exceeds server limit {max}"
            );
            anyhow::ensure!(
                requested <= capacity_limits.tcp_channels,
                "insufficient local resources for requested TCP channels"
            );
        }
        if max > 0 {
            anyhow::ensure!(
                capacity_limits.tcp_channels > 0,
                "no local capacity for TCP channels"
            );
            let name = sni
                .as_deref()
                .or_else(|| camouflage.sni_hint())
                .unwrap_or("localhost");
            let pool_rotate = peer_capacity.as_ref().is_some_and(|peer| {
                peer.features
                    .iter()
                    .any(|f| f == dodo_transport::POOL_ROTATE_FEATURE)
            });
            // Each two-member wave has an independent handshake allowance.
            quic::await_stage_for(
                Duration::from_secs(8 * (1 + capacity_limits.tcp_channels.div_ceil(2)) as u64),
                "tcp_pool",
                server,
                crate::tcp_pool::connect_with_policy(
                    conn,
                    server,
                    name,
                    dodo_transport::client_tls(&tls)?,
                    dodo_transport::Limits {
                        max_streams: capacity_limits.transport_streams,
                        stream_window: capacity_limits
                            .stream_window_bytes
                            .min(capacity_limits.connection_window_bytes),
                        connection_window: capacity_limits.connection_window_bytes,
                        data_frame_budget: dodo_transport::Limits::data_frame_budget_for_window(
                            capacity_limits.connection_window_bytes,
                        ),
                    },
                    capacity_limits.tcp_channels,
                    protector.clone(),
                    pool_rotate,
                    crate::tcp_pool::fair_share(
                        &capacity,
                        &resources,
                        peer_capacity.as_ref(),
                        tcp_connect,
                        capacity_limits.tcp_channels,
                    ),
                ),
            )
            .await?
        } else {
            conn.set_receive_window(initial_limits.connection_window_bytes);
            conn
        }
    } else {
        conn
    };
    if udp_datagram
        && tcp_connect
        && peer_capacity
            .as_ref()
            .is_some_and(|peer| peer.features.iter().any(|feature| feature == "udp_pool_v1"))
        && let dodo_transport::Connection::Pool(pool) = &conn
        && pool.members().len() >= 2
    {
        pool.enable_shared_udp();
    }
    info!(
        %server,
        stage = "open_tunnel",
        elapsed_ms = dial_started.elapsed().as_millis() as u64,
        "[DODO-DIAG] connect stage"
    );
    let cloud_supported = (!user.is_empty() || session_tok.is_some())
        && peer_capacity.as_ref().is_some_and(|caps| {
            caps.features
                .iter()
                .any(|f| f == dodo_transport::CLOUD_RULES_FEATURE)
        });
    let (platform, prepare_routes) = {
        let st = state.lock().await;
        let platform = st.platform.is_some();
        // The Android host must replace the VPN interface to change routes.
        // Read the initial policy before asking it to publish the interface.
        let prepare = cfg!(unix)
            && platform
            && !retained_capture
            && st.config_doc.sync_cloud
            && st.mode != Mode::Off;
        (platform, prepare)
    };
    let mut cloud = cloud_supported.then(|| CloudFeed::new(conn.clone()));
    let open_tunnel = quic::await_stage(
        "open_tunnel",
        server,
        tunnel::open_tunnel_framed(&conn, udp_datagram),
    );
    let (tunnel_streams, initial_cloud) = tokio::try_join!(open_tunnel, async {
        if prepare_routes && let Some(feed) = cloud.as_mut() {
            let started = Instant::now();
            let (status, snapshot) = match feed.initial_snapshot().await {
                Ok(Some(snapshot)) => ("ready", Some(snapshot)),
                Ok(None) => ("pending", None),
                Err(error) => {
                    cloud = None;
                    debug!(%error, "initial cloud rules unavailable");
                    ("unavailable", None)
                }
            };
            crate::flight_recorder::record(
                "initial_cloud_routes",
                serde_json::json!({"status":status,"elapsed_ms":started.elapsed().as_millis(),
                        "revision":snapshot.as_ref().map(|s| s.revision)}),
            );
            return Ok::<_, anyhow::Error>(snapshot);
        }
        Ok(None)
    })?;
    let _ = token;
    info!(%server, elapsed_ms = dial_started.elapsed().as_millis() as u64, "connect verified via PING/PONG + tunnel stream");

    #[cfg(unix)]
    let mock_pair = state.lock().await.tun_mock_pair.clone();
    #[cfg(unix)]
    let (tun_name, tun_fd) = if platform {
        (state.lock().await.tun_name.clone(), None)
    } else if retained_capture {
        let st = state.lock().await;
        (
            st.tun_name.clone(),
            Some(dup_owned_fd(
                st.tun_fd.as_ref().context("holding TUN missing")?,
            )?),
        )
    } else if let Some(path) = mock_pair {
        let fd = helper_client::receive_mock_tun(path).await?;
        (Some("bench-pair".into()), Some(fd))
    } else if no_helper {
        (None, None)
    } else {
        info!(stage = "helper_create_tun", "[DODO-DIAG] connect stage");
        let mtu = dodo_core::tun_mtu::datagram_mtu(
            dodo_core::tun_mtu(),
            udp_datagram.then(|| conn.max_datagram_size()).flatten(),
        );
        let (name, fd) = helper_client::create_tun_async_mtu(helper_sock.clone(), mtu)
            .await
            .context("helper create_tun after transport authentication")?;
        info!(tun_name = %name, "helper create_tun ok");
        (Some(name), Some(fd))
    };

    #[cfg(windows)]
    let (tun_name, tun_fd) = (state.lock().await.tun_name.clone(), None);
    // Snapshot DHCP DNS before hijack points the iface at 127.0.0.1.
    if !retained_capture {
        let discovered = tokio::task::spawn_blocking(crate::system_dns::discover_resolvers)
            .await
            .ok()
            .flatten();
        let mut st = state.lock().await;
        if let Some(r) = discovered {
            st.system_dns = Some(r.primary);
        } else if st.system_dns.is_none() {
            st.system_dns = crate::system_dns::discover();
        }
    }

    // P6: DNS hijack + host route (opt-in via --apply-netcfg / DODO_APPLY_NETCFG=1).
    #[cfg(windows)]
    let (dns_ifaces, route_dest) = (None, None);
    #[cfg(unix)]
    let (mut dns_ifaces, mut route_dest) = if retained_capture {
        let st = state.lock().await;
        (st.dns_ifaces.clone(), st.route_dest.clone())
    } else {
        (None, None)
    };
    #[cfg(unix)]
    let apply_netcfg = {
        let st = state.lock().await;
        st.apply_netcfg
    };
    #[cfg(unix)]
    if apply_netcfg && !retained_capture {
        if let Some(ref name) = tun_name {
            if let Some(host) = helper_client::server_ipv4_host(&server.to_string()) {
                match helper_client::apply_netcfg_on_connect(
                    helper_sock.clone(),
                    name.clone(),
                    host.clone(),
                )
                .await
                {
                    Ok((ifaces, dest)) => {
                        info!(?ifaces, %dest, "helper netcfg applied");
                        dns_ifaces = Some(ifaces);
                        route_dest = Some(dest);
                    }
                    Err(e) => {
                        if state.lock().await.managed_dns() {
                            return Err(e).context("apply protected DNS and server route");
                        }
                        warn!(error = %e, "helper netcfg apply failed (continuing connect)");
                    }
                }
            }
        }
    } else {
        info!("skip netcfg apply (pass --apply-netcfg to enable DNS/routes)");
    }

    let no_tun_pump = {
        let st = state.lock().await;
        st.no_tun_pump
    };
    let spawn_pump =
        !no_tun_pump && !tunnel::should_skip_tun_pump(tun_name.as_deref()) && tun_fd.is_some();
    if !spawn_pump && !platform {
        info!(
            tun_name = ?tun_name,
            no_tun_pump,
            "skip TUN pump; use debug_inject for datapath"
        );
    }

    // When pumping real utun on desktop, open a second bi-stream so debug_* probes still work.
    // Mobile/embedded platforms open probe streams lazily on demand so an idle
    // StreamKind::Ip never adds connect latency or races H3 datagram delivery.
    let probe_streams = if spawn_pump && !platform {
        info!(stage = "open_probe_stream", "[DODO-DIAG] connect stage");
        Some(
            quic::await_stage("open_probe_tunnel", server, tunnel::open_tunnel(&conn))
                .await
                .context("open probe tunnel bi-stream alongside TUN pump")?,
        )
    } else {
        None
    };

    {
        let abort = {
            let st = state.lock().await;
            !st.want_connected || revision != st.connect_revision
        };
        if abort {
            info!("connect aborted before session commit");
            drop(tunnel_streams);
            drop(probe_streams);
            drop(conn);
            drop(endpoint);
            {
                let mut st = state.lock().await;
                st.tun_name = tun_name;
                st.tun_fd = tun_fd;
                st.dns_ifaces = dns_ifaces;
                st.route_dest = route_dest;
            }
            teardown_session_locked(state).await;
            #[cfg(unix)]
            if !no_helper {
                helper_client::destroy_tun_async(helper_sock).await;
            }
            let st = state.lock().await;
            return Ok(st.state_response());
        }
    }

    let can_probe = peer_capacity.as_ref().is_some_and(|caps| {
        caps.features
            .iter()
            .any(|f| f == dodo_transport::PATH_PROBE_FEATURE)
    });
    let (session_id, watch_health, watch_traffic) = {
        let old_pump = {
            let mut st = state.lock().await;
            // Another connect may have won the race; prefer keeping the newer session
            // only if we still own the slot (not already connected by peer).
            let already = st.connected && st.connection.is_some();
            if already {
                st.want_connected = true;
                st.session_was_up = true;
                drop(tunnel_streams);
                drop(probe_streams);
                drop(conn);
                drop(endpoint);
                drop(tun_fd);
                return Ok(st.state_response());
            }
            if retained_capture {
                st.clear_transport();
                None
            } else {
                st.clear_session()
            }
        };
        if let Some(h) = old_pump {
            let _ = h.await;
        }

        let mut st = state.lock().await;
        if !st.want_connected || revision != st.connect_revision {
            anyhow::bail!("connect cancelled");
        }
        if let Some(snapshot) = initial_cloud {
            install_cloud_rules(&mut st, snapshot)?;
        }
        #[cfg(windows)]
        if platform {
            st.system_dns = crate::system_dns::discover();
        }
        st.endpoint = endpoint;
        st.connection = Some(conn.clone());
        st.tun_name = tun_name;
        st.dns_ifaces = dns_ifaces;
        st.route_dest = route_dest;
        // A disconnected DNS query could have started while waiting for the old pump.
        st.invalidate_dns();
        st.connected = true;
        st.tcp_connect_active = tcp_connect;
        st.connect_host = connect_host;
        st.want_connected = true;
        st.last_dns_diagnostic = None;
        if let Some(peer) = st.server.and_then(server_v4) {
            st.delivery.set_server_peer(Some(peer.into()));
        }

        let prev_health = st.health.clone();
        st.health = crate::health::HealthCounters::with_limits(capacity_limits);
        st.health.h3_datagram_enabled = conn.protocol() == "h3" && udp_datagram;
        if retained_capture {
            st.health.retain_capture_counters(&prev_health);
        }
        st.health.flow_cache_evictions = st.delivery.flow_cache_evictions.clone();
        st.health.classify_no_domain = st.delivery.classify_no_domain.clone();
        if platform {
            st.platform.as_mut().unwrap().path_probe = can_probe;
            st.tunnel = probe_streams;
            embedded::install(
                state,
                &mut st,
                tunnel_streams,
                tcp_connect,
                connect_host,
                udp_datagram,
            )?;
            tokio::spawn(crate::control_server::warm_embedded_tunnel_dns(
                state.clone(),
            ));
        } else if spawn_pump {
            #[cfg(unix)]
            {
                let fd = tun_fd.expect("spawn_pump requires tun_fd");
                let opts = tun_pump::PumpOpts {
                    tun_framing: Default::default(),
                    socket_protector: None,
                    virtual_dns: None,
                    traffic: st.traffic.clone(),
                    health: st.health.clone(),
                    delivery: st.delivery.clone(),
                    ifindex: crate::direct_bind::physical_ifindex().ok(),
                    quic: Some(conn.clone()),
                    tcp_connect,
                    connect_host,
                    fake_zone: Some(st.fake_zone.clone()),
                    fake_udp: Some(st.fake_udp.clone()),
                    sni_peek: st
                        .profile_yaml
                        .as_deref()
                        .and_then(|yaml| dodo_core::ClientProfile::from_yaml_str(yaml).ok())
                        .is_none_or(|p| p.delivery.sni_peek),
                };
                if let Some(session) = st.pump_session.as_ref() {
                    session.install(tunnel_streams, &opts);
                    st.tun_fd = Some(fd);
                } else {
                    // Keep a client-side FD alive for the session. Pump abort must not
                    // destroy utun before / during global route install.
                    let pump_fd = dup_owned_fd(&fd).context("dup utun fd for pump")?;
                    st.tun_fd = Some(fd);
                    let (pump, session) = tun_pump::spawn_capture(pump_fd, tunnel_streams, opts)?;
                    st.pump = Some(pump);
                    watch_capture(state.clone(), session.clone());
                    st.pump_session = Some(session);
                }
                st.tunnel = probe_streams;
                info!("TUN pump spawned");
            }
        } else {
            st.tunnel = Some(tunnel_streams);
            st.tun_fd = tun_fd;
        }
        if let Some(feed) = cloud {
            let subscription = subscribe_cloud_rules(Arc::downgrade(state), st.session_gen, feed);
            st.cloud_rules_task = Some(tokio::spawn(async move {
                if let Err(e) = subscription.await {
                    debug!(error = %e, "cloud rules subscription ended");
                }
            }));
        }
        (st.session_gen, st.health.clone(), st.traffic.clone())
    };

    // Keep diagnostics bound to this session even if teardown replaces AppState.
    crate::diagnostics::log_snapshot(
        "connected",
        session_id,
        &conn,
        &watch_health,
        &watch_traffic,
    );

    // Install split-default before relying on the pump; helper still holds a FD too.
    info!(
        session_gen = session_id,
        stage = "sync_routes",
        "[DODO-DIAG] connect stage"
    );
    if let Err(e) = sync_global_routes(state).await {
        if state.lock().await.managed_dns() {
            return Err(e).context("install DNS capture routes");
        }
        warn!(error = %e, "global routes sync after connect failed");
    }
    // A failed initial route install must release the preflight DNS
    // snapshot instead of entering Holding with an incomplete capture.
    {
        let mut st = state.lock().await;
        anyhow::ensure!(
            st.session_gen == session_id && st.want_connected && st.connect_revision == revision,
            "connect cancelled"
        );
        st.session_was_up = true;
    }
    info!(
        session_gen = session_id,
        elapsed_ms = dial_started.elapsed().as_millis() as u64,
        "[DODO-DIAG] connect ready"
    );

    // A silent one-way outage need not close the socket.
    let watch_state = Arc::clone(state);
    let evidence_state = state.clone();
    let evidence_conn = conn.clone();
    let evidence_health = watch_health.clone();
    let evidence_traffic = watch_traffic.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut n = 0u64;
        loop {
            tokio::select! { _ = evidence_conn.closed() => break, _ = tick.tick() => {} }
            let target = match evidence_state.try_lock() {
                Ok(st) if st.session_gen == session_id && st.connected => st.diagnostic_target(),
                Ok(_) => break,
                Err(_) => continue,
            };
            let Some(target) = target else {
                break;
            };
            crate::diagnostics::log_snapshot(
                "flight_sample",
                session_id,
                &evidence_conn,
                &evidence_health,
                &evidence_traffic,
            );
            if n % 6 == 0 && evidence_conn.mode() == dodo_core::profile::TransportMode::Quic {
                crate::network_evidence::observe_icmp(target.clone()).await;
            }
            if n % 12 == 0 && evidence_conn.mode() == dodo_core::profile::TransportMode::Quic {
                crate::network_evidence::trigger(target, "healthy_baseline");
            }
            n += 1;
        }
    });
    tokio::spawn(async move {
        let started = Instant::now();
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        let stalled = crate::reconnect::wait_for_stalled_path(&conn, can_probe);
        tokio::pin!(stalled);
        let close_reason = loop {
            tokio::select! {
                biased;
                reason = conn.closed() => break reason,
                _ = &mut stalled => {
                    crate::diagnostics::log_snapshot("path_stalled", session_id, &conn, &watch_health, &watch_traffic);
                    crate::flight_recorder::incident("path_stalled");
                    conn.close(0u32.into(), b"path stalled");
                    if let Ok(st) = watch_state.try_lock() {
                        if let Some(target) = st.diagnostic_target() {
                            crate::network_evidence::trigger(target, "path_stalled");
                        }
                    }
                    warn!(session_gen = session_id, connection_id = conn.stable_id(),
                          "[DODO-DIAG] path stalled; closing to reconnect");
                    break conn.closed().await;
                }
                _ = interval.tick() => {
                    // Never emit periodic snapshots for retired sessions or wait
                    // on a busy control lock just to produce diagnostics.
                    let current = watch_state.try_lock().ok().map(|st| st.session_gen == session_id).unwrap_or(false);
                    if current {
                        crate::diagnostics::log_snapshot("periodic", session_id, &conn, &watch_health, &watch_traffic);
                    }
                }
            }
        };
        crate::diagnostics::log_snapshot(
            "closed",
            session_id,
            &conn,
            &watch_health,
            &watch_traffic,
        );
        let still_current = {
            let st = watch_state.lock().await;
            st.session_gen == session_id
        };
        info!(session_gen = session_id, connection_id = conn.stable_id(), still_current,
            session_age_ms = started.elapsed().as_millis() as u64,
            reason = %close_reason, reason_kind = ?close_reason,
            "[DODO-DIAG] transport connection closed");
        if still_current {
            let (wanted, target) = {
                let st = watch_state.lock().await;
                (st.want_connected, st.diagnostic_target())
            };
            if wanted {
                crate::flight_recorder::incident("transport_closed");
                if let Some(target) = target {
                    crate::network_evidence::trigger(target, "transport_closed");
                }
            }
            let lifecycle = watch_state.lock().await.lifecycle.clone();
            let _operation = lifecycle.lock().await;
            {
                let mut st = watch_state.lock().await;
                if st.session_gen != session_id {
                    return;
                }
                if matches!(close_reason.application_code, Some(2 | 3)) {
                    st.want_connected = false;
                    st.session_was_up = false;
                    st.last_error = Some(close_reason.to_string());
                }
            }
            retire_transport_locked(&watch_state).await;
            let retry = {
                let st = watch_state.lock().await;
                crate::reconnect::should_auto_reconnect(
                    st.want_connected,
                    st.connected,
                    st.session_was_up,
                )
            };
            if retry {
                info!("scheduling auto-reconnect after unexpected close");
                watch_state.lock().await.reconnect_nudge.notify_one();
            }
        }
    });

    let st = state.lock().await;
    Ok(st.state_response())
}

pub(super) async fn auto_reconnect_loop(state: SharedState, shutdown: &mut watch::Receiver<bool>) {
    let nudge = {
        let st = state.lock().await;
        Arc::clone(&st.reconnect_nudge)
    };
    let mut failures: u32 = 0;
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return;
                }
            }
            _ = nudge.notified() => {}
        }
        loop {
            if *shutdown.borrow() {
                return;
            }
            let should = {
                let st = state.lock().await;
                crate::reconnect::should_auto_reconnect(
                    st.want_connected,
                    st.connected,
                    st.session_was_up,
                )
            };
            if !should {
                failures = 0;
                break;
            }
            let delay = crate::reconnect::backoff_delay(failures);
            if !delay.is_zero() {
                info!(?delay, failures, "[DODO-DIAG] auto-reconnect backoff");
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            return;
                        }
                    }
                    _ = nudge.notified() => {
                        failures = 0;
                    }
                    _ = tokio::time::sleep(delay) => {}
                }
            }
            let should = {
                let st = state.lock().await;
                crate::reconnect::should_auto_reconnect(
                    st.want_connected,
                    st.connected,
                    st.session_was_up,
                )
            };
            if !should {
                failures = 0;
                break;
            }
            info!(failures, "[DODO-DIAG] auto-reconnect attempting");
            match do_connect(&state).await {
                Ok(_) => {
                    let ok = { state.lock().await.connected };
                    if ok {
                        info!("[DODO-DIAG] auto-reconnect succeeded");
                        {
                            let mut st = state.lock().await;
                            st.last_error = None;
                        }
                        failures = 0;
                        break;
                    }
                    failures = 0;
                    break;
                }
                Err(e) => {
                    warn!(failures, error = %e, "[DODO-DIAG] auto-reconnect failed");
                    {
                        let mut st = state.lock().await;
                        st.last_error = Some(format!("{e:#}"));
                    }
                    failures = failures.saturating_add(1);
                }
            }
        }
    }
}

impl AppState {
    /// Cancel pump/session bookkeeping. Returns the pump [`JoinHandle`] so the
    /// caller can `await` it (utun FD closes only after the pump task drops).
    pub(super) fn clear_session(&mut self) -> Option<JoinHandle<()>> {
        self.clear_transport();
        let pump = self.pump.take().map(|h| {
            h.abort();
            h
        });
        self.pump_session = None;
        if let Some(p) = &mut self.platform {
            p.forget_tun();
        }
        self.tun_fd = None;
        self.tun_name = None;
        self.dns_ifaces = None;
        self.route_dest = None;
        self.global_routes = false;
        self.system_dns = None;
        crate::system_dns::invalidate();
        pump
    }

    pub(super) fn keep_capture(&self) -> bool {
        self.kill_switch
            && self.want_connected
            && self.session_was_up
            && (self.tun_fd.is_some()
                || (self.platform.is_some()
                    && self.tun_name.is_some()
                    && self.pump_session.is_some()))
            && self.pump.as_ref().is_none_or(|task| !task.is_finished())
    }

    pub(super) fn holding(&self) -> bool {
        !self.connected && self.keep_capture()
    }

    pub(super) fn clear_transport(&mut self) {
        if let Some(task) = self.cloud_rules_task.take() {
            task.abort();
        }
        self.cloud_rules_synced = false;
        if let Some(p) = &mut self.platform {
            p.parked = None;
            if let Some(task) = p.recovery.take() {
                task.abort();
            }
        }
        self.invalidate_dns();
        if let Some(conn) = self.connection.as_ref() {
            embedded::record_tun_state(self, "before_tun_teardown");
            crate::diagnostics::log_snapshot(
                "teardown",
                self.session_gen,
                conn,
                &self.health,
                &self.traffic,
            );
            info!(
                session_gen = self.session_gen,
                want_connected = self.want_connected,
                "[DODO-DIAG] session teardown requested"
            );
        }
        if let Some(session) = self.pump_session.as_ref() {
            session.slot.clear();
        }
        // Dropping TunnelStreams closes the QUIC bi-stream halves (mock / no-pump).
        if let Some(mut t) = self.tunnel.take() {
            let _ = t.send.finish();
        }
        self.tunnel_dns = None;
        self.connected = false;
        self.tcp_connect_active = false;
        self.connect_host = false;
        if let Some(conn) = self.connection.take() {
            conn.close(0u32.into(), b"disconnect");
        }
        self.endpoint = None;
        self.session_gen = self.session_gen.wrapping_add(1);
    }
}

async fn read_cloud_rules(recv: &mut RecvStream) -> Result<CloudRulesWireSnapshot> {
    let mut header = [0; 4];
    recv.read_exact(&mut header).await?;
    let len = u32::from_be_bytes(header) as usize;
    anyhow::ensure!(
        len <= dodo_core::MAX_CLOUD_WIRE_BYTES,
        "cloud rules frame too large"
    );
    let mut body = vec![0; len];
    recv.read_exact(&mut body).await?;
    CloudRulesWireSnapshot::decode_frame_body(&body)
}

// The server grants one subscription per connection. Store the opening
// future in the feed so timing out cannot discard a partially read frame.
type OpeningCloudFeed =
    Pin<Box<dyn Future<Output = Result<(CloudRulesWireSnapshot, RecvStream)>> + Send>>;
enum CloudFeed {
    Opening(OpeningCloudFeed),
    Active(RecvStream),
}

impl CloudFeed {
    fn new(conn: Connection) -> Self {
        Self::Opening(Box::pin(async move {
            let (mut send, mut recv) = conn
                .open_stream(dodo_transport::StreamKind::CloudRules)
                .await?;
            send.finish()?;
            Ok((read_cloud_rules(&mut recv).await?, recv))
        }))
    }

    async fn next(&mut self) -> Result<CloudRulesWireSnapshot> {
        match self {
            Self::Opening(open) => {
                let (snapshot, recv) = open.await?;
                *self = Self::Active(recv);
                Ok(snapshot)
            }
            Self::Active(recv) => read_cloud_rules(recv).await,
        }
    }

    async fn initial_snapshot(&mut self) -> Result<Option<CloudRulesWireSnapshot>> {
        // Bound startup even when a peer advertises cloud rules but stalls.
        // A late first snapshot is handled by the normal live update path.
        match tokio::time::timeout(Duration::from_millis(1500), self.next()).await {
            Ok(snapshot) => snapshot.map(Some),
            Err(_) => Ok(None),
        }
    }
}

#[tokio::test]
async fn delayed_cloud_snapshot_resumes_mid_frame_on_the_same_stream() {
    use dodo_transport::{Limits, StreamKind};
    tokio::time::timeout(Duration::from_secs(6), async {
        let (_ce, _se, Connection::Quic(c), Connection::Quic(s)) =
            crate::proxy_test_support::quic_pair(16).await
        else {
            unreachable!()
        };
        let (client, server) = tokio::try_join!(
            dodo_transport::connect_h3(c, "localhost".into()),
            dodo_transport::accept_h3(s, Limits::default())
        )
        .unwrap();
        let mut feed = CloudFeed::new(client.clone());
        let snap = CloudRulesWireSnapshot::empty();
        let frame = snap.encode_frame().unwrap();
        let (first, mut send) = tokio::join!(feed.initial_snapshot(), async {
            let (mut send, _recv) = server.accept_stream(StreamKind::CloudRules).await.unwrap();
            send.write_all(&frame[..9]).await.unwrap();
            send
        });
        assert!(first.unwrap().is_none());
        send.write_all(&frame[9..]).await.unwrap();
        assert_eq!(feed.next().await.unwrap(), snap);
        let update = CloudRulesWireSnapshot {
            revision: 2,
            ..snap
        };
        send.write_all(&update.encode_frame().unwrap())
            .await
            .unwrap();
        assert_eq!(feed.next().await.unwrap(), update);
    })
    .await
    .expect("cloud subscription did not resume");
}

fn install_cloud_rules(st: &mut AppState, snap: CloudRulesWireSnapshot) -> Result<()> {
    let cfg = st.config_doc.clone();
    let previous = std::mem::replace(&mut st.cloud_rules, snap.rules);
    if let Err(error) = st.rebuild_effective_rules(cfg) {
        st.cloud_rules = previous;
        return Err(error.into());
    }
    st.cloud_rules_rev = snap.revision;
    st.cloud_rules_endpoint = Some(st.transport_key.clone());
    st.cloud_rules_synced = true;
    info!(
        rev = snap.revision,
        count = st.cloud_rules.len(),
        sync_cloud = st.config_doc.sync_cloud,
        "cloud rules synced"
    );
    Ok(())
}

async fn subscribe_cloud_rules(
    state: std::sync::Weak<Mutex<AppState>>,
    session_id: u64,
    mut feed: CloudFeed,
) -> Result<()> {
    loop {
        let snap = feed.next().await?;
        let Some(state) = state.upgrade() else {
            return Ok(());
        };
        let is_platform = {
            let mut st = state.lock().await;
            if st.session_gen != session_id || !st.connected {
                return Ok(());
            }
            install_cloud_rules(&mut st, snap)?;
            st.platform.is_some()
        };
        let route_sync = if is_platform {
            embedded::sync_cloud_tun(&state, session_id).await
        } else {
            sync_global_routes(&state).await
        };
        if let Err(e) = route_sync {
            warn!(error = %e, "failed to refresh capture routes after cloud rules sync");
        }
    }
}
