//! QUIC client dial helpers (dev insecure + production CA-verified).

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use dodo_core::camouflage::{CamouflageStrategy, from_env as camouflage_from_env};
use dodo_core::profile::{QuicProtocol, TlsSpec};
use dodo_core::quic_tls::{self, ALPN_DODO_0};
use dodo_transport::{Connection, StreamKind};
use quinn::{ClientConfig, Endpoint, Runtime, TransportConfig};
use rustls::ClientConfig as RustlsClientConfig;
use tracing::info;

/// Each dial stage (handshake / ping / auth / open_tunnel) gets its own budget.
pub const STAGE_TIMEOUT: Duration = Duration::from_secs(8);

/// Refuse `tls.mode=dev` (which disables certificate verification) for non-loopback
/// peers unless `DODO_INSECURE_ALLOW_DEV_TLS` is explicitly set.
pub fn ensure_safe_client_tls(server: SocketAddr, tls_spec: &TlsSpec) -> Result<()> {
    let mode = tls_spec
        .effective_mode()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if mode == dodo_core::TlsMode::Dev
        && !server.ip().is_loopback()
        && std::env::var_os("DODO_INSECURE_ALLOW_DEV_TLS").is_none()
    {
        anyhow::bail!(
            "refusing to dial non-loopback server {server} with tls.mode=dev (SkipServerVerification); configure tls.mode=files or tls.mode=inline"
        );
    }
    Ok(())
}

/// Wait for one connect stage. Timeout does not consume leftover time from earlier stages.
pub async fn await_stage<T, F>(stage: &'static str, server: SocketAddr, fut: F) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    await_stage_for(STAGE_TIMEOUT, stage, server, fut).await
}

pub async fn await_stage_for<T, F>(
    budget: Duration,
    stage: &'static str,
    server: SocketAddr,
    fut: F,
) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    match tokio::time::timeout(budget, fut).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(e)) => {
            tracing::warn!(
                %server,
                stage,
                error = %format!("{e:#}"),
                "[DODO-DIAG] connect failed"
            );
            Err(e).context(format!("transport connect to {server} at {stage}"))
        }
        Err(_) => {
            tracing::warn!(%server, stage, "[DODO-DIAG] connect timeout");
            anyhow::bail!(
                "transport connect timed out after {}s at {stage} ({server})",
                budget.as_secs().max(1)
            )
        }
    }
}

fn client_transport(limits: Option<&dodo_core::capacity::ClientLimits>) -> Arc<TransportConfig> {
    let mut transport = TransportConfig::default();
    // Quinn default idle is ~30s with no keep-alive — tunnels die when quiet.
    transport.max_idle_timeout(Some(Duration::from_secs(120).try_into().unwrap()));
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    if let Some(limits) = limits {
        dodo_core::quic_limits::apply_transport_limits(
            &mut transport,
            limits.transport_streams,
            limits.stream_window_bytes,
            limits.connection_window_bytes,
        );
    } else {
        dodo_core::apply_quic_speed_limits(&mut transport);
    }
    Arc::new(transport)
}

/// Dial with explicit rustls client config and SNI.
pub async fn dial_with_config(
    server: SocketAddr,
    tls: Arc<RustlsClientConfig>,
    server_name: &str,
    limits: Option<&dodo_core::capacity::ClientLimits>,
    protector: Option<&dyn dodo_core::SocketProtector>,
) -> Result<(Endpoint, Connection)> {
    let bind = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let raw = std::net::UdpSocket::bind(
        crate::direct_bind::udp_source(bind, protector.is_some()).as_ref(),
    )
    .context("client UDP bind")?;
    dodo_transport::tune_udp_socket_buffers(&raw);
    use dodo_core::AsNativeSocket;
    if let Some(p) = protector {
        p.protect(raw.as_native_socket())?;
    }
    #[cfg(windows)]
    crate::win::evidence::disable_udp_reset(&raw)?;
    #[cfg(unix)]
    use libc::{SO_RCVBUF, SO_SNDBUF};
    #[cfg(windows)]
    use windows_sys::Win32::Networking::WinSock::{SO_RCVBUF, SO_SNDBUF};
    #[cfg(windows)]
    let buffer_size = |option| crate::win::evidence::buffer_size(&raw, option);
    #[cfg(unix)]
    let buffer_size = |option| {
        let mut size: libc::c_int = 0;
        let mut len = std::mem::size_of_val(&size) as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                raw.as_native_socket(),
                libc::SOL_SOCKET,
                option,
                (&mut size as *mut libc::c_int).cast(),
                &mut len,
            )
        };
        (rc == 0).then_some(size)
    };
    crate::flight_recorder::record(
        "quic_parameters",
        serde_json::json!({"peer":server,"local":raw.local_addr().ok(),
        "udp_recv_buffer_initial":buffer_size(SO_RCVBUF),"udp_send_buffer_initial":buffer_size(SO_SNDBUF),
        "keep_alive_ms":15000,"max_idle_ms":120000,"stage_timeout_ms":STAGE_TIMEOUT.as_millis() as u64,
        "path_stall_ms":crate::reconnect::PATH_STALL_AFTER.as_millis() as u64,"sni":server_name}),
    );
    crate::udp_evidence::enable_ip_recverr(&raw);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let err_sock = raw.try_clone().ok();
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let err_sock = None;
    let socket = crate::udp_evidence::ObservedUdp::new_with_error_socket(
        quinn::TokioRuntime.wrap_udp_socket(raw)?,
        server,
        err_sock,
    );
    let endpoint = Endpoint::new_with_abstract_socket(
        Default::default(),
        None,
        socket.clone(),
        Arc::new(quinn::TokioRuntime),
    )
    .context("client endpoint")?;
    let quic_cfg =
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).context("quic client config")?;
    let mut client_cfg = ClientConfig::new(Arc::new(quic_cfg));
    client_cfg.transport_config(client_transport(limits));
    info!(sni = %server_name, %server, local = ?endpoint.local_addr(), "[DODO-DIAG] quic dial");
    let connecting = endpoint
        .connect_with(client_cfg, server, server_name)
        .context("connect")?;
    let conn = connecting.await.context("handshake")?;
    crate::flight_recorder::record(
        "quic_handshake_complete",
        serde_json::json!({"socket_id":socket.id, "connection_id":conn.stable_id(), "peer":server}),
    );
    info!(connection_id = conn.stable_id(), peer = %conn.remote_address(),
        rtt_ms = conn.rtt().as_millis() as u64, "[DODO-DIAG] QUIC handshake complete");
    let protocol = conn
        .handshake_data()
        .and_then(|h| h.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|h| h.protocol);
    let conn = match protocol.as_deref() {
        Some(b"h3") => {
            dodo_transport::connect_h3(conn, format!("{server_name}:{}", server.port())).await?
        }
        Some(b"dodo/0") => conn.into(),
        _ => anyhow::bail!("unsupported negotiated QUIC ALPN"),
    };
    Ok((endpoint, conn))
}

/// Dial using profile TLS + camouflage.
///
/// ECH is validated in `dodo_core` unit tests; quinn 0.11 cannot dial with rustls ECH,
/// so dial always passes `ech_grease=false` / no config list into the TLS builder.
fn epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn cached_legacy(deadline: Option<u64>, now: u64) -> bool {
    deadline.is_some_and(|until| until > now && until.saturating_sub(now) <= 24 * 60 * 60)
}
fn is_no_alpn(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|e| match e.downcast_ref::<quinn::ConnectionError>() {
            Some(quinn::ConnectionError::TransportError(e)) => u64::from(e.code) == 0x178,
            Some(quinn::ConnectionError::ConnectionClosed(e)) => u64::from(e.error_code) == 0x178,
            _ => false,
        })
}

pub async fn dial_profile(
    server: SocketAddr,
    tls_spec: &TlsSpec,
    camouflage: &dyn CamouflageStrategy,
    _ech_grease: bool,
    _ech_config_list: Option<&[u8]>,
    server_name_override: Option<&str>,
    limits: Option<&dodo_core::capacity::ClientLimits>,
    protocol: QuicProtocol,
    protector: Option<&dyn dodo_core::SocketProtector>,
) -> Result<(Endpoint, Connection)> {
    ensure_safe_client_tls(server, tls_spec)?;
    let tls = quic_tls::build_client_config(tls_spec, camouflage, false, None)
        .context("build client tls")?;
    let server_name = server_name_override
        .or_else(|| camouflage.sni_hint())
        .unwrap_or("localhost");
    let key = format!("{server}|{server_name}");
    let prefs = crate::persist::load_prefs();
    let legacy = protocol == QuicProtocol::Dodo0
        || (protocol == QuicProtocol::Auto
            && cached_legacy(prefs.quic_legacy_until.get(&key).copied(), epoch_secs()));
    let dial = |legacy: bool| {
        let mut tls = (*tls).clone();
        // Never advertise a protocol whose wire encoding this attempt will not use.
        tls.alpn_protocols = vec![if legacy {
            ALPN_DODO_0.to_vec()
        } else {
            quic_tls::ALPN_H3.to_vec()
        }];
        async move {
            await_stage(
                "quic_handshake",
                server,
                dial_with_config(server, Arc::new(tls), server_name, limits, protector),
            )
            .await
        }
    };
    match dial(legacy).await {
        Err(e) if !legacy && protocol == QuicProtocol::Auto && is_no_alpn(&e) => {
            let result = dial(true).await?;
            let mut prefs = crate::persist::load_prefs();
            prefs
                .quic_legacy_until
                .retain(|_, deadline| *deadline > epoch_secs());
            prefs
                .quic_legacy_until
                .insert(key, epoch_secs().saturating_add(24 * 60 * 60));
            if let Err(e) = crate::persist::write_prefs(&prefs) {
                tracing::warn!(error = %e, "could not remember legacy QUIC peer");
            }
            Ok(result)
        }
        result => result,
    }
}

/// Dial `server` with insecure TLS + env camouflage (dev / stub).
pub async fn dial(server: SocketAddr) -> Result<(Endpoint, Connection)> {
    let camouflage = camouflage_from_env();
    dial_profile(
        server,
        &TlsSpec::default(),
        &*camouflage,
        false,
        None,
        None,
        None,
        QuicProtocol::Auto,
        None,
    )
    .await
}

/// Open a bi stream, send `PING <uuid>\n`, read `PONG`, verify token.
pub async fn ping_roundtrip(conn: &Connection) -> Result<String> {
    Ok(ping_capacity(conn).await?.0)
}

pub async fn ping_capacity(
    conn: &Connection,
) -> Result<(String, Option<dodo_core::capacity::ServerCapabilities>)> {
    let (mut send, mut recv) = conn
        .open_stream(StreamKind::Ping)
        .await
        .context("open ping")?;
    let token = uuid::Uuid::new_v4().to_string();
    crate::flight_recorder::record(
        "protocol_ping",
        serde_json::json!({"ping_id":token,"connection_id":conn.stable_id(),"peer":conn.remote_address(),"transport":conn.mode()}),
    );
    send.write_all(format!("PING {token}\n").as_bytes())
        .await
        .context("write ping")?;
    send.finish().context("finish send")?;
    let data = recv.read_to_end(64 * 1024).await.context("read pong")?;
    let text = String::from_utf8_lossy(&data);
    let caps = dodo_core::capacity::ServerCapabilities::from_pong(&text, &token)?;
    Ok((token, caps))
}

/// Register a session token when the server runs with `--require-session`.
pub async fn session_roundtrip(conn: &Connection, token: &str) -> Result<()> {
    let (mut send, mut recv) = conn
        .open_stream(StreamKind::Auth)
        .await
        .context("open auth")?;
    send.write_all(format!("SESSION {token}\n").as_bytes())
        .await
        .context("write session")?;
    send.finish().context("finish session send")?;
    let data = recv
        .read_to_end(64 * 1024)
        .await
        .context("read session reply")?;
    let text = String::from_utf8_lossy(&data);
    anyhow::ensure!(
        text.contains("SESSION_OK"),
        "session rejected or malformed reply ({} bytes)",
        data.len()
    );
    Ok(())
}

/// Username/password AUTH when the server has `auth.users`.
pub async fn auth_roundtrip(conn: &Connection, username: &str, password: &str) -> Result<()> {
    let (mut send, mut recv) = conn
        .open_stream(StreamKind::Auth)
        .await
        .context("open auth")?;
    // Passwords must not contain spaces/newlines for this line protocol.
    anyhow::ensure!(
        !username.contains(' ') && !password.contains(' ') && !password.contains('\n'),
        "username/password must not contain spaces"
    );
    send.write_all(format!("AUTH {username} {password}\n").as_bytes())
        .await
        .context("write auth")?;
    send.finish().context("finish auth send")?;
    let data = recv
        .read_to_end(64 * 1024)
        .await
        .context("read auth reply")?;
    let text = String::from_utf8_lossy(&data);
    anyhow::ensure!(
        text.contains("AUTH_OK"),
        "auth rejected or malformed reply ({} bytes)",
        data.len()
    );
    Ok(())
}

#[cfg(test)]
mod capacity_tests {
    #[test]
    fn pref_rechecks_h3_after_24h() {
        let now = 1_000_000;
        assert!(super::cached_legacy(Some(now + 86400), now));
        assert!(super::cached_legacy(Some(now + 86400), now + 86399));
        assert!(!super::cached_legacy(Some(now + 86400), now + 86400));
        assert!(!super::cached_legacy(Some(now + 86400), now - 1));
        assert!(!super::cached_legacy(None, now));
        assert!(!super::is_no_alpn(&anyhow::anyhow!(
            "no_application_protocol"
        )));
        assert!(!super::is_no_alpn(&anyhow::Error::new(
            quinn::ConnectionError::TimedOut
        )));
    }

    #[tokio::test]
    async fn legacy_pong_over_quic_selects_240_flows() {
        let (_client, _server, conn, peer) = crate::proxy_test_support::quic_pair(256).await;
        let responder = tokio::spawn(async move {
            let (mut send, mut recv) = peer.accept_bi().await.unwrap();
            let ping = recv.read_to_end(4096).await.unwrap();
            let token = std::str::from_utf8(&ping)
                .unwrap()
                .strip_prefix("PING ")
                .unwrap();
            send.write_all(format!("PONG {token}").as_bytes())
                .await
                .unwrap();
            send.finish().unwrap();
            peer.closed().await;
        });
        let (_, caps) = super::ping_capacity(&conn).await.unwrap();
        assert!(caps.is_none());
        let local = dodo_core::capacity::Resources {
            memory_bytes: 8 * 1024 * 1024 * 1024,
            fd_soft: 4096,
            fd_open: 32,
        };
        assert_eq!(
            dodo_core::capacity::ClientCapacity::default()
                .resolve(&local, caps.as_ref())
                .proxy_flows,
            240
        );
        conn.close(0u32.into(), b"done");
        responder.await.unwrap();
    }

    #[tokio::test]
    async fn await_stage_times_out_per_stage() {
        let server: std::net::SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let err = super::await_stage_for(
            std::time::Duration::from_millis(20),
            "auth",
            server,
            async {
                tokio::time::sleep(std::time::Duration::from_millis(80)).await;
                Ok::<(), anyhow::Error>(())
            },
        )
        .await
        .expect_err("pending stage must time out");
        let msg = format!("{err:#}");
        assert!(msg.contains("timed out"), "{msg}");
        assert!(msg.contains("auth"), "{msg}");
    }

    #[tokio::test]
    async fn await_stage_propagates_inner_error() {
        let server: std::net::SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let err =
            super::await_stage_for(std::time::Duration::from_secs(1), "ping", server, async {
                Err::<(), anyhow::Error>(anyhow::anyhow!("boom"))
            })
            .await
            .expect_err("inner error must surface");
        let msg = format!("{err:#}");
        assert!(msg.contains("ping"), "{msg}");
        assert!(msg.contains("boom"), "{msg}");
    }

    #[test]
    fn ensure_safe_client_tls_refuses_non_loopback_dev_tls() {
        let dev = dodo_core::TlsSpec {
            mode: dodo_core::TlsMode::Dev,
            ..Default::default()
        };
        assert!(super::ensure_safe_client_tls("127.0.0.1:4433".parse().unwrap(), &dev).is_ok());
        assert!(super::ensure_safe_client_tls("[::1]:4433".parse().unwrap(), &dev).is_ok());
        if std::env::var_os("DODO_INSECURE_ALLOW_DEV_TLS").is_none() {
            assert!(
                super::ensure_safe_client_tls("203.0.113.1:4433".parse().unwrap(), &dev).is_err()
            );
        }
        let inline = dodo_core::TlsSpec {
            mode: dodo_core::TlsMode::Inline,
            ca_pem: Some("dummy".into()),
            ..Default::default()
        };
        assert!(
            super::ensure_safe_client_tls("203.0.113.1:4433".parse().unwrap(), &inline).is_ok()
        );
    }
}
