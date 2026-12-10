use dodo_server::{capacity, datapath};
mod session;
mod session_registry;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use dodo_core::profile::{
    ClientProfile, IssueClientOpts, ServerProfile, VerifyOptions, client_profile_to_yaml,
    issue_client_profile, verify_pair,
};
use dodo_core::quic_tls::{server_config_from_cert_key, server_material_from_spec};
use quinn::{Endpoint, ServerConfig as QuinnServerConfig};
use tracing::{info, warn};

use datapath::DatapathMode;
use session::AuthGate;
use session_registry::SessionRegistry;

#[derive(Parser, Debug)]
#[command(
    name = "dodo-server",
    version = dodo_core::VERSION,
    long_version = dodo_core::LONG_VERSION,
    about = "Dodo Plus QUIC server"
)]
struct Args {
    /// Listen address. Default localhost; use `0.0.0.0:4433` for Docker/host bind.
    #[arg(long, default_value = "127.0.0.1:4433")]
    listen: SocketAddr,

    /// Optional TCP/TLS HTTP/2 listener (for example 0.0.0.0:8443).
    #[arg(long)]
    tls_tcp_listen: Option<SocketAddr>,

    /// Tunnel IP datapath: `echo` (P3 debug) or `udp` (IPv4/UDP egress). Default: udp.
    #[arg(long, value_enum, default_value_t = DatapathMode::Udp)]
    datapath: DatapathMode,

    /// Print example server profile YAML and exit.
    #[arg(long)]
    print_example_config: bool,

    /// Validate a server profile YAML (no bind / no network). OpenVPN-like dry-run.
    #[arg(long)]
    verify_config: Option<PathBuf>,

    /// With `--verify-config`, also check a client profile as a pair (ports/ALPN).
    #[arg(long)]
    verify_client_config: Option<PathBuf>,

    /// Load an OpenVPN-like server profile YAML (sets listen/datapath/tls/auth when starting).
    #[arg(long)]
    profile: Option<PathBuf>,

    /// With `--verify-config` and tls.mode=files, require cert/key paths to exist.
    #[arg(long)]
    strict_files: bool,

    /// Require AUTH/SESSION after PING (multi-client registry).
    #[arg(long, default_value_t = false)]
    require_session: bool,

    /// Max concurrent peers, including unauthenticated handshakes.
    #[arg(long, default_value_t = 8)]
    max_clients: usize,

    /// Kick a session token (admin sock when running).
    #[arg(long)]
    kick: Option<String>,

    /// Admin Unix sock for `list` / `kick <token>` lines.
    #[arg(long, default_value = "/tmp/dodo-plus-server-admin.sock")]
    admin_sock: PathBuf,

    /// Issue a portable client profile YAML (ovpn-like). Requires `--profile` + `--remote`.
    #[arg(long)]
    issue_client_profile: bool,

    /// Public dial address for `--issue-client-profile` (e.g. `vpn.example.com:443`).
    #[arg(long)]
    remote: Option<String>,

    /// Username embedded in issued client profile / for `--add-user`.
    #[arg(long)]
    username: Option<String>,

    /// Password for `--add-user` (hashed into server profile). Prefer env `DODO_PASSWORD`.
    #[arg(long)]
    password: Option<String>,

    /// Add/update `auth.users` in `--profile` then write back (needs `--username` + password).
    #[arg(long, default_value_t = false)]
    add_user: bool,

    /// CA PEM file for issued client (overrides server tls.ca / tls.ca_pem).
    #[arg(long)]
    ca: Option<PathBuf>,

    /// SNI / camouflage hostname for issued client.
    #[arg(long)]
    sni: Option<String>,

    /// Write issued client YAML here (default: stdout).
    #[arg(long, short = 'o')]
    out: Option<PathBuf>,

    /// Helper sock path embedded in issued client profile.
    #[arg(long, default_value = "/var/run/dodo-plus/helper.sock")]
    helper_sock: PathBuf,

    /// Optional machine session token embedded in issued client profile.
    #[arg(long)]
    session_token: Option<String>,

    /// Embed `no_helper: true` in issued profile (lab / CLI without TUN).
    #[arg(long, default_value_t = false)]
    no_helper: bool,
}

fn print_verify(report: &dodo_core::VerifyReport) {
    println!("{}", report.summary);
    for n in &report.notes {
        println!("  note: {n}");
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "dodo_server=info".into()),
        )
        .init();

    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("rustls aws-lc-rs");

    let args = Args::parse();
    info!(
        version = dodo_core::VERSION,
        git_sha = dodo_core::GIT_SHA,
        git_dirty = dodo_core::GIT_DIRTY,
        pkg = dodo_core::PKG_VERSION,
        "dodo-server starting"
    );

    if args.print_example_config {
        let yaml = serde_yaml::to_string(&ServerProfile::example())?;
        print!("{yaml}");
        return Ok(());
    }

    if args.add_user {
        let path = args
            .profile
            .clone()
            .context("--add-user requires --profile <server.yaml>")?;
        let username = args
            .username
            .clone()
            .context("--add-user requires --username")?;
        let password = args
            .password
            .clone()
            .or_else(|| std::env::var("DODO_PASSWORD").ok())
            .context("--add-user requires --password or DODO_PASSWORD")?;
        let mut server =
            ServerProfile::from_path(&path).with_context(|| format!("load {}", path.display()))?;
        let hash = dodo_core::hash_password(&password).context("hash password")?;
        server.upsert_user(&username, hash);
        let yaml = serde_yaml::to_string(&server)?;
        std::fs::write(&path, yaml).with_context(|| format!("write {}", path.display()))?;
        println!("ok: added user {username} → {}", path.display());
        if !args.issue_client_profile {
            return Ok(());
        }
    }

    if args.issue_client_profile {
        let path = args
            .profile
            .clone()
            .context("--issue-client-profile requires --profile <server.yaml>")?;
        let remote = args
            .remote
            .clone()
            .context("--issue-client-profile requires --remote host:port")?;
        let server =
            ServerProfile::from_path(&path).with_context(|| format!("load {}", path.display()))?;
        let ca_pem = match args.ca.as_ref() {
            Some(p) => {
                Some(std::fs::read_to_string(p).with_context(|| format!("read {}", p.display()))?)
            }
            None => None,
        };
        let client = issue_client_profile(
            &server,
            IssueClientOpts {
                remote,
                username: args.username.clone(),
                session_token: args.session_token.clone(),
                sni: args.sni.clone(),
                camouflage: None,
                ca_pem,
                helper_sock: args.helper_sock.clone(),
                apply_netcfg: false,
                no_helper: args.no_helper,
                no_tun_pump: args.no_helper,
                dns_stub: None,
                rules: None,
            },
        )?;
        let yaml = client_profile_to_yaml(&client)?;
        if let Some(out) = args.out {
            std::fs::write(&out, &yaml).with_context(|| format!("write {}", out.display()))?;
            println!("ok: wrote {}", out.display());
        } else {
            print!("{yaml}");
        }
        return Ok(());
    }

    if let Some(path) = args.verify_config {
        let opts = VerifyOptions {
            strict_files: args.strict_files,
        };
        let server = ServerProfile::from_path(&path)
            .with_context(|| format!("load server profile {}", path.display()))?;
        if let Some(client_path) = args.verify_client_config {
            let client = ClientProfile::from_path(&client_path)
                .with_context(|| format!("load client profile {}", client_path.display()))?;
            let report = verify_pair(&server, &client, &opts)?;
            print_verify(&report);
        } else {
            let report = server.verify(&opts)?;
            print_verify(&report);
        }
        return Ok(());
    }

    let mut listen = args.listen;
    let mut tcp_listen = args.tls_tcp_listen;
    let mut datapath = args.datapath;
    let mut require_session = args.require_session;
    let mut auth_gate: Option<AuthGate> = None;
    let mut legacy_dodo0 = true;
    let mut capacity = dodo_core::capacity::ServerCapacity::default();
    let mut tls_spec = dodo_core::TlsSpec {
        mode: dodo_core::TlsMode::Dev,
        ..Default::default()
    };

    if let Some(ref path) = args.profile {
        let profile = ServerProfile::from_path(path)
            .with_context(|| format!("load profile {}", path.display()))?;
        let opts = VerifyOptions {
            strict_files: args.strict_files,
        };
        let report = profile.verify(&opts)?;
        info!(summary = %report.summary, "server profile verified");
        listen = profile.listen_addr()?;
        if tcp_listen.is_none() {
            tcp_listen = profile
                .tls_tcp
                .as_ref()
                .map(|p| p.listen.parse())
                .transpose()
                .context("tls_tcp.listen")?;
        }
        datapath = match profile.datapath {
            dodo_core::Datapath::Echo => DatapathMode::Echo,
            dodo_core::Datapath::Udp => DatapathMode::Udp,
        };
        tls_spec = profile.tls.clone();
        capacity = profile.capacity.clone();
        legacy_dodo0 = profile.quic.legacy_dodo0;
        if profile.auth.require_session {
            require_session = true;
            auth_gate = Some(AuthGate::from_profile(&profile.auth));
        }
    }

    let material = server_material_from_spec(&tls_spec).context("tls material")?;
    let mut tls =
        (*server_config_from_cert_key(material.cert_chain, material.key).context("tls")?).clone();
    tls.alpn_protocols = dodo_core::quic_tls::server_alpns(legacy_dodo0);
    let tls = std::sync::Arc::new(tls);
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        std::time::Duration::from_secs(120).try_into().unwrap(),
    ));
    transport.keep_alive_interval(Some(std::time::Duration::from_secs(15)));
    // Existing environment knobs remain fallback overrides for omitted YAML fields.
    if capacity.max_bidi_streams.is_none() && std::env::var_os("DODO_QUIC_MAX_BIDI").is_some() {
        capacity.max_bidi_streams = Some(dodo_core::quic_limits::quic_max_bidi_streams());
    }
    if capacity.stream_window_kib.is_none() && std::env::var_os("DODO_QUIC_STREAM_WINDOW").is_some()
    {
        capacity.stream_window_kib =
            Some(dodo_core::quic_limits::quic_stream_window_bytes() / 1024);
    }
    capacity.validate()?;
    let runtime = capacity::ServerRuntime::with_clients(
        capacity.resolve_for_clients(&dodo_core::capacity::Resources::detect(), args.max_clients),
        args.max_clients,
    );
    anyhow::ensure!(
        runtime.limits.max_tcp_connections > 0
            && runtime.limits.max_transport_connections > 0
            && runtime.limits.max_tunnel_streams > 0,
        "insufficient FD/memory headroom for TCP egress"
    );
    dodo_core::quic_limits::apply_transport_limits(
        &mut transport,
        runtime.limits.capabilities.max_bidi_streams,
        runtime.limits.stream_window_bytes,
        runtime.limits.connection_window_bytes,
    );
    let mut server_cfg = QuinnServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).context("quic server config")?,
    ));
    server_cfg.transport_config(Arc::new(transport));

    let tcp = match tcp_listen {
        Some(addr) => Some(
            tokio::net::TcpListener::bind(addr)
                .await
                .context("bind TCP/TLS listener")?,
        ),
        None => None,
    };
    let tcp_tls = if tcp.is_some() {
        Some(dodo_transport::server_tls(&tls_spec)?)
    } else {
        None
    };
    let quic_runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
    let socket =
        quic_runtime.wrap_udp_socket(std::net::UdpSocket::bind(listen).context("bind")?)?;
    info!(
        max_gso_segments = socket.max_transmit_segments(),
        "QUIC UDP socket capabilities"
    );
    let endpoint = Endpoint::new_with_abstract_socket(
        Default::default(),
        Some(server_cfg),
        socket,
        quic_runtime,
    )?;
    let registry = if require_session {
        Some(SessionRegistry::new(args.max_clients))
    } else {
        None
    };
    if require_session && auth_gate.is_none() {
        // CLI-only require-session: legacy allow-any token (stub scripts).
        auth_gate = Some(AuthGate::allow_any());
    }
    info!(
        version = dodo_core::VERSION,
        git_sha = dodo_core::GIT_SHA,
        git_dirty = dodo_core::GIT_DIRTY,
        %listen,
        tls_tcp_listen = ?tcp_listen,
        ?datapath,
        require_session,
        max_clients = args.max_clients,
        max_bidi = runtime.limits.capabilities.max_bidi_streams,
        proxy_flows_per_client = runtime.limits.capabilities.max_proxy_flows,
        tcp_connections_total = runtime.limits.max_tcp_connections,
        outbound_sockets_total = runtime.limits.max_outbound_sockets,
        dns_pending_total = runtime.limits.max_dns_pending,
        tunnel_streams_total = runtime.limits.max_tunnel_streams,
        reply_queue_packets = runtime.limits.reply_queue_packets,
        memory_envelope_bytes = runtime.limits.resources.memory_envelope_bytes,
        transport_memory_bytes = runtime.limits.resources.transport_memory_bytes,
        outbound_memory_bytes = runtime.limits.resources.outbound_memory_bytes,
        stream_memory_bytes = runtime.limits.resources.stream_memory_bytes,
        stream_window_bytes = runtime.limits.stream_window_bytes,
        connection_window_bytes = runtime.limits.connection_window_bytes,
        transport_reservation_bytes = runtime.limits.transport_reservation_bytes,
        stream_reservation_bytes = runtime.limits.stream_reservation_bytes,
        tcp_data_channels_per_client = runtime.limits.capabilities.max_tcp_channels,
        tcp_transport_connections_total = runtime.limits.max_transport_connections,
        tls_mode = ?tls_spec.mode,
        alpn = "h3", legacy_dodo0,
        "listening"
    );

    if let Some(ref reg) = registry {
        let admin = args.admin_sock.clone();
        let reg = reg.clone();
        tokio::spawn(async move {
            if let Err(e) = run_admin_sock(admin, reg).await {
                warn!(error = %e, "admin sock exited");
            }
        });
    }

    let peers = Arc::new(tokio::sync::Semaphore::new(args.max_clients.max(1)));
    let transport_peers = runtime.transport_connections.clone();
    let mut refused_quic = 0u64;
    let mut refused_tcp = 0u64;
    let mut diagnostic_tick = tokio::time::interval(std::time::Duration::from_secs(15));
    diagnostic_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = diagnostic_tick.tick() => {
                info!(refused_quic, refused_tcp, free_clients=peers.available_permits(),
                    free_transports=transport_peers.available_permits(),free_sessions=runtime.logical_sessions.available_permits(),
                    fd=?dodo_core::fd_pressure::process_fd_snapshot(),"[DODO-DIAG] server admission snapshot");
            }
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break; };
                let Ok(transport_permit) = transport_peers.clone().try_acquire_owned() else { refused_quic=refused_quic.saturating_add(1); incoming.refuse(); continue; };
                let Ok(permit) = peers.clone().try_acquire_owned() else { refused_quic=refused_quic.saturating_add(1); incoming.refuse(); continue; };
                let (reg, gate, runtime) = (registry.clone(), auth_gate.clone(), runtime.clone());
                tokio::spawn(async move {
                    let _permit = (permit, transport_permit);
                    if let Err(e) = session::handle_conn(incoming, datapath, reg, gate, runtime).await { warn!(error = %e, "QUIC session failed"); }
                });
            }
            accepted = async {
                match &tcp { Some(listener) => listener.accept().await, None => std::future::pending().await }
            } => {
                let (stream, _) = accepted.context("TCP accept")?;
                let Ok(permit) = transport_peers.clone().try_acquire_owned() else { refused_tcp=refused_tcp.saturating_add(1); drop(stream); continue; };
                let (reg, gate, runtime) = (registry.clone(), auth_gate.clone(), runtime.clone());
                let tls = tcp_tls.clone().expect("TCP TLS configured");
                tokio::spawn(async move {
                    let limits = dodo_transport::Limits { max_streams: runtime.limits.capabilities.max_bidi_streams,
                        stream_window: runtime.limits.stream_window_bytes, connection_window: 64 * 1024,
                        // Role is unknown before ATTACH/auth; reserve the largest allowed
                        // role's finite frame budget, while retaining preauth byte credit.
                        data_frame_budget: dodo_transport::Limits::data_frame_budget_for_window(runtime.limits.connection_window_bytes) };
                    let result = async {
                        let conn = dodo_transport::accept_h2_bounded(stream, tls, limits).await?;
                        conn.retain_resource_permit(permit)?;
                        session::handle_session(conn, datapath, reg, gate, runtime).await
                    }.await;
                    if let Err(e) = result { warn!(error = %e, "TCP/TLS session failed"); }
                });
            }
        }
    }
    Ok(())
}

async fn run_admin_sock(path: PathBuf, registry: SessionRegistry) -> Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;
    let _ = std::fs::remove_file(&path);
    let listener =
        UnixListener::bind(&path).with_context(|| format!("bind admin {}", path.display()))?;
    info!(path = %path.display(), "admin sock listening (list|kick <token>)");
    loop {
        let (stream, _) = listener.accept().await?;
        let reg = registry.clone();
        tokio::spawn(async move {
            let (r, mut w) = stream.into_split();
            let mut lines = BufReader::new(r).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let mut parts = line.split_whitespace();
                let cmd = parts.next().unwrap_or("");
                let reply = match cmd {
                    "list" => {
                        let list = reg.list();
                        list.iter()
                            .map(|s| format!("{} {}", s.token, s.remote))
                            .collect::<Vec<_>>()
                            .join("\n")
                            + "\n"
                    }
                    "kick" => {
                        let tok = parts.next().unwrap_or("");
                        match reg.kick(tok) {
                            Ok(info) => format!("kicked {} {}\n", info.token, info.remote),
                            Err(e) => format!("err {e}\n"),
                        }
                    }
                    "count" => format!("{}\n", reg.len()),
                    "health" => "ok\n".into(),
                    "version" => format!("{}\n", dodo_core::LONG_VERSION),
                    "metrics" => {
                        format!(
                            "# dodo_version {}\n# dodo_git_sha {}\n# TYPE dodo_sessions_active gauge\ndodo_sessions_active {}\n{}",
                            dodo_core::VERSION,
                            dodo_core::GIT_SHA,
                            reg.len(),
                            dodo_core::prometheus_fd_metrics()
                        )
                    }
                    _ => "err unknown (list|kick <token>|count|health|metrics|version)\n".into(),
                };
                let _ = w.write_all(reply.as_bytes()).await;
            }
        });
    }
}
