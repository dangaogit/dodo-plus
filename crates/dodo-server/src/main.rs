use dodo_server::{capacity, cloud_rules::LiveCloudRules, datapath};
mod session;
mod session_registry;
mod users;

use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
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
use session::{AuthGate, SharedAuth};
use session_registry::SessionRegistry;

const ADMIN_LINE_LIMIT: usize = 4096;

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

    /// Allow any non-empty SESSION token when running without `--profile` (dev/stub only).
    #[arg(long, default_value_t = false)]
    dev_allow_any_token: bool,

    /// Allow server outbound connections to loopback/private targets (dev/local test harnesses only).
    #[arg(long, default_value_t = false)]
    allow_local_egress: bool,

    /// Allow non-loopback bind without real session auth or production TLS (dev/bench only).
    #[arg(long, default_value_t = false)]
    insecure_allow_unauthenticated: bool,

    /// Max concurrent authenticated peers. Eight enables four-user burst sharing.
    #[arg(long, default_value_t = capacity::DEFAULT_MAX_CLIENTS)]
    max_clients: usize,

    /// Kick a session token (admin sock when running).
    #[arg(long)]
    kick: Option<String>,

    /// Admin Unix socket for session, user and cloud rule commands.
    #[arg(long, default_value = "/tmp/dodo-plus-server-admin.sock")]
    admin_sock: PathBuf,

    /// Validate cloud_rules_file from --profile and request a live broadcast via --admin-sock.
    #[arg(long, default_value_t = false, requires = "profile",
        conflicts_with_all = ["add_user", "remove_user", "enable_user", "disable_user",
            "issue_client_profile", "print_example_config", "verify_config", "kick"])]
    apply_cloud_rules: bool,

    /// Issue a portable client profile YAML (ovpn-like). Requires `--profile` + `--remote`.
    #[arg(long)]
    issue_client_profile: bool,

    /// Public dial address for `--issue-client-profile` (e.g. `vpn.example.com:443`).
    #[arg(long)]
    remote: Option<String>,

    /// Username embedded in issued client profile / for account commands.
    #[arg(long)]
    username: Option<String>,

    /// Password for `--add-user`. Prefer env `DODO_PASSWORD`.
    #[arg(long)]
    password: Option<String>,

    /// Add or replace a user in `auth.users_file` and mark the account online.
    #[arg(long, default_value_t = false)]
    add_user: bool,

    /// Remove a user from `auth.users_file`.
    #[arg(long, default_value_t = false)]
    remove_user: bool,

    /// Mark a user online in `auth.users_file`.
    #[arg(long, default_value_t = false)]
    enable_user: bool,

    /// Mark a user offline in `auth.users_file`. Existing sessions are dropped on reload.
    #[arg(long, default_value_t = false)]
    disable_user: bool,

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

    /// Optional machine session token embedded in issued client profile (or env `DODO_SESSION_TOKEN`).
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

fn write_secret_file_0600(path: &Path, contents: &[u8]) -> Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod 0600 {}", path.display()))?;
    }
    file.write_all(contents)
        .with_context(|| format!("write {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("sync {}", path.display()))?;
    Ok(())
}

#[cfg_attr(not(test), allow(dead_code))]
fn write_profile_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    #[cfg(unix)]
    let target_mode = {
        use std::os::unix::fs::PermissionsExt;
        match std::fs::metadata(path) {
            Ok(meta) => meta.permissions().mode() & 0o640,
            Err(_) => 0o640,
        }
    };
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("server.yaml");
    let tmp_path = parent.join(format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));

    let write_res = (|| -> Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp_path)
            .with_context(|| format!("create temp {}", tmp_path.display()))?;
        file.write_all(contents)
            .with_context(|| format!("write temp {}", tmp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("sync temp {}", tmp_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(target_mode))
                .with_context(|| format!("chmod temp {}", tmp_path.display()))?;
        }
        drop(file);
        std::fs::rename(&tmp_path, path)
            .with_context(|| format!("rename {} -> {}", tmp_path.display(), path.display()))?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

fn resolve_legacy_dodo0(profile: &ServerProfile, raw_yaml: &str) -> Result<bool> {
    let raw: serde_yaml::Value = serde_yaml::from_str(raw_yaml)?;
    let explicit_legacy_dodo0 = raw
        .get("quic")
        .and_then(|q| q.get("legacy_dodo0"))
        .is_some();
    if profile.alpn == "h3" && !explicit_legacy_dodo0 {
        Ok(false)
    } else {
        Ok(profile.quic.legacy_dodo0)
    }
}

fn validate_non_loopback_bind(
    listen: SocketAddr,
    tcp_listen: Option<SocketAddr>,
    require_session: bool,
    auth_gate: Option<&AuthGate>,
    tls_spec: &dodo_core::TlsSpec,
    insecure_allow_unauthenticated: bool,
) -> Result<()> {
    let tls_mode = tls_spec.effective_mode().map_err(anyhow::Error::msg)?;
    let non_loopback =
        !listen.ip().is_loopback() || tcp_listen.is_some_and(|a| !a.ip().is_loopback());
    if non_loopback && !insecure_allow_unauthenticated {
        let has_real_creds = require_session
            && auth_gate.is_some_and(|g| {
                !g.allow_any_token && (!g.users.is_empty() || !g.tokens.is_empty())
            });
        anyhow::ensure!(
            has_real_creds && tls_mode != dodo_core::TlsMode::Dev,
            "refusing non-loopback bind without real session auth credentials and non-dev TLS (pass --insecure-allow-unauthenticated for isolated dev/bench only)"
        );
    }
    Ok(())
}

fn cloud_path(path: &Path, profile: &ServerProfile) -> Option<PathBuf> {
    profile
        .cloud_rules_file
        .as_ref()
        .map(|file| path.parent().unwrap_or(Path::new(".")).join(file))
}

async fn apply_cloud_rules(profile_path: &Path, admin: &Path) -> Result<()> {
    use tokio::io::{AsyncWriteExt, BufReader};
    let profile = ServerProfile::from_path(profile_path)?;
    let path = cloud_path(profile_path, &profile).context("cloud_rules_file not configured")?;
    LiveCloudRules::validate(&path, 1)?;
    let reply = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let mut stream = tokio::net::UnixStream::connect(admin)
            .await
            .with_context(|| format!("connect admin_sock {}", admin.display()))?;
        stream.write_all(b"reload-cloud-rules\n").await?;
        read_bounded_line(&mut BufReader::new(stream), ADMIN_LINE_LIMIT)
            .await?
            .context("admin_sock closed without a response")
    })
    .await
    .context("admin_sock reload timed out")??;
    let detail = reply
        .strip_prefix("ok ")
        .with_context(|| format!("admin_sock reload failed: {reply}"))?;
    println!("ok: {detail}");
    Ok(())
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
    if args.apply_cloud_rules {
        return apply_cloud_rules(
            args.profile.as_deref().context("--profile required")?,
            &args.admin_sock,
        )
        .await;
    }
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

    let user_ops = [
        args.add_user,
        args.remove_user,
        args.enable_user,
        args.disable_user,
    ]
    .into_iter()
    .filter(|on| *on)
    .count();
    if user_ops > 0 {
        anyhow::ensure!(
            user_ops == 1,
            "pass only one of --add-user, --remove-user, --enable-user, --disable-user"
        );
        let path = args
            .profile
            .clone()
            .context("account commands require --profile <server.yaml>")?;
        let username = args
            .username
            .clone()
            .context("account commands require --username")?;
        let password = args
            .password
            .clone()
            .or_else(|| std::env::var("DODO_PASSWORD").ok());
        let op = if args.add_user {
            users::UserOp::Add
        } else if args.remove_user {
            users::UserOp::Remove
        } else if args.enable_user {
            users::UserOp::Enable
        } else {
            users::UserOp::Disable
        };
        let written = users::mutate_users_file(&path, &username, op, password.as_deref())?;
        users::notify_reload(&args.admin_sock);
        println!("ok: updated user {username} → {}", written.display());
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
        let session_token = args.session_token.clone().or_else(|| {
            std::env::var("DODO_SESSION_TOKEN")
                .ok()
                .filter(|s| !s.is_empty())
        });
        let client = issue_client_profile(
            &server,
            IssueClientOpts {
                remote,
                username: args.username.clone(),
                session_token,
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
            write_secret_file_0600(&out, yaml.as_bytes())?;
            println!("ok: wrote {}", out.display());
        } else {
            print!("{yaml}");
        }
        return Ok(());
    }

    if let Some(path) = args.verify_config {
        let opts = VerifyOptions {
            strict_files: args.strict_files,
            base_dir: path.parent().map(Path::to_path_buf),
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
    let mut auth_gate: Option<SharedAuth> = None;
    let mut cloud_rules = LiveCloudRules::default();
    let mut users_path: Option<std::path::PathBuf> = None;
    let mut legacy_dodo0 = true;
    let mut capacity = dodo_core::capacity::ServerCapacity::default();
    let mut egress_spec = dodo_core::ServerEgressSpec::default();
    let mut tls_spec = dodo_core::TlsSpec {
        mode: dodo_core::TlsMode::Dev,
        ..Default::default()
    };

    if let Some(ref path) = args.profile {
        anyhow::ensure!(
            !args.dev_allow_any_token,
            "--dev-allow-any-token cannot be combined with --profile"
        );
        let raw_yaml = std::fs::read_to_string(path)
            .with_context(|| format!("load profile {}", path.display()))?;
        let profile = ServerProfile::from_yaml_str(&raw_yaml)
            .with_context(|| format!("parse profile {}", path.display()))?;
        let opts = VerifyOptions {
            strict_files: args.strict_files,
            base_dir: path.parent().map(Path::to_path_buf),
        };
        let report =
            profile.verify_with_insecure_dev(&opts, args.insecure_allow_unauthenticated)?;
        info!(summary = %report.summary, "server profile verified");
        if let Some(file) = cloud_path(path, &profile) {
            cloud_rules = LiveCloudRules::open(file)?;
        }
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
        egress_spec = profile.egress.clone();
        legacy_dodo0 = resolve_legacy_dodo0(&profile, &raw_yaml)?;
        let base = path.parent().unwrap_or(std::path::Path::new("."));
        let resolved = profile
            .resolve_auth(base)
            .with_context(|| format!("load accounts for {}", path.display()))?;
        users_path = resolved.users_path.clone();
        let enabled = resolved.users.iter().filter(|u| u.enabled).count();
        if args.require_session
            || profile.auth.require_session
            || enabled > 0
            || !resolved.tokens.is_empty()
        {
            require_session = true;
            anyhow::ensure!(
                enabled > 0 || !resolved.tokens.is_empty(),
                "session auth enabled with --profile requires an enabled user and/or auth.tokens"
            );
            auth_gate = Some(SharedAuth::new(AuthGate::from_accounts(
                &resolved.users,
                &resolved.tokens,
            )));
        }
    } else if require_session {
        anyhow::ensure!(
            args.dev_allow_any_token,
            "--require-session without --profile requires --dev-allow-any-token (or use --profile with auth.users/auth.tokens)"
        );
        auth_gate = Some(SharedAuth::new(AuthGate::allow_any()));
    }

    let startup_gate = auth_gate.as_ref().map(SharedAuth::snapshot);
    validate_non_loopback_bind(
        listen,
        tcp_listen,
        require_session,
        startup_gate.as_ref(),
        &tls_spec,
        args.insecure_allow_unauthenticated,
    )?;

    if args.allow_local_egress {
        egress_spec.allow_loopback = true;
        egress_spec.allow_private = true;
    }
    let egress_policy = dodo_core::EgressPolicy::server_from_spec(&egress_spec);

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
    let runtime = capacity::ServerRuntime::with_cloud_rules(
        capacity.resolve_for_clients(&dodo_core::capacity::Resources::detect(), args.max_clients),
        args.max_clients,
        egress_policy,
        Arc::new(cloud_rules),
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
    let raw_udp = std::net::UdpSocket::bind(listen).context("bind")?;
    dodo_transport::tune_udp_socket_buffers(&raw_udp);
    let socket = quic_runtime.wrap_udp_socket(raw_udp)?;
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
    let sessions = SessionRegistry::new(args.max_clients);
    let registry = require_session.then(|| sessions.clone());
    info!(
        version = dodo_core::VERSION,
        git_sha = dodo_core::GIT_SHA,
        git_dirty = dodo_core::GIT_DIRTY,
        %listen,
        tls_tcp_listen = ?tcp_listen,
        ?datapath,
        require_session,
        allow_local_egress = args.allow_local_egress,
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
        quic_reservation_bytes = runtime.limits.quic_reservation_bytes,
        stream_reservation_bytes = runtime.limits.stream_reservation_bytes,
        tcp_data_channels_per_client = runtime.limits.capabilities.max_tcp_channels,
        tcp_transport_connections_total = runtime.limits.max_transport_connections,
        elastic_h2 = require_session && runtime.elastic_enabled(),
        automatic_h2_peak = runtime.channel_target(1),
        connect_fair_after = ?runtime.fair_clients,
        tls_mode = ?tls_spec.mode,
        alpn = "h3", legacy_dodo0,
        "listening"
    );

    let live_users = match (users_path, auth_gate.clone(), registry.clone()) {
        (Some(path), Some(shared), Some(reg)) => {
            let profile = args
                .profile
                .clone()
                .context("users_file requires --profile")?;
            let live = Arc::new(std::sync::Mutex::new(users::LiveUsers::open(
                path, profile, shared, reg,
            )?));
            let watch = live.clone();
            tokio::spawn(async move { users::watch(watch).await });
            Some(live)
        }
        _ => None,
    };

    // Local management remains available for an explicitly configured file even
    // on a dev listener. Only registered session owners may subscribe remotely.
    if require_session || runtime.cloud_rules.is_configured() {
        let admin = args.admin_sock.clone();
        let cloud = runtime.cloud_rules.clone();
        tokio::spawn(async move {
            if let Err(e) = run_admin_sock(admin, sessions, live_users, cloud).await {
                warn!(error = %e, "admin sock exited");
            }
        });
    }

    let preauth_capacity = (args.max_clients * 4).clamp(32, 256);
    let preauth_handshakes = Arc::new(tokio::sync::Semaphore::new(preauth_capacity));
    let preauth_ips = Arc::new(capacity::PreauthIpLimiter::new(8));
    let transport_peers = runtime.transport_connections.clone();
    let mut refused_quic = 0u64;
    let mut refused_tcp = 0u64;
    let mut diagnostic_tick = tokio::time::interval(std::time::Duration::from_secs(15));
    diagnostic_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = diagnostic_tick.tick() => {
                info!(refused_quic, refused_tcp, free_preauth=preauth_handshakes.available_permits(),
                    free_transports=transport_peers.available_permits(),free_sessions=runtime.logical_sessions.available_permits(),
                    fd=?dodo_core::fd_pressure::process_fd_snapshot(),"[DODO-DIAG] server admission snapshot");
            }
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break; };
                let available = preauth_handshakes.available_permits();
                let active_preauth = preauth_capacity.saturating_sub(available);
                let under_load = available * 4 < preauth_capacity * 3 || active_preauth >= 8;
                if under_load && !incoming.remote_address_validated() {
                    let _ = incoming.retry();
                    continue;
                }
                let Some(ip_guard) = preauth_ips.try_acquire(incoming.remote_address().ip()) else {
                    refused_quic = refused_quic.saturating_add(1);
                    incoming.refuse();
                    continue;
                };
                let Ok(preauth_global) = preauth_handshakes.clone().try_acquire_owned() else {
                    refused_quic = refused_quic.saturating_add(1);
                    incoming.refuse();
                    continue;
                };
                let Some(transport_permit) = runtime.try_transport(dodo_core::profile::TransportMode::Quic) else {
                    refused_quic = refused_quic.saturating_add(1);
                    incoming.refuse();
                    continue;
                };
                let preauth_permit = capacity::PreauthPermit::new(preauth_global, ip_guard);
                let preauth_deadline = tokio::time::Instant::now() + session::PREAUTH_TIMEOUT;
                let (reg, gate, runtime) = (registry.clone(), auth_gate.clone(), runtime.clone());
                tokio::spawn(async move {
                    let _transport_permit = transport_permit;
                    if let Err(e) = session::handle_conn_with_preauth(
                        incoming,
                        datapath,
                        reg,
                        gate,
                        runtime,
                        preauth_deadline,
                        Some(preauth_permit),
                    )
                    .await
                    {
                        warn!(error = %e, "QUIC session failed");
                    }
                });
            }
            accepted = async {
                match &tcp { Some(listener) => listener.accept().await, None => std::future::pending().await }
            } => {
                let (stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        warn!(error = %e, "TCP accept failed");
                        if dodo_core::fd_pressure::is_emfile(&e) {
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        }
                        continue;
                    }
                };
                let Some(ip_guard) = preauth_ips.try_acquire(peer_addr.ip()) else {
                    refused_tcp = refused_tcp.saturating_add(1);
                    drop(stream);
                    continue;
                };
                let Ok(preauth_global) = preauth_handshakes.clone().try_acquire_owned() else {
                    refused_tcp = refused_tcp.saturating_add(1);
                    drop(stream);
                    continue;
                };
                let Some(permits) = runtime.try_transport(dodo_core::profile::TransportMode::TlsTcp) else {
                    refused_tcp = refused_tcp.saturating_add(1);
                    drop(stream);
                    continue;
                };
                let preauth_permit = capacity::PreauthPermit::new(preauth_global, ip_guard);
                let preauth_deadline = tokio::time::Instant::now() + session::PREAUTH_TIMEOUT;
                let (reg, gate, runtime) = (registry.clone(), auth_gate.clone(), runtime.clone());
                let tls = tcp_tls.clone().expect("TCP TLS configured");
                tokio::spawn(async move {
                    let limits = dodo_transport::Limits {
                        max_streams: runtime.limits.capabilities.max_bidi_streams,
                        stream_window: runtime.limits.stream_window_bytes,
                        connection_window: 64 * 1024,
                        // Role is unknown before ATTACH/auth; reserve the largest allowed
                        // role's finite frame budget, while retaining preauth byte credit.
                        data_frame_budget: dodo_transport::Limits::data_frame_budget_for_window(
                            runtime.limits.connection_window_bytes,
                        ),
                    };
                    let result = async {
                        let conn = tokio::time::timeout_at(
                            preauth_deadline,
                            dodo_transport::accept_h2_bounded(stream, tls, limits),
                        )
                        .await
                        .context("pre-auth TCP/TLS/H2 handshake timeout")??;
                        for permit in permits { conn.retain_resource_permit(permit)?; }
                        session::handle_session_with_preauth(
                            conn,
                            datapath,
                            reg,
                            gate,
                            runtime,
                            preauth_deadline,
                            Some(preauth_permit),
                        )
                        .await
                    }
                    .await;
                    if let Err(e) = result {
                        warn!(error = %e, "TCP/TLS session failed");
                    }
                });
            }
        }
    }
    Ok(())
}

async fn read_bounded_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> std::io::Result<Option<String>> {
    use tokio::io::AsyncBufReadExt;
    let mut buf = Vec::with_capacity(max_len.min(256));
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return String::from_utf8(buf)
                .map(Some)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e));
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + take > max_len {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "admin line exceeds max length",
                ));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            if buf.ends_with(b"\n") {
                buf.pop();
            }
            if buf.ends_with(b"\r") {
                buf.pop();
            }
            return String::from_utf8(buf)
                .map(Some)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e));
        }
        let len = available.len();
        if buf.len() + len > max_len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "admin line exceeds max length",
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }
}

fn prepare_admin_sock_path(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            anyhow::ensure!(
                !meta.file_type().is_symlink(),
                "refusing to unlink symlink at admin_sock {}",
                path.display()
            );
            anyhow::ensure!(
                !meta.is_dir(),
                "refusing to unlink directory at admin_sock {}",
                path.display()
            );
            std::fs::remove_file(path)
                .with_context(|| format!("remove stale admin_sock {}", path.display()))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("stat admin_sock {}", path.display())),
    }
    Ok(())
}

async fn run_admin_sock(
    path: PathBuf,
    registry: SessionRegistry,
    users: Option<Arc<std::sync::Mutex<users::LiveUsers>>>,
    cloud: Arc<LiveCloudRules>,
) -> Result<()> {
    use tokio::io::{AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;
    prepare_admin_sock_path(&path)?;
    let listener =
        UnixListener::bind(&path).with_context(|| format!("bind admin {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod 0600 {}", path.display()))?;
    }
    info!(path = %path.display(), "admin sock listening");
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                warn!(error = %e, "admin sock accept failed");
                if dodo_core::fd_pressure::is_emfile(&e) {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                continue;
            }
        };
        #[cfg(unix)]
        {
            let expected_uid = unsafe { libc::geteuid() } as u32;
            match stream.peer_cred() {
                Ok(cred) if u32::from(cred.uid()) == 0 || u32::from(cred.uid()) == expected_uid => {
                }
                Ok(cred) => {
                    warn!(
                        peer_uid = cred.uid(),
                        expected_uid, "rejected unauthorized admin_sock peer"
                    );
                    drop(stream);
                    continue;
                }
                Err(e) => {
                    warn!(error = %e, "failed to verify admin_sock peer credentials");
                    drop(stream);
                    continue;
                }
            }
        }
        let reg = registry.clone();
        let users = users.clone();
        let cloud = cloud.clone();
        tokio::spawn(async move {
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::with_capacity(ADMIN_LINE_LIMIT, r);
            while let Ok(Some(line)) = read_bounded_line(&mut reader, ADMIN_LINE_LIMIT).await {
                let mut parts = line.split_whitespace();
                let cmd = parts.next().unwrap_or("");
                let reply = if line == "users"
                    || line == "reload-users"
                    || line.starts_with("user-")
                {
                    match &users {
                        Some(live) => live.lock().expect("users").apply_command(&line),
                        None => "err users_file not configured\n".into(),
                    }
                } else {
                    match cmd {
                    "cloud-rules" => {
                        let snap = cloud.snapshot();
                        format!("rev={} count={} sha256={}\n", snap.revision, snap.rules.len(), snap.sha256)
                    }
                    "reload-cloud-rules" => {
                        let live = cloud.clone();
                        match tokio::task::spawn_blocking(move || live.reload_from_disk()).await {
                            Ok(Ok(snap)) => format!("ok reloaded cloud_rules rev={} count={} sha256={:.12}\n", snap.revision, snap.rules.len(), snap.sha256),
                            Ok(Err(e)) => format!("err {}\n", format!("{e:#}").replace(['\n', '\r'], " ")),
                            Err(e) => format!("err {e}\n"),
                        }
                    }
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
                    _ => "err unknown (list|kick <token>|count|health|metrics|version|users|user-add|user-del|user-on|user-off|reload-users|cloud-rules|reload-cloud-rules)\n".into(),
                }
                };
                if w.write_all(reply.as_bytes()).await.is_err() {
                    break;
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn read_bounded_line_accepts_normal_and_rejects_oversized() {
        use tokio::io::{AsyncWriteExt, BufReader};
        let (mut tx, rx) = tokio::io::duplex(8192);
        let mut reader = BufReader::with_capacity(ADMIN_LINE_LIMIT, rx);
        tx.write_all(b"health\nlist\r\n").await.unwrap();
        assert_eq!(
            read_bounded_line(&mut reader, ADMIN_LINE_LIMIT)
                .await
                .unwrap()
                .as_deref(),
            Some("health")
        );
        assert_eq!(
            read_bounded_line(&mut reader, ADMIN_LINE_LIMIT)
                .await
                .unwrap()
                .as_deref(),
            Some("list")
        );
        let writer = tokio::spawn(async move {
            let _ = tx.write_all(&vec![b'a'; ADMIN_LINE_LIMIT + 1]).await;
        });
        let err = read_bounded_line(&mut reader, ADMIN_LINE_LIMIT)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        let _ = writer.await;
    }

    #[cfg(unix)]
    #[test]
    fn admin_sock_refuses_symlink_and_secret_files_enforce_permissions() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = PathBuf::from(format!(
            "/tmp/dodo-server-main-test-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("real");
        std::fs::write(&target, b"keep").unwrap();
        let link = dir.join("admin.sock");
        symlink(&target, &link).unwrap();
        assert!(prepare_admin_sock_path(&link).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");

        let client_out = dir.join("client.yaml");
        write_secret_file_0600(&client_out, b"secret: 1\n").unwrap();
        let mode = std::fs::metadata(&client_out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let srv_yaml = dir.join("server.yaml");
        std::fs::write(&srv_yaml, b"initial\n").unwrap();
        std::fs::set_permissions(&srv_yaml, std::fs::Permissions::from_mode(0o600)).unwrap();
        write_profile_atomic(&srv_yaml, b"updated\n").unwrap();
        assert_eq!(std::fs::read(&srv_yaml).unwrap(), b"updated\n");
        let mode = std::fs::metadata(&srv_yaml).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        std::fs::set_permissions(&srv_yaml, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_profile_atomic(&srv_yaml, b"capped\n").unwrap();
        let mode = std::fs::metadata(&srv_yaml).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn startup_policy_checks_fail_closed_and_h3_legacy_default() {
        let yaml_h3 = "kind: server\nlisten: 127.0.0.1:4433\nalpn: h3\n";
        let prof = ServerProfile::from_yaml_str(yaml_h3).unwrap();
        assert!(!resolve_legacy_dodo0(&prof, yaml_h3).unwrap());

        let yaml_h3_explicit =
            "kind: server\nlisten: 127.0.0.1:4433\nalpn: h3\nquic:\n  legacy_dodo0: true\n";
        let prof2 = ServerProfile::from_yaml_str(yaml_h3_explicit).unwrap();
        assert!(resolve_legacy_dodo0(&prof2, yaml_h3_explicit).unwrap());

        let dev_tls = dodo_core::TlsSpec::default();
        let any_gate = AuthGate::allow_any();
        let real_gate = AuthGate::from_profile(&dodo_core::ServerAuthSpec {
            require_session: true,
            users_file: None,
            users: vec![],
            tokens: vec!["strong-random-token-123456".into()],
        });
        let prod_tls = dodo_core::TlsSpec {
            mode: dodo_core::TlsMode::Inline,
            cert_pem: Some("cert".into()),
            key_pem: Some("key".into()),
            ..Default::default()
        };
        let pub_addr: SocketAddr = "0.0.0.0:4433".parse().unwrap();
        let loop_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();

        assert!(validate_non_loopback_bind(pub_addr, None, false, None, &dev_tls, false).is_err());
        assert!(
            validate_non_loopback_bind(pub_addr, None, true, Some(&any_gate), &prod_tls, false)
                .is_err()
        );
        assert!(
            validate_non_loopback_bind(pub_addr, None, true, Some(&real_gate), &dev_tls, false)
                .is_err()
        );
        assert!(
            validate_non_loopback_bind(
                loop_addr,
                Some(pub_addr),
                true,
                Some(&real_gate),
                &prod_tls,
                false
            )
            .is_ok()
        );
        assert!(
            validate_non_loopback_bind(pub_addr, None, true, Some(&real_gate), &prod_tls, false)
                .is_ok()
        );
        assert!(validate_non_loopback_bind(pub_addr, None, false, None, &dev_tls, true).is_ok());
    }
}
