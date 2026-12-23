use dodo_client::{control_server, flight_recorder, persist, quic};
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;
use dodo_core::profile::{ClientProfile, ServerProfile, VerifyOptions, verify_pair};
use dodo_core::{Config, MatchInput, RuleEngine};
use tracing::{info, warn};

#[derive(Parser, Debug)]
#[command(
    name = "dodo-client",
    version = dodo_core::VERSION,
    long_version = dodo_core::LONG_VERSION,
    about = "Dodo Plus userspace tunnel daemon and CLI"
)]
struct Args {
    #[cfg(windows)]
    #[arg(long, group = "windows_mode")]
    service: bool,
    #[cfg(windows)]
    #[arg(long, hide = true, group = "windows_mode")]
    verify_wfp_hold: bool,
    #[cfg(windows)]
    #[arg(long, group = "windows_mode")]
    console: bool,
    #[cfg(windows)]
    #[arg(long, group = "windows_mode")]
    install_service: bool,
    #[cfg(windows)]
    #[arg(long, group = "windows_mode")]
    uninstall_service: bool,
    /// Print example rules config as YAML and exit.
    #[arg(long)]
    print_example_config: bool,

    /// Print example client profile YAML (OpenVPN-like) and exit.
    #[arg(long)]
    print_example_profile: bool,

    /// Validate a client profile YAML (no connect / no TUN).
    #[arg(long)]
    verify_config: Option<PathBuf>,

    /// With `--verify-config`, also check a server profile as a pair.
    #[arg(long)]
    verify_server_config: Option<PathBuf>,

    /// With `--verify-config` and tls.mode=files, require paths to exist.
    #[arg(long)]
    strict_files: bool,

    /// Load an OpenVPN-like client profile YAML (sets remote/rules/helper/dns flags).
    #[arg(long)]
    profile: Option<PathBuf>,

    /// Demo: match a domain against the example rule engine.
    #[arg(long)]
    demo_domain: Option<String>,

    /// Round-trip PING/PONG over QUIC (requires running dodo-server).
    #[arg(long)]
    ping: bool,

    #[arg(long)]
    server: Option<SocketAddr>,

    /// Force quic or tls_tcp; automatic fallback is not part of M1.
    #[arg(long)]
    transport: Option<dodo_core::profile::TransportMode>,
    /// TCP endpoint on the same server IPv4 (required without a dual-transport profile).
    #[arg(long)]
    tls_tcp_remote: Option<SocketAddr>,

    /// Local control endpoint (JSON lines). Default daemon mode when no one-shot flag.
    #[arg(long, default_value = dodo_bridge::control::DEFAULT_CONTROL_ENDPOINT)]
    control_sock: PathBuf,

    /// Helper Unix socket for `create_tun` / SCM_RIGHTS.
    #[arg(long, default_value = "/tmp/dodo-plus-helper.sock")]
    helper_sock: PathBuf,

    /// Skip helper TUN handoff (P1 connect-only behavior).
    #[arg(long)]
    no_helper: bool,

    /// Benchmark only: receive an AF-framed datagram socket via SCM_RIGHTS.
    #[arg(long, hide = true, conflicts_with = "no_tun_pump")]
    tun_mock_pair: Option<PathBuf>,

    /// Apply helper DNS hijack + host route on connect (default off — safe for real utun).
    #[arg(long)]
    apply_netcfg: bool,

    /// Keep tunnel bi-stream for debug_inject/probe instead of pumping real utun.
    #[arg(long)]
    no_tun_pump: bool,

    /// Load rules YAML at startup (default: built-in example).
    #[arg(long)]
    config: Option<PathBuf>,

    /// Local DNS stub for resolve_dns / route_* (e.g. 127.0.0.1:15353). No system hijack.
    #[arg(long)]
    dns_stub: Option<SocketAddr>,

    /// After PING, send `SESSION <token>` (required when server uses `--require-session`).
    #[arg(long)]
    session_token: Option<String>,

    /// AUTH username (overrides profile when set).
    #[arg(long)]
    username: Option<String>,

    /// AUTH password (overrides profile when set). Prefer env `DODO_PASSWORD`.
    #[arg(long)]
    password: Option<String>,

    /// If another client holds this control sock's flock/pidfile, SIGTERM (then SIGKILL) it first.
    #[arg(long, default_value_t = false)]
    replace: bool,
}

fn print_verify(report: &dodo_core::VerifyReport) {
    println!("{}", report.summary);
    for n in &report.notes {
        println!("  note: {n}");
    }
}

async fn run_ping(server: SocketAddr, profile: Option<&ClientProfile>) -> Result<()> {
    if let Some(p) = profile {
        let camouflage = dodo_core::camouflage_parse(&p.camouflage_spec());
        let ech_bytes = p
            .ech
            .config_list_b64
            .as_deref()
            .filter(|s| !s.is_empty())
            .and_then(|s| {
                use base64::Engine;
                base64::engine::general_purpose::STANDARD.decode(s).ok()
            });
        let ech_grease = p.ech.enabled || camouflage.prefer_ech_grease();
        let (_endpoint, conn) = quic::dial_profile(
            p.remote_addr()?,
            &p.tls,
            &*camouflage,
            ech_grease,
            ech_bytes.as_deref(),
            p.sni.as_deref(),
            None,
            p.transport.quic_protocol,
            None,
        )
        .await?;
        let token = quic::ping_roundtrip(&conn).await?;
        println!("ok {token}");
    } else {
        let (_endpoint, conn) = quic::dial(server).await?;
        let token = quic::ping_roundtrip(&conn).await?;
        println!("ok {token}");
    }
    Ok(())
}

fn main() -> Result<()> {
    let args = Args::parse();
    #[cfg(windows)]
    if args.service {
        return dodo_client::win::service::dispatch(move |hooks| {
            tokio::runtime::Runtime::new()?.block_on(run(args, Some(hooks)))
        });
    }
    #[cfg(windows)]
    if args.verify_wfp_hold {
        return dodo_client::win::verify_wfp_hold();
    }
    tokio::runtime::Runtime::new()?.block_on(run(
        args,
        #[cfg(windows)]
        None,
    ))
}

async fn run(
    args: Args,
    #[cfg(windows)] hooks: Option<dodo_client::win::service::Hooks>,
) -> Result<()> {
    use tracing_subscriber::prelude::*;
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "dodo_client=info".into()),
        )
        .finish()
        .with(flight_recorder::DiagnosticLayer)
        .init();

    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("install rustls aws-lc-rs provider");

    #[cfg(windows)]
    {
        use dodo_client::win;
        if args.install_service {
            return win::service::install();
        }
        if args.uninstall_service {
            return win::service::uninstall();
        }
        if args.service
            || (!args.no_helper
                && !args.no_tun_pump
                && !args.ping
                && args.verify_config.is_none()
                && args.demo_domain.is_none()
                && !args.print_example_config
                && !args.print_example_profile)
        {
            win::secure_dir()?;
        }
    }
    flight_recorder::init();
    info!(
        version = dodo_core::VERSION,
        git_sha = dodo_core::GIT_SHA,
        git_dirty = dodo_core::GIT_DIRTY,
        pkg = dodo_core::PKG_VERSION,
        "dodo-client starting"
    );

    if args.print_example_config {
        let yaml = serde_yaml::to_string(&Config::example())?;
        print!("{yaml}");
        return Ok(());
    }

    if args.print_example_profile {
        let yaml = serde_yaml::to_string(&ClientProfile::example())?;
        print!("{yaml}");
        return Ok(());
    }

    if let Some(path) = args.verify_config {
        let opts = VerifyOptions {
            strict_files: args.strict_files,
            base_dir: path.parent().map(std::path::Path::to_path_buf),
        };
        let client = ClientProfile::from_path(&path)
            .with_context(|| format!("load client profile {}", path.display()))?;
        if let Some(server_path) = args.verify_server_config {
            let server = ServerProfile::from_path(&server_path)
                .with_context(|| format!("load server profile {}", server_path.display()))?;
            let report = verify_pair(&server, &client, &opts)?;
            print_verify(&report);
        } else {
            let report = client.verify(&opts)?;
            print_verify(&report);
        }
        return Ok(());
    }

    let mut loaded_profile: Option<ClientProfile> = None;
    let mut profile_yaml: Option<String> = None;
    let mut server = args.server;
    let mut helper_sock = args.helper_sock;
    #[cfg(unix)]
    let mut no_helper = args.no_helper;
    let mut apply_netcfg = args.apply_netcfg
        || std::env::var("DODO_APPLY_NETCFG")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
    #[cfg(unix)]
    let mut no_tun_pump = args.no_tun_pump;
    let mut dns_stub = args.dns_stub.or_else(|| {
        std::env::var("DODO_DNS_STUB")
            .ok()
            .and_then(|s| s.parse().ok())
    });
    let mut initial_config = if let Some(ref p) = args.config {
        Config::from_path(p).with_context(|| format!("load {}", p.display()))?
    } else {
        Config::example()
    };
    let mut tls = dodo_core::TlsSpec {
        mode: dodo_core::TlsMode::Dev,
        ..Default::default()
    };
    let mut camouflage = std::env::var("DODO_CAMOUFLAGE").unwrap_or_else(|_| "noop".into());
    let mut ech_enabled = false;
    let mut ech_config_list_b64 = None;
    let mut sni = None;

    let mut session_token = args
        .session_token
        .or_else(|| {
            std::env::var("DODO_SESSION_TOKEN")
                .ok()
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            let require = std::env::var("DODO_REQUIRE_SESSION")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if require {
                Some(uuid::Uuid::new_v4().to_string())
            } else {
                None
            }
        });
    let mut username = args
        .username
        .or_else(|| std::env::var("DODO_USERNAME").ok());
    let mut password = args
        .password
        .or_else(|| std::env::var("DODO_PASSWORD").ok());
    let mut initial_config_path: Option<PathBuf> = args.config.clone();

    // Prefer explicit --profile; only restore saved profile when --server is not set.
    let profile_arg = args.profile.clone().or_else(|| {
        (args.server.is_none())
            .then(persist::default_profile_path)
            .filter(|p| p.exists())
    });

    let startup_profile = profile_arg
        .as_ref()
        .map(|path| -> Result<_> {
            let raw = std::fs::read_to_string(path)
                .with_context(|| format!("read profile {}", path.display()))?;
            let profile = ClientProfile::from_yaml_str(&raw)
                .with_context(|| format!("load profile {}", path.display()))?;
            #[cfg(windows)]
            if args.service {
                control_server::validate_service_profile(&profile)?;
            }
            let report = profile.verify(&VerifyOptions {
                strict_files: args.strict_files,
                base_dir: path.parent().map(std::path::Path::to_path_buf),
            })?;
            info!(summary = %report.summary, path = %path.display(), "client profile verified");
            Ok((raw, profile))
        })
        .transpose();
    let startup_profile = match startup_profile {
        Ok(profile) => profile,
        Err(error) if args.profile.is_some() => return Err(error),
        Err(_) => {
            warn!("saved profile could not be loaded; import a valid profile before connecting");
            None
        }
    };
    let defer_lookup = !args.ping
        && args.server.is_none()
        && args.tls_tcp_remote.is_none()
        && (cfg!(windows) || args.profile.is_none());
    if let Some((raw, profile)) = startup_profile {
        if !defer_lookup {
            server = args.server.or(Some(profile.remote_addr()?));
        }
        helper_sock = profile.helper_sock.clone();
        #[cfg(unix)]
        {
            no_helper = profile.no_helper;
        }
        apply_netcfg = apply_netcfg || profile.apply_netcfg;
        #[cfg(unix)]
        {
            no_tun_pump = no_tun_pump || profile.no_tun_pump;
        }
        if let Some(ref stub) = profile.dns_stub {
            dns_stub = Some(stub.parse().context("profile dns_stub")?);
        }
        if args.config.is_none() {
            let profile_rules = profile.load_rules().ok();
            let disk = persist::load_disk_rules().ok().flatten();
            initial_config = persist::prefer_rules(profile_rules, disk);
            if persist::default_rules_path().exists() {
                initial_config_path = Some(persist::default_rules_path());
            }
        }
        tls = profile.tls.clone();
        camouflage = profile.camouflage_spec();
        ech_enabled = profile.ech.enabled;
        ech_config_list_b64 = profile.ech.config_list_b64.clone();
        sni = profile.sni.clone();
        if session_token.is_none() {
            session_token = profile.auth.session_token.clone();
        }
        if username.is_none() {
            username = profile.auth.username.clone();
        }
        if password.is_none() {
            password = profile.auth.password.clone();
        }
        profile_yaml = Some(raw);
        loaded_profile = Some(profile);
    }

    // Restore saved AUTH credentials (not stored inside profile YAML), unless dialing an ad-hoc --server without --profile.
    if args.profile.is_some() || args.server.is_none() {
        if let Ok(Some(creds)) = persist::load_credentials() {
            if username.is_none() && !creds.username.is_empty() {
                username = Some(creds.username);
            }
            if password.is_none() && !creds.password.is_empty() {
                password = Some(creds.password);
            }
        }
    }

    // Restore last put_config_yaml rules when no --config (prefer over empty profile).
    if args.config.is_none() {
        let rules_path = persist::default_rules_path();
        if rules_path.exists() {
            match persist::load_disk_rules() {
                Ok(Some(cfg)) => {
                    info!(path = %rules_path.display(), "loaded persisted rules");
                    // The built-in example must not override a saved sync-cloud choice.
                    initial_config = if loaded_profile.is_some() {
                        persist::prefer_rules(Some(initial_config), Some(cfg))
                    } else {
                        cfg
                    };
                    initial_config_path = Some(rules_path);
                }
                Ok(None) => {}
                Err(e) => warn!(error = %e, "persisted rules parse failed"),
            }
        }
    }

    let transport = loaded_profile
        .as_ref()
        .map(|p| p.transport.clone())
        .unwrap_or_default();
    let transport_key = loaded_profile
        .as_ref()
        .map(|p| p.transport_key())
        .unwrap_or_else(|| server.map(|s| s.to_string()).unwrap_or_default());
    let tcp_server = if args.tls_tcp_remote.is_some() {
        args.tls_tcp_remote
    } else if let Some(p) = loaded_profile
        .as_ref()
        .filter(|p| !defer_lookup && p.transport.tls_tcp_remote.is_some())
    {
        Some(p.tls_tcp_addr(server.context("profile has no server")?)?)
    } else {
        args.tls_tcp_remote
    };
    if let Some(tcp) = tcp_server {
        anyhow::ensure!(
            tcp.is_ipv4() && server.is_some_and(|s| tcp.ip() == s.ip()) && tcp.port() != 0,
            "M1 endpoints must use the same IPv4"
        );
    }
    let selected = args
        .transport
        .or_else(|| {
            persist::load_prefs()
                .transport_by_profile
                .get(&transport_key)
                .copied()
        })
        .unwrap_or(transport.mode);
    if !(defer_lookup && loaded_profile.is_some())
        && selected == dodo_core::profile::TransportMode::TlsTcp
    {
        anyhow::ensure!(tcp_server.is_some(), "tls_tcp requires a TCP endpoint");
    }
    if args.ping {
        if selected == dodo_core::profile::TransportMode::TlsTcp {
            let addr = tcp_server.context("missing TCP endpoint")?;
            quic::ensure_safe_client_tls(addr, &tls)?;
            let name = sni.as_deref().unwrap_or("localhost");
            let conn = quic::await_stage(
                "TLS/H2 handshake",
                addr,
                dodo_transport::dial_h2(
                    addr,
                    name,
                    dodo_transport::client_tls(&tls)?,
                    Default::default(),
                ),
            )
            .await?;
            let token = quic::await_stage("ping", addr, quic::ping_roundtrip(&conn)).await?;
            println!("ok {token}");
            conn.close(0u32.into(), b"done");
            return Ok(());
        }
        return run_ping(
            server.context("no_profile: import a profile or pass --server")?,
            loaded_profile.as_ref(),
        )
        .await;
    }

    if let Some(domain) = args.demo_domain {
        let engine = RuleEngine::from_config(&initial_config)?;
        let out = engine.match_route(&MatchInput {
            ip: None,
            domain: Some(&domain),
            country: None,
        });
        info!(domain = %domain, outbound = %out.outbound, "demo match");
        println!("{}", out.outbound);
        return Ok(());
    }

    // Apply after profiles and environment overrides: benchmarks never configure the OS.
    #[cfg(unix)]
    if args.tun_mock_pair.is_some() {
        no_helper = true;
        apply_netcfg = false;
        no_tun_pump = false;
    }
    #[cfg(windows)]
    let (no_helper, no_tun_pump) = (args.no_helper, args.no_tun_pump);
    let cfg = control_server::ControlConfig {
        sock_path: args.control_sock,
        server,
        transport,
        transport_override: args.transport,
        tcp_server,
        transport_key,
        helper_sock,
        no_helper,
        tun_mock_pair: args.tun_mock_pair,
        apply_netcfg,
        no_tun_pump,
        initial_config,
        dns_stub,
        session_token,
        username,
        password,
        tls,
        camouflage,
        ech_enabled,
        ech_config_list_b64,
        sni,
        profile_yaml,
        replace: args.replace,
        initial_config_path,
    };
    #[cfg(windows)]
    if let Some(hooks) = hooks {
        return hooks.run(cfg).await;
    }
    control_server::run(cfg).await
}
