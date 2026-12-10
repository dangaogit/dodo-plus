//! JSON-line helper protocol server over a Unix stream socket.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use dodo_bridge::helper::{HELPER_VERSION, HelperRequest, HelperResponse, helper_op_cap};
use dodo_bridge::lifecycle::{self, InstanceLock};
use tracing::{info, warn};

use crate::fdpass::send_fd;
use crate::netcfg::{self, NetcfgState};

const MOCK_TUN_NAME: &str = "mock0";

#[derive(Debug, Default)]
struct HelperSession {
    last_tun: Option<String>,
    /// Keep a live FD so closing the client's copy alone cannot destroy utun mid-session.
    /// Cleared on `destroy_tun` / next `create_tun`.
    tun_fd: Option<OwnedFd>,
    /// `dodo-client` pid that applied Capture. Watcher `reset_all`s when it dies.
    owner_pid: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub sock_path: PathBuf,
    pub mock_tun: bool,
    /// When running as root (e.g. via osascript / LaunchDaemon), chown the sock
    /// so unprivileged `dodo-client` can connect. Falls back to `SUDO_UID`/`SUDO_GID`,
    /// then macOS `/dev/console` owner.
    pub reown_uid: Option<u32>,
    pub reown_gid: Option<u32>,
    /// If true, SIGTERM (then SIGKILL) the previous helper recorded in the pidfile
    /// before acquiring the instance lock.
    pub replace: bool,
    /// Peer UIDs allowed to connect (`DODO_HELPER_ALLOW_UIDS`). Empty = open.
    pub allow_uids: Vec<u32>,
    /// Caps this helper grants (`DODO_HELPER_CAPS` filter of `helper_caps()`).
    pub granted_caps: Vec<String>,
    /// Unix sock mode after bind/reown (e.g. `0o660`).
    pub sock_mode: u32,
}

/// Unlinks the Unix sock path on drop (including process exit via RAII).
struct SockGuard(PathBuf);

impl Drop for SockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Bind, chmod `0o600`, and serve forever.
pub fn run_server(cfg: ServerConfig) -> Result<()> {
    // Parent dir must exist before lock/pid/sock files under e.g. `/var/run/dodo-plus/`.
    ensure_sock_parent(&cfg.sock_path)?;

    if cfg.replace {
        if let Some(pid) = lifecycle::read_pidfile(&cfg.sock_path)? {
            warn!(pid, "replace: terminating previous helper");
            lifecycle::terminate_pid(pid, lifecycle::HELPER_REPLACE_GRACE_MS);
        }
    }

    let _lock = match InstanceLock::try_acquire(&cfg.sock_path) {
        Ok(l) => l,
        Err(e) if !cfg.replace => return Err(e),
        Err(_) => {
            if let Some(pid) = lifecycle::read_pidfile(&cfg.sock_path)? {
                warn!(pid, "replace: retry terminate after lock failure");
                lifecycle::terminate_pid(pid, lifecycle::HELPER_REPLACE_GRACE_MS);
            }
            InstanceLock::try_acquire(&cfg.sock_path)?
        }
    };

    if cfg.sock_path.exists() {
        fs::remove_file(&cfg.sock_path)
            .with_context(|| format!("remove stale sock {}", cfg.sock_path.display()))?;
    }

    let listener = UnixListener::bind(&cfg.sock_path)
        .with_context(|| format!("bind {}", cfg.sock_path.display()))?;
    let _sock_guard = SockGuard(cfg.sock_path.clone());
    let mode = if cfg.sock_mode == 0 {
        0o600
    } else {
        cfg.sock_mode
    };
    fs::set_permissions(&cfg.sock_path, fs::Permissions::from_mode(mode))
        .with_context(|| format!("chmod {}", cfg.sock_path.display()))?;
    // Root helper must re-own the sock to the userspace client owner.
    reown_helper_sock(&cfg.sock_path, cfg.reown_uid, cfg.reown_gid)?;
    // Re-apply mode after chown (some platforms reset bits).
    fs::set_permissions(&cfg.sock_path, fs::Permissions::from_mode(mode))
        .with_context(|| format!("chmod after reown {}", cfg.sock_path.display()))?;

    info!(
        version = dodo_core::VERSION,
        git_sha = dodo_core::GIT_SHA,
        git_dirty = dodo_core::GIT_DIRTY,
        path = %cfg.sock_path.display(),
        mock_tun = cfg.mock_tun,
        replace = cfg.replace,
        "dodo-helper listening"
    );

    let netcfg = Arc::new(Mutex::new(NetcfgState::new(cfg.mock_tun)));
    let session = Arc::new(Mutex::new(HelperSession::default()));
    {
        let mut st = netcfg.lock().expect("netcfg lock");
        if let Err(e) = netcfg::recover_leftover_capture(&mut st) {
            warn!(error = %e, "recover leftover capture failed");
        }
    }

    // Client SIGKILL cannot call reset_netcfg. Reclaim Capture when the owner pid exits.
    {
        let netcfg_w = Arc::clone(&netcfg);
        let session_w = Arc::clone(&session);
        thread::spawn(move || {
            loop {
                thread::sleep(Duration::from_millis(400));
                if reclaim_if_owner_dead(&netcfg_w, &session_w) {
                    info!("reclaimed leftover capture after client death");
                }
            }
        });
    }

    // SIGTERM/SIGINT → reset netcfg + unlink sock/lock/pid (exit skips Drop).
    let netcfg_for_signal = Arc::clone(&netcfg);
    let sock_for_signal = cfg.sock_path.clone();
    ctrlc::set_handler(move || {
        info!("signal: reset_all + exit");
        if let Ok(mut st) = netcfg_for_signal.lock() {
            let _ = netcfg::reset_all(&mut st);
        }
        let _ = fs::remove_file(&sock_for_signal);
        let _ = fs::remove_file(lifecycle::pid_path(&sock_for_signal));
        let _ = fs::remove_file(lifecycle::lock_path(&sock_for_signal));
        std::process::exit(0);
    })
    .context("install ctrlc handler")?;

    loop {
        let (stream, _) = listener.accept().context("accept")?;
        if let Err(e) = authorize_stream(&stream, &cfg.allow_uids) {
            warn!(error = %e, "helper peer rejected");
            continue;
        }
        let netcfg = Arc::clone(&netcfg);
        let session = Arc::clone(&session);
        let caps = cfg.granted_caps.clone();
        let mock_tun = cfg.mock_tun;
        thread::spawn(move || {
            if let Err(e) = handle_conn(stream, mock_tun, netcfg, session, &caps) {
                warn!(error = %e, "helper connection error");
            }
        });
    }
}

/// True when Capture was dirty and the owning client is gone — DNS/routes cleared.
fn reclaim_if_owner_dead(netcfg: &Mutex<NetcfgState>, session: &Mutex<HelperSession>) -> bool {
    let pid = match session.lock() {
        Ok(s) => s.owner_pid,
        Err(_) => return false,
    };
    let Some(pid) = pid else {
        return false;
    };
    if crate::peercred::pid_alive(pid) {
        return false;
    }
    info!(pid, "owner client gone; reset_all");
    if let Ok(mut st) = netcfg.lock() {
        if let Err(e) = netcfg::reset_all(&mut st) {
            warn!(error = %e, pid, "reset_all after owner death failed");
        }
    }
    if let Ok(mut sess) = session.lock() {
        sess.tun_fd = None;
        sess.last_tun = None;
        sess.owner_pid = None;
    }
    true
}

fn remember_owner(session: &Mutex<HelperSession>, pid: Option<u32>) {
    let Some(pid) = pid else {
        return;
    };
    if let Ok(mut s) = session.lock() {
        s.owner_pid = Some(pid);
    }
}

fn authorize_stream(stream: &UnixStream, allow_uids: &[u32]) -> Result<()> {
    if allow_uids.is_empty() {
        return Ok(());
    }
    use std::os::fd::AsRawFd;
    let cred = crate::peercred::peer_cred_raw(stream.as_raw_fd())
        .map_err(|e| anyhow::anyhow!("peer cred: {e}"))?;
    crate::peercred::authorize(&cred, allow_uids).map_err(|e| anyhow::anyhow!("{e}"))?;
    info!(uid = cred.uid, gid = cred.gid, "helper peer authorized");
    Ok(())
}

fn ensure_sock_parent(sock: &Path) -> Result<()> {
    if let Some(parent) = sock.parent() {
        if !parent.as_os_str().is_empty() && parent != Path::new("/") {
            fs::create_dir_all(parent)
                .with_context(|| format!("create helper sock parent {}", parent.display()))?;
        }
    }
    Ok(())
}

/// Owner of `/dev/console` (logged-in GUI user). Used by LaunchDaemon when
/// `--reown-uid` / `SUDO_UID` are absent.
fn console_user_ids() -> Option<(u32, u32)> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::metadata("/dev/console").ok()?;
        let uid = meta.uid();
        let gid = meta.gid();
        if uid == 0 {
            return None;
        }
        Some((uid, gid))
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// If euid is root, chown sock to explicit uid/gid, else `SUDO_UID`/`SUDO_GID`,
/// else macOS console user (LaunchDaemon).
fn reown_helper_sock(path: &Path, reown_uid: Option<u32>, reown_gid: Option<u32>) -> Result<()> {
    let euid = unsafe { libc::geteuid() };
    if euid != 0 {
        return Ok(());
    }

    let console = console_user_ids();
    let uid = reown_uid
        .or_else(|| std::env::var("SUDO_UID").ok().and_then(|s| s.parse().ok()))
        .or_else(|| console.map(|(u, _)| u));
    let gid = reown_gid
        .or_else(|| std::env::var("SUDO_GID").ok().and_then(|s| s.parse().ok()))
        .or_else(|| console.map(|(_, g)| g));

    let (Some(uid), Some(gid)) = (uid, gid) else {
        warn!(
            path = %path.display(),
            "root helper sock remains root-owned (pass --reown-uid/--reown-gid, use sudo, or log in at console)"
        );
        return Ok(());
    };

    let c_path = {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::CString::new(path.as_os_str().as_bytes()).context("sock path for chown")?
    };
    let rc = unsafe { libc::chown(c_path.as_ptr(), uid, gid) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("chown {} to uid={uid} gid={gid}", path.display()));
    }
    info!(uid, gid, path = %path.display(), "re-owned helper sock for userspace client");
    Ok(())
}

fn handle_conn(
    stream: UnixStream,
    mock_tun: bool,
    netcfg: Arc<Mutex<NetcfgState>>,
    session: Arc<Mutex<HelperSession>>,
    granted_caps: &[String],
) -> Result<()> {
    let peer_pid = crate::peercred::peer_cred_raw(stream.as_raw_fd())
        .ok()
        .and_then(|c| c.pid);
    let _ = reclaim_if_owner_dead(&netcfg, &session);

    let mut reader = BufReader::new(stream.try_clone().context("clone stream")?);
    let mut writer = stream;
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).context("read request line")?;
        if n == 0 {
            return Ok(());
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: HelperRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                write_response(
                    &mut writer,
                    &HelperResponse::Error {
                        code: "bad_request".into(),
                        message: e.to_string(),
                    },
                )?;
                continue;
            }
        };

        if let Some(cap) = helper_op_cap(&req) {
            if !granted_caps.iter().any(|c| c == cap) {
                write_response(
                    &mut writer,
                    &HelperResponse::Error {
                        code: "cap_denied".into(),
                        message: format!("op requires cap `{cap}` (not granted)"),
                    },
                )?;
                continue;
            }
        }

        match req {
            HelperRequest::Hello { helper } => {
                if helper != HELPER_VERSION {
                    write_response(
                        &mut writer,
                        &HelperResponse::Error {
                            code: "version_mismatch".into(),
                            message: format!("expected helper {HELPER_VERSION}, got {helper}"),
                        },
                    )?;
                    continue;
                }
                write_response(
                    &mut writer,
                    &HelperResponse::HelloOk {
                        helper: HELPER_VERSION,
                        caps: granted_caps.to_vec(),
                        version: Some(dodo_core::VERSION.into()),
                        git_sha: Some(dodo_core::GIT_SHA.into()),
                    },
                )?;
            }
            HelperRequest::Ping => {
                write_response(&mut writer, &HelperResponse::Pong)?;
            }
            HelperRequest::CreateTun { mtu } => {
                remember_owner(&session, peer_pid);
                {
                    let mut st = netcfg.lock().expect("netcfg lock");
                    if !st.dns.is_empty() || !st.routes.is_empty() {
                        info!("create_tun: dirty netcfg, reset_all first");
                        if let Err(e) = netcfg::reset_all(&mut st) {
                            write_response(
                                &mut writer,
                                &HelperResponse::Error {
                                    code: "reset_netcfg_failed".into(),
                                    message: e.to_string(),
                                },
                            )?;
                            continue;
                        }
                    }
                }
                match create_tun(mock_tun) {
                    Ok((name, fd)) => {
                        {
                            let mut sess = session.lock().expect("session lock");
                            // Drop previous retained FD (destroys old utun if client already closed).
                            sess.tun_fd = None;
                            sess.last_tun = Some(name.clone());
                        }
                        {
                            let mut st = netcfg.lock().expect("netcfg lock");
                            st.tun_mtu = Some(netcfg::resolve_tun_mtu(mtu));
                            let (local, peer) = netcfg::default_tun_ipv4();
                            if let Err(e) = netcfg::configure_tun_ipv4(&st, &name, &local, &peer) {
                                warn!(error = %e, tun = %name, "configure_tun_ipv4 after create_tun");
                            }
                        }
                        write_response(
                            &mut writer,
                            &HelperResponse::TunCreated { tun_name: name },
                        )?;
                        send_fd(&writer, fd.as_raw_fd()).context("send_fd")?;
                        // Retain helper-side FD until destroy_tun. Dropping here used to
                        // leave the client as the sole owner — a pump abort then destroyed
                        // utun before global routes could install (EOF → no traffic).
                        {
                            let mut sess = session.lock().expect("session lock");
                            sess.tun_fd = Some(fd);
                        }
                    }
                    Err(e) => {
                        write_response(
                            &mut writer,
                            &HelperResponse::Error {
                                code: "create_tun_failed".into(),
                                message: e.to_string(),
                            },
                        )?;
                    }
                }
            }
            HelperRequest::DestroyTun => {
                // Client closes its FD copy; helper drops the retained copy → utun gone.
                let mut sess = session.lock().expect("session lock");
                if let Some(name) = sess.last_tun.take() {
                    info!(tun = %name, "destroy_tun: cleared session bookkeeping");
                } else {
                    info!("destroy_tun: no last_tun bookkeeping to clear");
                }
                sess.tun_fd = None;
                write_response(&mut writer, &HelperResponse::Ok)?;
            }
            HelperRequest::HijackDns { ifaces, servers } => {
                remember_owner(&session, peer_pid);
                let mut st = netcfg.lock().expect("netcfg lock");
                match netcfg::hijack_dns(&mut st, &ifaces, &servers) {
                    Ok(()) => write_response(&mut writer, &HelperResponse::Ok)?,
                    Err(e) => write_response(
                        &mut writer,
                        &HelperResponse::Error {
                            code: "hijack_dns_failed".into(),
                            message: e.to_string(),
                        },
                    )?,
                }
            }
            HelperRequest::RestoreDns { restore } => {
                let mut st = netcfg.lock().expect("netcfg lock");
                match netcfg::restore_dns(&mut st, &restore) {
                    Ok(()) => write_response(&mut writer, &HelperResponse::Ok)?,
                    Err(e) => write_response(
                        &mut writer,
                        &HelperResponse::Error {
                            code: "restore_dns_failed".into(),
                            message: e.to_string(),
                        },
                    )?,
                }
            }
            HelperRequest::EnsureHostRoute {
                dest,
                gateway,
                iface,
            } => {
                remember_owner(&session, peer_pid);
                let mut st = netcfg.lock().expect("netcfg lock");
                match netcfg::ensure_host_route(
                    &mut st,
                    &dest,
                    gateway.as_deref(),
                    iface.as_deref(),
                ) {
                    Ok(()) => write_response(&mut writer, &HelperResponse::Ok)?,
                    Err(e) => write_response(
                        &mut writer,
                        &HelperResponse::Error {
                            code: "ensure_host_route_failed".into(),
                            message: e.to_string(),
                        },
                    )?,
                }
            }
            HelperRequest::RemoveHostRoute { dest } => {
                let mut st = netcfg.lock().expect("netcfg lock");
                match netcfg::remove_host_route(&mut st, &dest) {
                    Ok(()) => write_response(&mut writer, &HelperResponse::Ok)?,
                    Err(e) => write_response(
                        &mut writer,
                        &HelperResponse::Error {
                            code: "remove_host_route_failed".into(),
                            message: e.to_string(),
                        },
                    )?,
                }
            }
            HelperRequest::EnsureGlobalRoutes {
                tun,
                server,
                gateway,
                direct_cidrs,
                tunnel_cidrs,
            } => {
                remember_owner(&session, peer_pid);
                let mut st = netcfg.lock().expect("netcfg lock");
                match netcfg::apply_global_routes(
                    &mut st,
                    &tun,
                    &server,
                    &gateway,
                    &direct_cidrs,
                    &tunnel_cidrs,
                ) {
                    Ok(()) => write_response(&mut writer, &HelperResponse::Ok)?,
                    Err(e) => write_response(
                        &mut writer,
                        &HelperResponse::Error {
                            code: "ensure_global_routes_failed".into(),
                            message: e.to_string(),
                        },
                    )?,
                }
            }
            HelperRequest::ClearGlobalRoutes { server } => {
                let mut st = netcfg.lock().expect("netcfg lock");
                match netcfg::clear_global_routes(&mut st, server.as_deref()) {
                    Ok(()) => write_response(&mut writer, &HelperResponse::Ok)?,
                    Err(e) => write_response(
                        &mut writer,
                        &HelperResponse::Error {
                            code: "clear_global_routes_failed".into(),
                            message: e.to_string(),
                        },
                    )?,
                }
            }
            HelperRequest::EnsureIpv6Capture {
                tun,
                gateway,
                lan_bypass,
            } => {
                remember_owner(&session, peer_pid);
                let result = netcfg::ensure_ipv6_capture(
                    &mut netcfg.lock().expect("netcfg lock"),
                    &tun,
                    &gateway,
                    lan_bypass,
                );
                let response = match result {
                    Ok(()) => HelperResponse::Ok,
                    Err(e) => HelperResponse::Error {
                        code: "ensure_ipv6_capture_failed".into(),
                        message: e.to_string(),
                    },
                };
                write_response(&mut writer, &response)?;
            }
            HelperRequest::ClearIpv6Capture => {
                let result = netcfg::clear_ipv6_capture(&mut netcfg.lock().expect("netcfg lock"));
                let response = match result {
                    Ok(()) => HelperResponse::Ok,
                    Err(e) => HelperResponse::Error {
                        code: "clear_ipv6_capture_failed".into(),
                        message: e.to_string(),
                    },
                };
                write_response(&mut writer, &response)?;
            }
            HelperRequest::GetNetcfg => {
                let st = netcfg.lock().expect("netcfg lock");
                write_response(
                    &mut writer,
                    &HelperResponse::Netcfg {
                        mock: st.mock,
                        dns: st.dns.clone(),
                        routes: st.routes.clone(),
                    },
                )?;
            }
            HelperRequest::ObserveIcmp { peer, interface } => {
                let data = crate::icmp_evidence::observe(peer, interface, mock_tun);
                write_response(&mut writer, &HelperResponse::IcmpEvidence { data })?;
            }
            HelperRequest::ResetNetcfg => {
                let mut st = netcfg.lock().expect("netcfg lock");
                match netcfg::reset_all(&mut st) {
                    Ok(()) => {
                        if let Ok(mut sess) = session.lock() {
                            sess.owner_pid = None;
                            sess.tun_fd = None;
                            sess.last_tun = None;
                        }
                        write_response(&mut writer, &HelperResponse::Ok)?
                    }
                    Err(e) => write_response(
                        &mut writer,
                        &HelperResponse::Error {
                            code: "reset_netcfg_failed".into(),
                            message: e.to_string(),
                        },
                    )?,
                }
            }
            HelperRequest::FlushDnsCache => {
                let st = netcfg.lock().expect("netcfg lock");
                netcfg::flush_system_dns_cache(&st);
                write_response(&mut writer, &HelperResponse::Ok)?;
            }
        }
    }
}

fn write_response(writer: &mut UnixStream, resp: &HelperResponse) -> Result<()> {
    let mut line = serde_json::to_string(resp).context("serialize response")?;
    line.push('\n');
    writer
        .write_all(line.as_bytes())
        .context("write response")?;
    writer.flush().context("flush response")?;
    Ok(())
}

fn create_tun(mock_tun: bool) -> Result<(String, OwnedFd)> {
    if mock_tun {
        return create_mock_tun();
    }
    create_real_tun()
}

fn create_mock_tun() -> Result<(String, OwnedFd)> {
    let (a, _b) = UnixStream::pair().context("socketpair for mock tun")?;
    Ok((MOCK_TUN_NAME.to_string(), OwnedFd::from(a)))
}

fn create_real_tun() -> Result<(String, OwnedFd)> {
    #[cfg(target_os = "macos")]
    {
        crate::utun_macos::create_utun()
    }
    #[cfg(not(target_os = "macos"))]
    {
        bail!("real utun is only supported on macOS; use --mock-tun")
    }
}

/// One-shot client helper: connect, `create_tun`, recv JSON + FD.
pub fn request_create_tun(sock: &Path) -> Result<(String, OwnedFd)> {
    request_create_tun_mtu(sock, None)
}

/// `create_tun` with an optional utun MTU (P1-3). `None` → helper default 1380.
const HELPER_IPC_TIMEOUT: Duration = Duration::from_secs(8);

fn set_ipc_timeouts(stream: &UnixStream) -> Result<()> {
    stream
        .set_read_timeout(Some(HELPER_IPC_TIMEOUT))
        .context("helper read timeout")?;
    stream
        .set_write_timeout(Some(HELPER_IPC_TIMEOUT))
        .context("helper write timeout")?;
    Ok(())
}

pub fn request_create_tun_mtu(sock: &Path, mtu: Option<u32>) -> Result<(String, OwnedFd)> {
    let mut stream =
        UnixStream::connect(sock).with_context(|| format!("connect {}", sock.display()))?;
    set_ipc_timeouts(&stream)?;
    let req = HelperRequest::CreateTun { mtu };
    let mut line = serde_json::to_string(&req)?;
    line.push('\n');
    stream.write_all(line.as_bytes())?;
    stream.flush()?;

    let resp_line = read_line_unbuffered(&mut stream)?;
    let resp: HelperResponse = serde_json::from_str(resp_line.trim())?;
    match resp {
        HelperResponse::TunCreated { tun_name } => {
            let fd = crate::fdpass::recv_fd(&stream).context("recv_fd")?;
            Ok((tun_name, fd))
        }
        HelperResponse::Error { code, message } => {
            bail!("helper error {code}: {message}")
        }
        other => bail!("unexpected response: {other:?}"),
    }
}

/// Best-effort `destroy_tun`.
pub fn request_destroy_tun(sock: &Path) -> Result<()> {
    request_ok(sock, &HelperRequest::DestroyTun)
}

/// Generic helper request expecting `{op:ok}`.
pub fn request_ok(sock: &Path, req: &HelperRequest) -> Result<()> {
    match request_response(sock, req)? {
        HelperResponse::Ok => Ok(()),
        HelperResponse::Error { code, message } => {
            bail!("helper error {code}: {message}")
        }
        other => bail!("unexpected response: {other:?}"),
    }
}

pub fn request_netcfg(sock: &Path) -> Result<HelperResponse> {
    let resp = request_response(sock, &HelperRequest::GetNetcfg)?;
    match &resp {
        HelperResponse::Netcfg { .. } => Ok(resp),
        HelperResponse::Error { code, message } => {
            bail!("helper error {code}: {message}")
        }
        other => bail!("unexpected response: {other:?}"),
    }
}

pub fn request_response(sock: &Path, req: &HelperRequest) -> Result<HelperResponse> {
    let mut stream =
        UnixStream::connect(sock).with_context(|| format!("connect {}", sock.display()))?;
    set_ipc_timeouts(&stream)?;
    let mut line = serde_json::to_string(req)?;
    line.push('\n');
    stream.write_all(line.as_bytes())?;
    stream.flush()?;
    let resp_line = read_line_unbuffered(&mut stream)?;
    Ok(serde_json::from_str(resp_line.trim())?)
}

fn read_line_unbuffered(stream: &mut UnixStream) -> Result<String> {
    use std::io::Read;
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).context("read response byte")?;
        if byte[0] == b'\n' {
            break;
        }
        buf.push(byte[0]);
    }
    String::from_utf8(buf).context("response utf-8")
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::fcntl::{FcntlArg, fcntl};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn mock_create_tun_protocol_smoke() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("helper.sock");
        let (ready_tx, ready_rx) = mpsc::channel();

        let sock_serve = sock.clone();
        let handle = thread::spawn(move || {
            let listener = UnixListener::bind(&sock_serve).unwrap();
            fs::set_permissions(&sock_serve, fs::Permissions::from_mode(0o600)).unwrap();
            ready_tx.send(()).unwrap();
            let (stream, _) = listener.accept().unwrap();
            let netcfg = Arc::new(Mutex::new(NetcfgState::new(true)));
            let session = Arc::new(Mutex::new(HelperSession::default()));
            handle_conn(
                stream,
                true,
                netcfg,
                session,
                &dodo_bridge::helper::helper_caps(),
            )
            .unwrap();
        });

        ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let (name, fd) = request_create_tun(&sock).expect("create_tun");
        assert_eq!(name, "mock0");
        fcntl(fd.as_raw_fd(), FcntlArg::F_GETFD).expect("F_GETFD");
        drop(fd);
        let _ = handle.join();
    }

    #[test]
    fn mock_netcfg_via_server() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("helper.sock");
        let (ready_tx, ready_rx) = mpsc::channel();
        let sock_serve = sock.clone();
        thread::spawn(move || {
            let _ = run_server(ServerConfig {
                sock_path: sock_serve,
                mock_tun: true,
                reown_uid: None,
                reown_gid: None,
                replace: false,
                allow_uids: vec![],
                granted_caps: dodo_bridge::helper::helper_caps(),
                sock_mode: 0o600,
            });
        });
        // wait until sock exists
        for _ in 0..50 {
            if sock.exists() {
                ready_tx.send(()).ok();
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        request_ok(
            &sock,
            &HelperRequest::HijackDns {
                ifaces: vec!["mock-iface".into()],
                servers: vec!["127.0.0.1".into()],
            },
        )
        .unwrap();
        request_ok(
            &sock,
            &HelperRequest::EnsureHostRoute {
                dest: "9.9.9.9".into(),
                gateway: None,
                iface: Some("mock0".into()),
            },
        )
        .unwrap();
        request_ok(&sock, &HelperRequest::FlushDnsCache).unwrap();
        request_ok(
            &sock,
            &HelperRequest::EnsureIpv6Capture {
                tun: "utun99".into(),
                gateway: "mock-gw".into(),
                lan_bypass: true,
            },
        )
        .unwrap();
        match request_netcfg(&sock).unwrap() {
            HelperResponse::Netcfg { mock, dns, routes } => {
                assert!(mock);
                assert_eq!(
                    dns.get("mock-iface").unwrap(),
                    &vec!["127.0.0.1".to_string()]
                );
                assert!(routes.contains(&"9.9.9.9".to_string()));
                assert!(routes.contains(&"v6-route:utun99:::/1".to_string()));
                assert_eq!(routes.len(), 5);
            }
            other => panic!("unexpected {other:?}"),
        }
        request_ok(&sock, &HelperRequest::ClearIpv6Capture).unwrap();
        match request_netcfg(&sock).unwrap() {
            HelperResponse::Netcfg { routes, .. } => assert_eq!(routes, vec!["9.9.9.9"]),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn reclaim_clears_when_owner_pid_dead() {
        let mut st = NetcfgState::new(true);
        netcfg::ensure_ipv6_capture(&mut st, "utun99", "mock-gw", true).unwrap();
        netcfg::hijack_dns(&mut st, &["Wi-Fi".into()], &["127.0.0.1".into()]).unwrap();
        netcfg::apply_global_routes(&mut st, "mock0", "198.51.100.10", "192.168.1.1", &[], &[])
            .unwrap();
        assert!(!st.dns.is_empty());
        assert!(st.routes.iter().any(|r| r == "0.0.0.0/1"));

        let mut child = std::process::Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let pid = child.id();
        unsafe {
            libc::kill(pid as i32, libc::SIGKILL);
        }
        let _ = child.wait();

        let netcfg = Mutex::new(st);
        let session = Mutex::new(HelperSession {
            owner_pid: Some(pid),
            ..HelperSession::default()
        });
        assert!(reclaim_if_owner_dead(&netcfg, &session));
        let st = netcfg.lock().unwrap();
        assert!(st.dns.is_empty(), "dns leftover: {:?}", st.dns);
        assert!(st.routes.is_empty(), "routes leftover: {:?}", st.routes);
        assert!(session.lock().unwrap().owner_pid.is_none());
    }

    #[test]
    fn reclaim_keeps_capture_while_owner_alive() {
        let mut st = NetcfgState::new(true);
        netcfg::hijack_dns(&mut st, &["Wi-Fi".into()], &["127.0.0.1".into()]).unwrap();
        let netcfg = Mutex::new(st);
        let session = Mutex::new(HelperSession {
            owner_pid: Some(std::process::id()),
            ..HelperSession::default()
        });
        assert!(!reclaim_if_owner_dead(&netcfg, &session));
        assert!(!netcfg.lock().unwrap().dns.is_empty());
    }
}
