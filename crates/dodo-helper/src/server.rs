//! JSON-line helper protocol server over a Unix stream socket.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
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
const MAX_HELPER_REQUEST_LINE_BYTES: usize = 64 * 1024;
const MAX_HELPER_RESPONSE_LINE_BYTES: usize = 1024 * 1024;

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

    if let Ok(meta) = fs::symlink_metadata(&cfg.sock_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            bail!(
                "refusing symlink or non-socket at helper sock {}",
                cfg.sock_path.display()
            );
        }
        let euid = unsafe { libc::geteuid() } as u32;
        if meta.uid() != euid {
            bail!(
                "refusing to unlink helper sock {} owned by uid {} (expected {euid})",
                cfg.sock_path.display(),
                meta.uid()
            );
        }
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
    chmod_socket_no_follow(&cfg.sock_path, mode)
        .with_context(|| format!("chmod {}", cfg.sock_path.display()))?;
    // Root helper must re-own the sock to the userspace client owner.
    reown_helper_sock(&cfg.sock_path, cfg.reown_uid, cfg.reown_gid)?;
    // Re-apply mode after chown (some platforms reset bits).
    chmod_socket_no_follow(&cfg.sock_path, mode)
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
    // Also resolve boot-before-GUI-login race: re-own root socket once console user logs in.
    {
        let netcfg_w = Arc::clone(&netcfg);
        let session_w = Arc::clone(&session);
        let sock_watch = cfg.sock_path.clone();
        let reown_uid = cfg.reown_uid;
        let reown_gid = cfg.reown_gid;
        thread::spawn(move || {
            loop {
                thread::sleep(Duration::from_millis(400));
                if reclaim_if_owner_dead(&netcfg_w, &session_w) {
                    info!("reclaimed leftover capture after client death");
                }
                if unsafe { libc::geteuid() } == 0
                    && reown_uid.is_none()
                    && std::env::var_os("SUDO_UID").is_none()
                    && let Ok(meta) = fs::symlink_metadata(&sock_watch)
                    && !meta.file_type().is_symlink()
                    && meta.file_type().is_socket()
                    && meta.uid() == 0
                    && let Some((uid, gid)) = console_user_ids()
                {
                    if let Err(e) = reown_helper_sock(&sock_watch, Some(uid), reown_gid.or(Some(gid))) {
                        warn!(error = %e, "late console reown failed");
                    } else if let Err(e) = chmod_socket_no_follow(&sock_watch, mode) {
                        warn!(error = %e, "late console chmod failed");
                    }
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
        if let Err(e) = authorize_stream(&stream, &cfg.allow_uids, cfg.mock_tun, cfg.reown_uid) {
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

/// Keep the stub installed between this client's DNS preflight and TUN creation.
/// Check the previous owner before recording the caller of CreateTun.
fn prepare_tun_netcfg(
    st: &mut NetcfgState,
    session: &mut HelperSession,
    peer_pid: Option<u32>,
) -> Result<()> {
    let pending_dns = peer_pid.is_some_and(|pid| pid != 0 && session.owner_pid == Some(pid))
        && session.last_tun.is_none()
        && session.tun_fd.is_none()
        && st.routes.is_empty()
        && !st.dns.is_empty()
        && st
            .dns
            .values()
            .all(|servers| netcfg::is_dodo_stub_dns(servers));
    if !pending_dns && (!st.dns.is_empty() || !st.routes.is_empty()) {
        info!("create_tun: dirty netcfg, reset_all first");
        netcfg::reset_all(st)?;
    }
    if peer_pid.is_some() {
        session.owner_pid = peer_pid;
    }
    Ok(())
}

fn resolve_expected_owner_uid(reown_uid: Option<u32>) -> Option<u32> {
    reown_uid
        .or_else(|| std::env::var("SUDO_UID").ok().and_then(|s| s.parse().ok()))
        .or_else(|| console_user_ids().map(|(u, _)| u))
}

fn authorize_peer_with(
    cred: &crate::peercred::PeerCred,
    allow_uids: &[u32],
    mock_tun: bool,
    euid: u32,
    expected_owner_uid: Option<u32>,
) -> Result<()> {
    if !allow_uids.is_empty() {
        crate::peercred::authorize(cred, allow_uids).map_err(|e| anyhow::anyhow!("{e}"))?;
        return Ok(());
    }
    if !mock_tun && euid == 0 {
        if cred.uid == 0 || Some(cred.uid) == expected_owner_uid {
            return Ok(());
        }
        bail!(
            "helper peer uid {} denied (expected root or owner {:?})",
            cred.uid,
            expected_owner_uid
        );
    }
    if euid != 0 && cred.uid != euid && cred.uid != 0 {
        bail!("helper peer uid {} denied (expected {} or 0)", cred.uid, euid);
    }
    Ok(())
}

fn authorize_stream(
    stream: &UnixStream,
    allow_uids: &[u32],
    mock_tun: bool,
    reown_uid: Option<u32>,
) -> Result<()> {
    let euid = unsafe { libc::geteuid() } as u32;
    let cred = crate::peercred::peer_cred_raw(stream.as_raw_fd())
        .map_err(|e| anyhow::anyhow!("peer cred: {e}"))?;
    let expected_owner_uid = resolve_expected_owner_uid(reown_uid);
    authorize_peer_with(&cred, allow_uids, mock_tun, euid, expected_owner_uid)?;
    info!(uid = cred.uid, gid = cred.gid, "helper peer authorized");
    Ok(())
}

fn ensure_sock_parent(sock: &Path) -> Result<()> {
    if let Some(parent) = sock.parent() {
        if !parent.as_os_str().is_empty() && parent != Path::new("/") {
            fs::create_dir_all(parent)
                .with_context(|| format!("create helper sock parent {}", parent.display()))?;
            if unsafe { libc::geteuid() } == 0 && parent == Path::new("/var/run/dodo-plus") {
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o755));
            }
        }
    }
    Ok(())
}

fn chmod_socket_no_follow(path: &Path, mode: u32) -> Result<()> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("lstat socket {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        bail!(
            "refusing to chmod symlink or non-socket {}",
            path.display()
        );
    }
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .with_context(|| format!("chmod {}", path.display()))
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

    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("lstat socket before reown {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        bail!(
            "refusing to reown symlink or non-socket {}",
            path.display()
        );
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
        std::ffi::CString::new(path.as_os_str().as_bytes()).context("sock path for lchown")?
    };
    let rc = unsafe { libc::lchown(c_path.as_ptr(), uid, gid) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("lchown {} to uid={uid} gid={gid}", path.display()));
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
    let mut buf = Vec::new();

    loop {
        buf.clear();
        let n = (&mut reader)
            .take((MAX_HELPER_REQUEST_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf)
            .context("read request line")?;
        if n == 0 {
            return Ok(());
        }
        if buf.len() > MAX_HELPER_REQUEST_LINE_BYTES {
            let _ = write_response(
                &mut writer,
                &HelperResponse::Error {
                    code: "request_too_large".into(),
                    message: format!(
                        "helper request exceeds {MAX_HELPER_REQUEST_LINE_BYTES} bytes"
                    ),
                },
            );
            bail!("helper request line exceeded {MAX_HELPER_REQUEST_LINE_BYTES} bytes");
        }
        let line = match String::from_utf8(std::mem::take(&mut buf)) {
            Ok(s) => s,
            Err(e) => {
                write_response(
                    &mut writer,
                    &HelperResponse::Error {
                        code: "bad_request".into(),
                        message: format!("request utf-8: {e}"),
                    },
                )?;
                continue;
            }
        };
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
                let prepared = {
                    let mut st = netcfg.lock().expect("netcfg lock");
                    let mut sess = session.lock().expect("session lock");
                    prepare_tun_netcfg(&mut st, &mut sess, peer_pid)
                };
                if let Err(e) = prepared {
                    write_response(
                        &mut writer,
                        &HelperResponse::Error {
                            code: "reset_netcfg_failed".into(),
                            message: e.to_string(),
                        },
                    )?;
                    continue;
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
                if let Some(ref ifn) = iface {
                    let owned = session.lock().expect("session lock").last_tun.clone();
                    if let Some(ref expected) = owned {
                        if ifn != expected {
                            write_response(
                                &mut writer,
                                &HelperResponse::Error {
                                    code: "ensure_host_route_failed".into(),
                                    message: format!(
                                        "iface {ifn} does not match owned session tun {expected}"
                                    ),
                                },
                            )?;
                            continue;
                        }
                    }
                }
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
                {
                    let owned = session.lock().expect("session lock").last_tun.clone();
                    if let Some(ref expected) = owned {
                        if tun != *expected {
                            write_response(
                                &mut writer,
                                &HelperResponse::Error {
                                    code: "ensure_global_routes_failed".into(),
                                    message: format!(
                                        "tun {tun} does not match owned session tun {expected}"
                                    ),
                                },
                            )?;
                            continue;
                        }
                    }
                }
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
                {
                    let owned = session.lock().expect("session lock").last_tun.clone();
                    if let Some(ref expected) = owned {
                        if tun != *expected {
                            write_response(
                                &mut writer,
                                &HelperResponse::Error {
                                    code: "ensure_ipv6_capture_failed".into(),
                                    message: format!(
                                        "tun {tun} does not match owned session tun {expected}"
                                    ),
                                },
                            )?;
                            continue;
                        }
                    }
                }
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
    let mut stream = dodo_bridge::control::connect_verified(sock)
        .with_context(|| format!("connect {}", sock.display()))?;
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
    let mut stream = dodo_bridge::control::connect_verified(sock)
        .with_context(|| format!("connect {}", sock.display()))?;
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
        if buf.len() >= MAX_HELPER_RESPONSE_LINE_BYTES {
            bail!("helper response line exceeded {MAX_HELPER_RESPONSE_LINE_BYTES} bytes");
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
    fn create_tun_preserves_same_client_dns_preflight_and_restore_snapshot() {
        let mut st = NetcfgState::new(true);
        netcfg::hijack_dns(&mut st, &["Wi-Fi".into()], &["127.0.0.1".into()]).unwrap();
        st.prev_dns
            .insert("Wi-Fi".into(), vec!["192.0.2.53".into()]);
        let mut session = HelperSession {
            owner_pid: Some(7),
            ..Default::default()
        };
        prepare_tun_netcfg(&mut st, &mut session, Some(7)).unwrap();
        assert_eq!(st.dns["Wi-Fi"], ["127.0.0.1"]);
        assert_eq!(st.prev_dns["Wi-Fi"], ["192.0.2.53"]);
        netcfg::reset_all(&mut st).unwrap();
        assert!(st.dns.is_empty() && st.prev_dns.is_empty());
    }

    #[test]
    fn create_tun_still_resets_unknown_foreign_and_dirty_capture() {
        for (owner, peer, with_tun, with_route) in [
            (None, None, false, false),
            (Some(7), None, false, false),
            (Some(7), Some(8), false, false),
            (Some(7), Some(7), true, false),
            (Some(7), Some(7), false, true),
        ] {
            let mut st = NetcfgState::new(true);
            netcfg::hijack_dns(&mut st, &["Wi-Fi".into()], &["127.0.0.1".into()]).unwrap();
            if with_route {
                st.routes.push("192.0.2.1".into());
            }
            let mut session = HelperSession {
                owner_pid: owner,
                last_tun: with_tun.then(|| MOCK_TUN_NAME.into()),
                ..Default::default()
            };
            prepare_tun_netcfg(&mut st, &mut session, peer).unwrap();
            assert!(st.dns.is_empty() && st.prev_dns.is_empty() && st.routes.is_empty());
            assert_eq!(session.owner_pid, peer.or(owner));
        }
    }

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

    #[test]
    fn root_authorize_peer_fails_closed_when_allow_uids_empty() {
        let cred_root = crate::peercred::PeerCred {
            uid: 0,
            gid: 0,
            pid: None,
        };
        let cred_501 = crate::peercred::PeerCred {
            uid: 501,
            gid: 20,
            pid: None,
        };
        let cred_502 = crate::peercred::PeerCred {
            uid: 502,
            gid: 20,
            pid: None,
        };

        assert!(authorize_peer_with(&cred_root, &[], false, 0, Some(501)).is_ok());
        assert!(authorize_peer_with(&cred_501, &[], false, 0, Some(501)).is_ok());
        assert!(authorize_peer_with(&cred_502, &[], false, 0, Some(501)).is_err());

        // No console user logged in yet -> only UID 0 allowed.
        assert!(authorize_peer_with(&cred_root, &[], false, 0, None).is_ok());
        assert!(authorize_peer_with(&cred_501, &[], false, 0, None).is_err());
    }

    #[test]
    fn handle_conn_rejects_oversized_ipc_line_and_mismatched_tun() {
        let (server_sock, mut client_sock) = UnixStream::pair().unwrap();
        let netcfg = Arc::new(Mutex::new(NetcfgState::new(true)));
        let session = Arc::new(Mutex::new(HelperSession {
            last_tun: Some("mock0".into()),
            ..HelperSession::default()
        }));
        let caps = dodo_bridge::helper::helper_caps();
        let handle = thread::spawn(move || handle_conn(server_sock, true, netcfg, session, &caps));

        // Mismatched tun against session.last_tun must fail.
        let req = serde_json::to_string(&HelperRequest::EnsureGlobalRoutes {
            tun: "en0".into(),
            server: "1.2.3.4".into(),
            gateway: "192.168.1.1".into(),
            direct_cidrs: vec![],
            tunnel_cidrs: vec![],
        })
        .unwrap();
        writeln!(client_sock, "{req}").unwrap();
        let resp_line = read_line_unbuffered(&mut client_sock).unwrap();
        let resp: HelperResponse = serde_json::from_str(&resp_line).unwrap();
        assert!(matches!(resp, HelperResponse::Error { .. }), "{resp:?}");

        // Oversized line (> 64 KiB) must be rejected without OOM.
        let big = format!("{{\"op\":\"ping\",\"pad\":\"{}\"}}\n", "a".repeat(70_000));
        let _ = client_sock.write_all(big.as_bytes());
        let resp_line = read_line_unbuffered(&mut client_sock).unwrap();
        let resp: HelperResponse = serde_json::from_str(&resp_line).unwrap();
        assert!(
            matches!(resp, HelperResponse::Error { ref code, .. } if code == "request_too_large"),
            "{resp:?}"
        );
        assert!(handle.join().unwrap().is_err());
    }

    #[test]
    fn chmod_socket_no_follow_rejects_symlinks_and_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        let reg = dir.path().join("reg");
        fs::write(&reg, b"x").unwrap();
        assert!(chmod_socket_no_follow(&reg, 0o600).is_err());

        let link = dir.path().join("link.sock");
        std::os::unix::fs::symlink(&reg, &link).unwrap();
        assert!(chmod_socket_no_follow(&link, 0o600).is_err());
    }
}
