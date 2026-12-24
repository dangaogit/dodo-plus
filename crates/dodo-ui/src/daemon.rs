//! Managed `dodo-client` subprocess supervision on Unix and Windows.
//!
//! On Unix, when `dodo-plus` is launched from a packaged `DodoPlus.app` bundle (or a local
//! `target/{debug,release}` build), this module:
//! 1. Discovers `Contents/Helpers/dodo-client` (or sibling `dodo-client`) and starts it
//!    automatically if no `dodo-client` is already listening on the control socket.
//! 2. On macOS, when connecting from an app bundle with embedded LaunchDaemons, verifies
//!    whether `app.dodoplus.helper` and `app.dodoplus.dns-stub` match the bundle version
//!    stamp and are healthy; if not, runs `install-daemons.sh` once with administrator
//!    privileges (`sudo -n` or `osascript`).
//! 3. Cleanly stops only a `dodo-client` child spawned by this UI process on shutdown,
//!    leaving system LaunchDaemons and external `dodo-client` instances untouched.

#[cfg(unix)]
use std::fs::{self, OpenOptions};
#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::net::UdpSocket;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::{Child, Command, Stdio};
#[cfg(unix)]
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(windows)]
pub use windows::ClientSupervisor;

/// System LaunchDaemon helper socket path on macOS.
#[cfg(unix)]
pub const LAUNCH_DAEMON_HELPER_SOCK: &str = "/var/run/dodo-plus/helper.sock";
/// Ephemeral / mock helper socket path.
#[cfg(unix)]
pub const EPHEMERAL_HELPER_SOCK: &str = "/tmp/dodo-plus-helper.sock";

#[cfg(target_os = "macos")]
const HELPER_LABEL: &str = "app.dodoplus.helper";
#[cfg(target_os = "macos")]
const DNS_LABEL: &str = "app.dodoplus.dns-stub";
#[cfg(target_os = "macos")]
const HELPER_BIN_DEST: &str = "/Library/PrivilegedHelperTools/app.dodoplus.helper";
#[cfg(target_os = "macos")]
const DNS_BIN_DEST: &str = "/Library/PrivilegedHelperTools/app.dodoplus.dns-stub";
#[cfg(target_os = "macos")]
const HELPER_PLIST_DEST: &str = "/Library/LaunchDaemons/app.dodoplus.helper.plist";
#[cfg(target_os = "macos")]
const DNS_PLIST_DEST: &str = "/Library/LaunchDaemons/app.dodoplus.dns-stub.plist";
#[cfg(target_os = "macos")]
const HELPER_VERSION_DEST: &str = "/Library/PrivilegedHelperTools/app.dodoplus.helper.version";
#[cfg(target_os = "macos")]
const DNS_VERSION_DEST: &str = "/Library/PrivilegedHelperTools/app.dodoplus.dns-stub.version";

/// Embedded macOS LaunchDaemon bundle paths discovered inside `DodoPlus.app/Contents/`.
#[cfg(unix)]
#[derive(Clone, Debug)]
pub struct BundledDaemons {
    pub helper: PathBuf,
    pub dns_stub: PathBuf,
    pub helper_plist: PathBuf,
    pub dns_plist: PathBuf,
    pub installer: PathBuf,
    pub stamp: Option<PathBuf>,
}

#[cfg(unix)]
impl BundledDaemons {
    /// Inspects `<exe_dir>/..` (i.e. `DodoPlus.app/Contents`) for embedded helper binaries and plists.
    pub fn discover() -> Option<Self> {
        let exe = std::env::current_exe().ok()?;
        let contents_dir = exe.parent()?.parent()?;
        Self::from_contents_dir(contents_dir)
    }

    pub fn from_contents_dir(contents_dir: &Path) -> Option<Self> {
        let helpers_dir = contents_dir.join("Helpers");
        let resources_dir = contents_dir.join("Resources");
        let ld_dir = resources_dir.join("LaunchDaemons");

        let helper = helpers_dir.join("dodo-helper");
        let dns_stub = helpers_dir.join("dodo-dns-stub");
        let helper_plist = ld_dir.join("app.dodoplus.helper.plist");
        let dns_plist = ld_dir.join("app.dodoplus.dns-stub.plist");
        let installer = ld_dir.join("install-daemons.sh");

        if !(is_executable(&helper)
            && is_executable(&dns_stub)
            && helper_plist.is_file()
            && dns_plist.is_file()
            && installer.is_file())
        {
            return None;
        }

        let stamp_new = resources_dir.join("helpers.bundle.version");
        let stamp_legacy = helpers_dir.join("bundle.version");
        let stamp = if stamp_new.is_file() {
            Some(stamp_new)
        } else if stamp_legacy.is_file() {
            Some(stamp_legacy)
        } else {
            None
        };

        Some(Self {
            helper,
            dns_stub,
            helper_plist,
            dns_plist,
            installer,
            stamp,
        })
    }
}

/// Keep the child handle accessible even when the worker is blocked in an RPC.
/// Never signal a cached PID after the worker may have reaped it.
#[cfg(unix)]
#[derive(Clone, Default)]
pub(crate) struct OwnedChild(Arc<Mutex<Option<Child>>>);

#[cfg(unix)]
impl OwnedChild {
    fn track(&self, child: Child) {
        *self.0.lock().unwrap() = Some(child);
    }

    fn take(&self) -> Option<Child> {
        self.0.lock().unwrap().take()
    }

    fn exit_status(&self) -> Option<std::process::ExitStatus> {
        let mut slot = self.0.lock().unwrap();
        let status = slot.as_mut()?.try_wait().ok()??;
        *slot = None;
        Some(status)
    }

    pub(crate) fn signal_if_pending(&self) {
        if let Ok(mut slot) = self.0.try_lock()
            && let Some(child) = slot.as_mut()
            && matches!(child.try_wait(), Ok(None))
        {
            // SAFETY: The child is still ours and cannot be reaped under this lock.
            unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
        }
    }
}

/// Manages an optional UI-owned `dodo-client` child process for the worker thread.
#[cfg(unix)]
pub struct ClientSupervisor {
    sock_path: PathBuf,
    pub(crate) owned_child: OwnedChild,
    spawned_helper_sock: Option<String>,
    last_spawn_attempt: Option<Instant>,
}

#[cfg(unix)]
impl ClientSupervisor {
    pub fn new(sock_path: PathBuf) -> Self {
        Self {
            sock_path,
            owned_child: OwnedChild::default(),
            spawned_helper_sock: None,
            last_spawn_attempt: None,
        }
    }

    /// Ensures a live `dodo-client` is listening on `self.sock_path`.
    ///
    /// When `for_connect` is true, also installs/upgrades embedded macOS LaunchDaemons
    /// if required before spawning (or upgrading) `dodo-client`.
    pub fn ensure_ready(&mut self, for_connect: bool) -> Result<(), String> {
        if for_connect {
            install_privileged_daemons_if_needed()?;
        }

        let mut ready = control_sock_connectable(&self.sock_path);
        if !ready && self.poll_child_alive() {
            let deadline = Instant::now() + Duration::from_secs(6);
            while Instant::now() < deadline && self.poll_child_alive() {
                std::thread::sleep(Duration::from_millis(100));
                ready = control_sock_connectable(&self.sock_path);
                if ready {
                    break;
                }
            }
        }
        if ready && !for_connect {
            return Ok(());
        }
        let desired_helper = self.preferred_helper_sock();
        if ready {
            // Only an owned client may need to move to a newly installed helper.
            let upgrade = self.poll_child_alive()
                && self.spawned_helper_sock.as_deref() != Some(desired_helper.as_str())
                && unix_sock_connectable(Path::new(&desired_helper));
            if !upgrade {
                return Ok(());
            }
        }
        if !for_connect
            && self
                .last_spawn_attempt
                .is_some_and(|last| last.elapsed() < Duration::from_secs(10))
        {
            return Err("dodo-client control socket unavailable during restart backoff".into());
        }
        self.shutdown();
        self.last_spawn_attempt = Some(Instant::now());

        let Some(client_bin) = resolve_client_binary() else {
            if for_connect {
                return Err(
                    "dodo-client binary not found (set DODO_CLIENT_BIN or run from DodoPlus.app)"
                        .into(),
                );
            }
            return Ok(());
        };

        self.spawn_client(&client_bin, &desired_helper)
    }

    /// Cleanly disconnects and terminates only a `dodo-client` process spawned by this UI.
    pub fn shutdown(&mut self) {
        let Some(mut child) = self.owned_child.take() else {
            return;
        };
        self.spawned_helper_sock = None;

        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        // SIGTERM runs disconnect-equivalent teardown, even with an unlinked socket.
        unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
        let deadline =
            Instant::now() + Duration::from_millis(dodo_bridge::lifecycle::CLIENT_REPLACE_GRACE_MS);
        while Instant::now() < deadline {
            match child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                Err(_) => break,
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    }

    fn poll_child_alive(&mut self) -> bool {
        let mut slot = self.owned_child.0.lock().unwrap();
        let Some(child) = slot.as_mut() else {
            return false;
        };
        match child.try_wait() {
            Ok(None) | Err(_) => true,
            Ok(Some(_)) => {
                *slot = None;
                self.spawned_helper_sock = None;
                false
            }
        }
    }

    fn preferred_helper_sock(&self) -> String {
        if let Ok(explicit) = std::env::var("DODO_HELPER_SOCK")
            && !explicit.trim().is_empty()
        {
            return explicit;
        }
        if env_flag("DODO_MOCK_TUN") {
            return EPHEMERAL_HELPER_SOCK.into();
        }
        if unix_sock_connectable(Path::new(LAUNCH_DAEMON_HELPER_SOCK))
            || BundledDaemons::discover().is_some()
        {
            return LAUNCH_DAEMON_HELPER_SOCK.into();
        }
        EPHEMERAL_HELPER_SOCK.into()
    }

    fn spawn_client(&mut self, bin: &Path, helper_sock: &str) -> Result<(), String> {
        let mut args: Vec<String> = vec![
            "--control-sock".into(),
            self.sock_path.display().to_string(),
            "--helper-sock".into(),
            helper_sock.to_string(),
        ];

        if let Ok(server) = std::env::var("DODO_SERVER")
            && !server.trim().is_empty()
        {
            args.push("--server".into());
            args.push(server);
        }

        if let Ok(config) = std::env::var("DODO_CONFIG")
            && !config.trim().is_empty()
        {
            args.push("--config".into());
            args.push(config);
        }

        let mock_tun = env_flag("DODO_MOCK_TUN");
        let no_netcfg = env_flag("DODO_NO_NETCFG");
        if !mock_tun && !no_netcfg {
            args.push("--apply-netcfg".into());
        }

        let dns_stub = std::env::var("DODO_DNS_STUB")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| {
                if !mock_tun
                    && (helper_sock == LAUNCH_DAEMON_HELPER_SOCK
                        || dns_stub_reachable("127.0.0.1", 53))
                {
                    "127.0.0.1:53".into()
                } else {
                    "127.0.0.1:15353".into()
                }
            });
        args.push("--dns-stub".into());
        args.push(dns_stub);

        let log_path = state_dir().join("logs").join("dodo-client.log");
        let (stdout_cfg, stderr_cfg) = match open_log_pair(&log_path) {
            Some((out, err)) => (Stdio::from(out), Stdio::from(err)),
            None => (Stdio::null(), Stdio::null()),
        };

        let mut cmd = Command::new(bin);
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(stdout_cfg)
            .stderr(stderr_cfg);

        let child = cmd
            .spawn()
            .map_err(|err| format!("failed to spawn {}: {err}", bin.display()))?;

        self.owned_child.track(child);
        // Wait up to 5s for the Unix control socket to accept connections.
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if control_sock_connectable(&self.sock_path) {
                self.spawned_helper_sock = Some(helper_sock.to_string());
                return Ok(());
            }
            if let Some(status) = self.owned_child.exit_status() {
                return Err(format!(
                    "dodo-client exited immediately ({status}); see {}",
                    log_path.display()
                ));
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        self.shutdown();
        Err(format!(
            "timed out waiting for dodo-client control socket {}",
            self.sock_path.display()
        ))
    }
}

impl Drop for ClientSupervisor {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Resolves `dodo-client` binary: `$DODO_CLIENT_BIN` -> `Contents/Helpers/dodo-client` -> sibling binary.
#[cfg(unix)]
pub fn resolve_client_binary() -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("DODO_CLIENT_BIN")
        && !env_path.trim().is_empty()
    {
        let p = PathBuf::from(env_path);
        if is_executable(&p) {
            return Some(p);
        }
    }

    let exe = std::env::current_exe().ok()?;
    let exe_dir = exe.parent()?;

    // Packaged macOS bundle: Contents/MacOS/DodoPlus -> Contents/Helpers/dodo-client
    if let Some(contents_dir) = exe_dir.parent() {
        let bundled = contents_dir.join("Helpers").join("dodo-client");
        if is_executable(&bundled) {
            return Some(bundled);
        }
    }

    // Developer target/{debug,release} sibling binary
    let sibling = exe_dir.join("dodo-client");
    if is_executable(&sibling) {
        return Some(sibling);
    }

    None
}

/// Installs or upgrades macOS LaunchDaemons (`dodo-helper`, `dodo-dns-stub`) from the
/// app bundle if embedded and out of date / not running. No-op on non-macOS or unbundled dev runs.
#[cfg(target_os = "macos")]
pub fn install_privileged_daemons_if_needed() -> Result<(), String> {
    if env_flag("DODO_SKIP_PRIVILEGED_INSTALL") || env_flag("DODO_MOCK_TUN") {
        return Ok(());
    }

    let Some(bundled) = BundledDaemons::discover() else {
        return Ok(());
    };

    let stamp_text = bundled
        .stamp
        .as_deref()
        .and_then(|p| fs::read_to_string(p).ok())
        .unwrap_or_default();

    let disabled_output = Command::new("/bin/launchctl")
        .args(["print-disabled", "system"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();

    let is_disabled = |label: &str| -> bool {
        let needle = format!("\"{label}\"");
        disabled_output
            .lines()
            .any(|line| line.contains(&needle) && line.trim_end().ends_with("=> disabled"))
    };

    let helper_expected = field_value(&stamp_text, "helper_sha256");
    let dns_expected = field_value(&stamp_text, "dns_stub_sha256");

    let helper_current = !is_disabled(HELPER_LABEL)
        && component_matches(
            HELPER_BIN_DEST,
            HELPER_PLIST_DEST,
            HELPER_VERSION_DEST,
            &bundled.helper_plist,
            helper_expected.as_deref(),
        )
        && unix_sock_connectable(Path::new(LAUNCH_DAEMON_HELPER_SOCK));

    let dns_current = !is_disabled(DNS_LABEL)
        && component_matches(
            DNS_BIN_DEST,
            DNS_PLIST_DEST,
            DNS_VERSION_DEST,
            &bundled.dns_plist,
            dns_expected.as_deref(),
        )
        && dns_stub_reachable("127.0.0.1", 53);

    if helper_current && dns_current {
        return Ok(());
    }

    let mut args: Vec<String> = vec![bundled.installer.display().to_string()];
    if helper_current {
        args.push("--only".into());
        args.push(DNS_LABEL.into());
    } else if dns_current {
        args.push("--only".into());
        args.push(HELPER_LABEL.into());
    }
    args.push(bundled.helper.display().to_string());
    args.push(bundled.dns_stub.display().to_string());
    args.push(bundled.helper_plist.display().to_string());
    args.push(bundled.dns_plist.display().to_string());
    args.push(field_value(&stamp_text, "version").unwrap_or_else(|| dodo_core::VERSION.into()));
    args.push(field_value(&stamp_text, "git_sha").unwrap_or_default());
    args.push(field_value(&stamp_text, "git_dirty").unwrap_or_else(|| "0".into()));

    let (ok, output) = run_privileged_bash(&args)?;
    save_install_report(&output);
    if !ok {
        let detail = output
            .lines()
            .rev()
            .find(|l| l.contains("failed (") || !l.trim().is_empty())
            .unwrap_or("unknown installer error");
        return Err(format!("LaunchDaemon installation failed: {detail}"));
    }

    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        if unix_sock_connectable(Path::new(LAUNCH_DAEMON_HELPER_SOCK))
            && dns_stub_reachable("127.0.0.1", 53)
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    Err("LaunchDaemons installed but helper socket or DNS stub (:53) did not become ready".into())
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn install_privileged_daemons_if_needed() -> Result<(), String> {
    Ok(())
}

#[cfg(target_os = "macos")]
fn component_matches(
    bin_dest: &str,
    plist_dest: &str,
    version_dest: &str,
    bundled_plist: &Path,
    expected_sha: Option<&str>,
) -> bool {
    if !is_executable(Path::new(bin_dest)) {
        return false;
    }
    let Ok(installed_plist) = fs::read(plist_dest) else {
        return false;
    };
    let Ok(src_plist) = fs::read(bundled_plist) else {
        return false;
    };
    if installed_plist != src_plist {
        return false;
    }
    let Some(expected) = expected_sha else {
        return false;
    };
    let Ok(ver_text) = fs::read_to_string(version_dest) else {
        return false;
    };
    field_value(&ver_text, "sha256").as_deref() == Some(expected)
}

#[cfg(target_os = "macos")]
fn run_privileged_bash(args: &[String]) -> Result<(bool, String), String> {
    // Prefer non-interactive sudo if already cached/passwordless; otherwise single macOS osascript prompt.
    let sudo_ok = Command::new("/usr/bin/sudo")
        .args(["-n", "-v"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());

    if sudo_ok {
        let out = Command::new("/usr/bin/sudo")
            .arg("-n")
            .arg("/bin/bash")
            .args(args)
            .output()
            .map_err(|e| format!("failed to run sudo installer: {e}"))?;
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return Ok((out.status.success(), combined));
    }

    let mut shell_parts = Vec::with_capacity(args.len() + 1);
    shell_parts.push(shell_single_quoted("/bin/bash"));
    for a in args {
        shell_parts.push(shell_single_quoted(a));
    }
    let shell_cmd = format!("{} 2>&1", shell_parts.join(" "));
    let apple_script = format!(
        "do shell script {} with administrator privileges",
        applescript_string_literal(&shell_cmd)
    );
    let out = Command::new("/usr/bin/osascript")
        .args(["-e", &apple_script])
        .output()
        .map_err(|e| format!("failed to invoke osascript: {e}"))?;
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok((out.status.success(), combined))
}

#[cfg(target_os = "macos")]
fn save_install_report(report: &str) {
    let path = state_dir().join("diagnostics").join("privileged-install.log");
    if let Some(parent) = path.parent() {
        if fs::create_dir_all(parent).is_ok() {
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    if let Ok(meta) = fs::symlink_metadata(&path)
        && meta.file_type().is_symlink()
    {
        return;
    }
    if let Ok(mut f) = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
    {
        let _ = f.write_all(report.as_bytes());
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
}

pub(crate) fn state_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("DODO_STATE_DIR")
        && !custom.trim().is_empty()
    {
        return PathBuf::from(custom);
    }
    #[cfg(windows)]
    {
        let base = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
        PathBuf::from(base).join(dodo_bridge::control::WINDOWS_PROGRAM_DATA_SUBDIR)
    }
    #[cfg(unix)]
    {
        let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("."), PathBuf::from);
        home.join(".config").join("dodo-plus")
    }
}

#[cfg(unix)]
fn open_log_pair(path: &Path) -> Option<(fs::File, fs::File)> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).ok()?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).ok()?;
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return None;
    }
    let out = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let meta = out.metadata().ok()?;
    let euid = unsafe { libc::geteuid() } as u32;
    if !meta.is_file() || meta.uid() != euid {
        return None;
    }
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    let err = out.try_clone().ok()?;
    Some((out, err))
}

pub fn control_sock_connectable(path: &Path) -> bool {
    dodo_bridge::control::connect_control_endpoint(path, Duration::ZERO).is_ok()
}

#[cfg(unix)]
pub fn unix_sock_connectable(path: &Path) -> bool {
    dodo_bridge::control::connect_verified(path).is_ok()
}

#[cfg(unix)]
pub fn dns_stub_reachable(host: &str, port: u16) -> bool {
    // Minimal DNS A query for example.com
    const QUERY: [u8; 29] = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
    ];
    let Ok(sock) = UdpSocket::bind("127.0.0.1:0") else {
        return false;
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
    let _ = sock.set_write_timeout(Some(Duration::from_millis(200)));
    if sock.send_to(&QUERY, (host, port)).ok() != Some(QUERY.len()) {
        return false;
    }
    let mut buf = [0u8; 512];
    matches!(sock.recv(&mut buf), Ok(n) if n >= 12)
}

fn env_flag(name: &str) -> bool {
    std::env::var(name).ok().as_deref() == Some("1")
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

#[cfg(unix)]
pub fn field_value(text: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(&prefix) {
            let val = rest.trim();
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

#[cfg(all(unix, any(target_os = "macos", test)))]
fn shell_single_quoted(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(all(unix, any(target_os = "macos", test)))]
fn applescript_string_literal(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn idle_request_waits_for_listener_and_shutdown_only_signals_owned_child() {
        use std::os::unix::net::UnixListener;
        let path = std::env::temp_dir().join(format!("ui-grace-{}.sock", std::process::id()));
        let mut supervisor = ClientSupervisor::new(path.clone());
        let child = Command::new("sleep").arg("30").spawn().unwrap();
        let pid = child.id();
        supervisor.owned_child.track(child);
        let bind_path = path.clone();
        let worker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            UnixListener::bind(bind_path).unwrap()
        });
        supervisor.ensure_ready(false).unwrap();
        let owned = supervisor.owned_child.clone();
        assert_eq!(owned.0.lock().unwrap().as_ref().unwrap().id(), pid);
        let listener = worker.join().unwrap();
        listener.set_nonblocking(true).unwrap();
        listener.accept().unwrap();
        supervisor.shutdown();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn blocked_worker_fallback_can_signal_an_owned_child() {
        use std::os::unix::process::ExitStatusExt;
        let mut supervisor = ClientSupervisor::new(PathBuf::new());
        let child = Command::new("sleep").arg("30").spawn().unwrap();
        supervisor.owned_child.track(child);
        let fallback = supervisor.owned_child.clone();
        fallback.signal_if_pending();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(status) = supervisor.owned_child.exit_status() {
                assert_eq!(status.signal(), Some(libc::SIGTERM));
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        supervisor.shutdown();
        fallback.signal_if_pending();
    }

    #[test]
    fn parses_version_stamp_fields() {
        let stamp = "version=0.1.0\ngit_sha=fd24eca\ngit_dirty=0\nhelper_sha256=abc123\n";
        assert_eq!(field_value(stamp, "version").as_deref(), Some("0.1.0"));
        assert_eq!(field_value(stamp, "helper_sha256").as_deref(), Some("abc123"));
        assert_eq!(field_value(stamp, "missing"), None);
    }

    #[test]
    fn quotes_shell_and_applescript_safely() {
        assert_eq!(shell_single_quoted("/tmp/a'b"), "'/tmp/a'\\''b'");
        assert_eq!(
            applescript_string_literal("a \"b\" \\ c"),
            "\"a \\\"b\\\" \\\\ c\""
        );
    }

    #[test]
    fn discovers_bundled_daemons_from_app_layout() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("dodo-ui-bundle-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let helpers = dir.join("Helpers");
        let ld = dir.join("Resources").join("LaunchDaemons");
        fs::create_dir_all(&helpers).unwrap();
        fs::create_dir_all(&ld).unwrap();

        for name in ["dodo-helper", "dodo-dns-stub"] {
            let p = helpers.join(name);
            fs::write(&p, b"#!/bin/sh\n").unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::write(ld.join("app.dodoplus.helper.plist"), b"<plist/>").unwrap();
        fs::write(ld.join("app.dodoplus.dns-stub.plist"), b"<plist/>").unwrap();
        fs::write(ld.join("install-daemons.sh"), b"#!/bin/bash\n").unwrap();
        fs::write(
            dir.join("Resources").join("helpers.bundle.version"),
            b"helper_sha256=deadbeef\n",
        )
        .unwrap();

        let found = BundledDaemons::from_contents_dir(&dir).expect("should discover bundle");
        assert!(found.stamp.is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_log_pair_sets_strict_permissions_and_rejects_symlinks() {
        let dir = std::env::temp_dir().join(format!("dodo-ui-log-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let logs = dir.join("logs");
        let log_file = logs.join("dodo-client.log");

        let pair = open_log_pair(&log_file).expect("open_log_pair");
        drop(pair);
        assert_eq!(
            fs::metadata(&logs).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&log_file).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let target = dir.join("target.txt");
        fs::write(&target, b"keep").unwrap();
        let symlink_log = logs.join("symlink.log");
        std::os::unix::fs::symlink(&target, &symlink_log).unwrap();
        assert!(open_log_pair(&symlink_log).is_none());
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");

        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use dodo_bridge::control::{DEFAULT_CONTROL_ENDPOINT, WINDOWS_SERVICE_NAME, windows_pipe_path};
    use std::io::{self, Write};
    use std::os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    };
    use std::ptr::null;
    use windows_sys::Win32::{
        Foundation::{
            ERROR_ACCESS_DENIED, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST,
            WAIT_OBJECT_0, WAIT_TIMEOUT,
        },
        Storage::FileSystem::SECURITY_IDENTIFICATION,
        System::{
            Pipes::GetNamedPipeServerProcessId,
            Services::{
                CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_HANDLE,
                SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_START, SERVICE_STATUS,
                SERVICE_STOPPED, StartServiceW,
            },
            Threading::{GetExitCodeProcess, GetProcessId, WaitForSingleObject},
        },
        UI::{
            Shell::{
                SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
            },
            WindowsAndMessaging::SW_HIDE,
        },
    };

    const START_TIMEOUT: Duration = Duration::from_secs(15);

    pub struct ClientSupervisor {
        sock_path: PathBuf,
        console: Option<OwnedHandle>,
        last_failure: Option<Instant>,
    }

    impl ClientSupervisor {
        pub fn new(sock_path: PathBuf) -> Self {
            Self {
                sock_path,
                console: None,
                last_failure: None,
            }
        }

        pub fn ensure_ready(&mut self, for_connect: bool) -> Result<(), String> {
            // During backoff only do a nonblocking probe, so an externally
            // restarted service is still noticed. A busy pipe alone is never
            // grounds for another UAC prompt.
            let backoff = !for_connect
                && self
                    .last_failure
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(10));
            let budget = if backoff {
                Duration::ZERO
            } else {
                Duration::from_millis(150)
            };
            match dodo_bridge::control::connect_control_endpoint(&self.sock_path, budget) {
                Ok(_) => {
                    self.last_failure = None;
                    return Ok(());
                }
                Err(_) if backoff => {
                    return Err(
                        "dodo-client control pipe unavailable during restart backoff".into(),
                    );
                }
                Err(err) if !for_connect || err.kind() != io::ErrorKind::NotFound => {
                    self.last_failure = Some(Instant::now());
                    return Err(format!("dodo-client control pipe unavailable: {err}"));
                }
                Err(_) => {}
            }
            let result = self
                .start()
                .map_err(|err| format!("dodo-client startup failed: {err}"));
            self.last_failure = result.is_err().then(Instant::now);
            result
        }

        fn start(&mut self) -> io::Result<()> {
            let pipe = windows_pipe_path(&self.sock_path)?;
            if let Some(child) = &self.console {
                if !exited(child, Duration::ZERO)? {
                    return self.wait_ready(Instant::now() + START_TIMEOUT);
                }
                self.console = None;
            }
            if env_flag("DODO_WINDOWS_CONSOLE_MODE") {
                // The bridge has already excluded nested paths and embedded NULs.
                if pipe.contains('"') {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                self.console = Some(elevate(&format!(r#"--console --control-sock "{pipe}""#))?);
            } else {
                if !pipe.eq_ignore_ascii_case(DEFAULT_CONTROL_ENDPOINT) {
                    return Err(io::Error::other(
                        "custom pipe unavailable; start the external client or enable DODO_WINDOWS_CONSOLE_MODE=1",
                    ));
                }
                if !start_service()? {
                    if env_flag("DODO_SKIP_PRIVILEGED_INSTALL") {
                        return Err(io::Error::other(
                            "service installation or elevation disabled",
                        ));
                    }
                    let exe = std::env::current_exe()?.with_file_name("dodo-client.exe");
                    let installed = ["ProgramFiles", "ProgramFiles(x86)"]
                        .iter()
                        .filter_map(std::env::var_os)
                        .any(|dir| exe.starts_with(dir));
                    if !installed {
                        self.console = Some(elevate("--console")?);
                        return self.wait_ready(Instant::now() + START_TIMEOUT);
                    }
                    let installer = elevate("--install-service")?;
                    let deadline = Instant::now() + START_TIMEOUT;
                    if !exited(&installer, START_TIMEOUT)? {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "service installer timed out",
                        ));
                    }
                    let mut code = 0;
                    if unsafe { GetExitCodeProcess(installer.as_raw_handle(), &mut code) } == 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if code != 0 {
                        return Err(io::Error::other(format!(
                            "service installer exited with {code}"
                        )));
                    }
                    return self.wait_ready(deadline);
                }
            }
            self.wait_ready(Instant::now() + START_TIMEOUT)
        }

        fn wait_ready(&self, deadline: Instant) -> io::Result<()> {
            loop {
                if let Some(child) = &self.console
                    && exited(child, Duration::ZERO)?
                {
                    return Err(io::Error::other("console exited before pipe became ready"));
                }
                if control_sock_connectable(&self.sock_path) {
                    return Ok(());
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "control pipe not ready",
                    ));
                }
                std::thread::sleep(left.min(Duration::from_millis(100)));
            }
        }

        pub fn shutdown(&mut self) {
            let Some(child) = self.console.take() else {
                return;
            };
            if !matches!(exited(&child, Duration::ZERO), Ok(false)) {
                return;
            }
            // A replacement service may already own the name. Check the PID on
            // the very handle used for Shutdown, without reconnecting by name.
            let Ok(pipe) = windows_pipe_path(&self.sock_path) else {
                return;
            };
            let deadline = Instant::now()
                + Duration::from_millis(dodo_bridge::lifecycle::CLIENT_REPLACE_GRACE_MS);
            let mut stream = loop {
                match std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .security_qos_flags(SECURITY_IDENTIFICATION)
                    .open(&pipe)
                {
                    Ok(stream) => break stream,
                    Err(_)
                        if Instant::now() < deadline
                            && matches!(exited(&child, Duration::from_millis(50)), Ok(false)) =>
                    {
                        continue;
                    }
                    Err(_) => return,
                }
            };
            let mut server = 0;
            if unsafe { GetNamedPipeServerProcessId(stream.as_raw_handle(), &mut server) } != 0
                && server != 0
                && server == unsafe { GetProcessId(child.as_raw_handle()) }
            {
                let _ = serde_json::to_writer(&mut stream, &dodo_bridge::ControlRequest::Shutdown);
                let _ = stream.write_all(b"\n");
                let _ = exited(&child, deadline.saturating_duration_since(Instant::now()));
            }
        }
    }

    struct ServiceHandle(SC_HANDLE);

    impl ServiceHandle {
        fn new(raw: SC_HANDLE) -> io::Result<Self> {
            if raw.is_null() {
                Err(io::Error::last_os_error())
            } else {
                Ok(Self(raw))
            }
        }
    }

    impl Drop for ServiceHandle {
        fn drop(&mut self) {
            unsafe { CloseServiceHandle(self.0) };
        }
    }

    /// False means only the elevated, idempotent installer can make progress.
    fn start_service() -> io::Result<bool> {
        let manager =
            ServiceHandle::new(unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) })?;
        let name: Vec<_> = WINDOWS_SERVICE_NAME.encode_utf16().chain([0]).collect();
        let open =
            |access| ServiceHandle::new(unsafe { OpenServiceW(manager.0, name.as_ptr(), access) });
        let service = match open(SERVICE_QUERY_STATUS) {
            Err(e) if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => {
                return Ok(false);
            }
            other => other?,
        };
        let mut status = SERVICE_STATUS::default();
        if unsafe { QueryServiceStatus(service.0, &mut status) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if status.dwCurrentState != SERVICE_STOPPED {
            return Ok(true);
        }
        let result = open(SERVICE_START).and_then(|handle| {
            if unsafe { StartServiceW(handle.0, 0, null()) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
        match result {
            Ok(()) => Ok(true),
            Err(e) if e.raw_os_error() == Some(ERROR_SERVICE_ALREADY_RUNNING as i32) => Ok(true),
            Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn elevate(args: &str) -> io::Result<OwnedHandle> {
        let exe = std::env::current_exe()?.with_file_name("dodo-client.exe");
        if !exe.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "missing sibling dodo-client.exe",
            ));
        }
        let file: Vec<_> = exe.as_os_str().encode_wide().chain([0]).collect();
        let params: Vec<_> = args.encode_utf16().chain([0]).collect();
        let mut info = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
            lpVerb: windows_sys::w!("runas"),
            lpFile: file.as_ptr(),
            lpParameters: params.as_ptr(),
            nShow: SW_HIDE,
            ..Default::default()
        };
        if unsafe { ShellExecuteExW(&mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if info.hProcess.is_null() {
            return Err(io::Error::other(
                "ShellExecuteExW returned no process handle",
            ));
        }
        // SEE_MASK_NOCLOSEPROCESS transfers the process handle to the caller.
        Ok(unsafe { OwnedHandle::from_raw_handle(info.hProcess) })
    }

    fn exited(process: &OwnedHandle, wait: Duration) -> io::Result<bool> {
        match unsafe { WaitForSingleObject(process.as_raw_handle(), wait.as_millis() as u32) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
    }

    #[test]
    fn missing_pipe_polls_back_off_without_launching_a_process() {
        let mut supervisor = ClientSupervisor::new(PathBuf::from(format!(
            "dodo-ui-poll-test-{}",
            std::process::id()
        )));
        assert!(supervisor.ensure_ready(false).is_err());
        let failure = supervisor.last_failure.unwrap();
        assert!(
            supervisor
                .ensure_ready(false)
                .unwrap_err()
                .contains("backoff")
        );
        assert_eq!(supervisor.last_failure, Some(failure));
        assert!(supervisor.console.is_none());
    }
}
