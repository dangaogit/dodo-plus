//! Single-instance lifecycle shared by helper and client.

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;

#[cfg(unix)]
use std::fs::{self, File, OpenOptions};
#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

pub fn lock_path(sock: &Path) -> PathBuf {
    PathBuf::from(format!("{}.lock", sock.display()))
}

pub fn pid_path(sock: &Path) -> PathBuf {
    PathBuf::from(format!("{}.pid", sock.display()))
}

#[cfg(unix)]
pub struct InstanceLock {
    lock: File,
    pid: File,
    sock: PathBuf,
}

#[cfg(unix)]
impl InstanceLock {
    /// Exclusive non-blocking flock. Err if another live holder.
    pub fn try_acquire(sock: &Path) -> anyhow::Result<Self> {
        let path = lock_path(sock);
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                anyhow::bail!(
                    "refusing symlink or non-regular lockfile: {}",
                    path.display()
                );
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        let meta = file.metadata()?;
        let euid = unsafe { libc::geteuid() } as u32;
        if !meta.is_file() || meta.uid() != euid {
            anyhow::bail!(
                "refusing lockfile {} with unexpected type or owner (uid {}, expected {euid})",
                path.display(),
                meta.uid()
            );
        }
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            anyhow::bail!("instance lock held: {}", path.display());
        }
        // Cleanup may have unlinked the file between open and flock.
        anyhow::ensure!(same_file(&file, &path), "instance lock path changed");
        let pid = create_pidfile(sock, std::process::id())?;
        Ok(Self {
            lock: file,
            pid,
            sock: sock.to_path_buf(),
        })
    }

    /// Re-establish the named flock before publishing the pid or rebinding.
    pub fn restore(&mut self) -> anyhow::Result<()> {
        if !same_file(&self.lock, &lock_path(&self.sock)) {
            *self = Self::try_acquire(&self.sock)?;
        } else if !same_file(&self.pid, &pid_path(&self.sock)) {
            anyhow::ensure!(
                fs::symlink_metadata(pid_path(&self.sock))
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
                "pidfile replaced"
            );
            self.pid = create_pidfile(&self.sock, std::process::id())?;
        }
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for InstanceLock {
    fn drop(&mut self) {
        for (file, path) in [
            (&self.pid, pid_path(&self.sock)),
            (&self.lock, lock_path(&self.sock)),
        ] {
            if same_file(file, &path) {
                let _ = fs::remove_file(path);
            }
        }
    }
}

#[cfg(unix)]
fn same_file(file: &File, path: &Path) -> bool {
    matches!((file.metadata(), fs::symlink_metadata(path)), (Ok(a), Ok(b)) if (a.dev(), a.ino()) == (b.dev(), b.ino()))
}

#[cfg(unix)]
pub fn write_pidfile(sock: &Path, pid: u32) -> std::io::Result<()> {
    create_pidfile(sock, pid).map(drop)
}

#[cfg(unix)]
fn create_pidfile(sock: &Path, pid: u32) -> std::io::Result<File> {
    let p = pid_path(sock);
    let euid = unsafe { libc::geteuid() } as u32;
    if let Ok(meta) = fs::symlink_metadata(&p) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing symlink or non-regular pidfile: {}", p.display()),
            ));
        }
        if meta.uid() != euid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "refusing pidfile {} owned by uid {} (expected {euid})",
                    p.display(),
                    meta.uid()
                ),
            ));
        }
        fs::remove_file(&p)?;
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&p)?;
    writeln!(f, "{pid}")?;
    Ok(f)
}

#[cfg(unix)]
pub fn read_pidfile(sock: &Path) -> std::io::Result<Option<u32>> {
    let p = pid_path(sock);
    let lmeta = match fs::symlink_metadata(&p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let euid = unsafe { libc::geteuid() } as u32;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing symlink or non-regular pidfile: {}", p.display()),
        ));
    }
    if lmeta.uid() != euid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing pidfile {} owned by uid {} (expected {euid})",
                p.display(),
                lmeta.uid()
            ),
        ));
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&p)?;
    let fmeta = f.metadata()?;
    if !fmeta.is_file() || fmeta.uid() != euid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("pidfile {} failed fstat owner/type check", p.display()),
        ));
    }
    let mut s = String::new();
    f.take(64).read_to_string(&mut s)?;
    Ok(s.trim().parse::<u32>().ok().filter(|&pid| pid > 1))
}

/// SIGTERM grace for `dodo-client --replace`. Must cover helper `reset_all`
/// (`networksetup` + `route`); a 500ms SIGKILL leaves Capture DNS/routes behind.
pub const CLIENT_REPLACE_GRACE_MS: u64 = 8_000;
/// SIGTERM grace for helper `--replace` (its own handler already calls `reset_all`).
pub const HELPER_REPLACE_GRACE_MS: u64 = 3_000;

#[cfg(all(unix, any(target_os = "macos", test)))]
pub(crate) fn is_allowed_dodo_exe_path(path: &str) -> bool {
    path.ends_with("/dodo-helper")
        || path.ends_with("/app.dodoplus.helper")
        || path.ends_with("/dodo-client")
        || path.ends_with("/dodo-dns-stub")
}

#[cfg(unix)]
fn is_dodo_process(pid: u32) -> bool {
    if pid <= 1 {
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        let mut buf = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        let len = unsafe {
            libc::proc_pidpath(
                pid as libc::pid_t,
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len() as u32,
            )
        };
        if len <= 0 {
            return false;
        }
        let raw = &buf[..(len as usize).min(buf.len())];
        let s = String::from_utf8_lossy(raw);
        let path = s.trim_end_matches('\0');
        is_allowed_dodo_exe_path(path)
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let exe_path = format!("/proc/{pid}/exe");
        if let Ok(target) = fs::read_link(&exe_path) {
            if let Some(name) = target.file_name().and_then(|n| n.to_str()) {
                let base = name.strip_suffix(" (deleted)").unwrap_or(name);
                if base.starts_with("dodo-") || base == "app.dodoplus.helper" {
                    return true;
                }
            }
        }
        let comm_path = format!("/proc/{pid}/comm");
        if let Ok(comm) = fs::read_to_string(&comm_path) {
            let trimmed = comm.trim();
            if trimmed.starts_with("dodo-") {
                return true;
            }
        }
        false
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "android")))]
    {
        let _ = pid;
        false
    }
}

/// SIGTERM → wait up to `grace_ms` → SIGKILL if still alive.
/// Only signals verified Dodo processes (`pid > 1`). Best-effort; ignores ESRCH.
#[cfg(unix)]
pub fn terminate_pid(pid: u32, grace_ms: u64) {
    if pid <= 1 || pid == std::process::id() {
        return;
    }
    if !is_dodo_process(pid) {
        return;
    }
    unsafe {
        libc::kill(pid as i32, libc::SIGTERM);
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(grace_ms);
    loop {
        if unsafe { libc::kill(pid as i32, 0) } != 0 {
            return;
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            break;
        }
        let step = (deadline - now).min(std::time::Duration::from_millis(50));
        std::thread::sleep(step);
    }
    // Re-verify process identity after grace window before SIGKILL (PID reuse mitigation).
    if is_dodo_process(pid) {
        unsafe {
            libc::kill(pid as i32, libc::SIGKILL);
        }
    }
}

/// Reuse the verified PID and signal policy of the Unix daemon.
#[cfg(unix)]
pub fn replace_existing(sock: &Path, grace: std::time::Duration) -> std::io::Result<()> {
    if let Some(pid) = read_pidfile(sock)? {
        terminate_pid(pid, grace.as_millis().min(u128::from(u64::MAX)) as u64);
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn lock_and_pid_paths_derive_from_sock() {
        let p = PathBuf::from("/tmp/dodo-plus-helper.sock");
        assert_eq!(
            lock_path(&p),
            PathBuf::from("/tmp/dodo-plus-helper.sock.lock")
        );
        assert_eq!(
            pid_path(&p),
            PathBuf::from("/tmp/dodo-plus-helper.sock.pid")
        );
    }

    #[test]
    fn write_and_read_pidfile() {
        let dir = tempdir().unwrap();
        let sock = dir.path().join("h.sock");
        write_pidfile(&sock, 4242).unwrap();
        assert_eq!(read_pidfile(&sock).unwrap(), Some(4242));
    }

    #[test]
    fn read_pidfile_missing_is_none() {
        let dir = tempdir().unwrap();
        let sock = dir.path().join("missing.sock");
        assert_eq!(read_pidfile(&sock).unwrap(), None);
    }

    #[test]
    fn instance_lock_exclusive() {
        let dir = tempdir().unwrap();
        let sock = dir.path().join("h.sock");
        let first = InstanceLock::try_acquire(&sock).unwrap();
        assert!(InstanceLock::try_acquire(&sock).is_err());
        drop(first);
        let _second = InstanceLock::try_acquire(&sock).unwrap();
    }

    #[test]
    fn client_replace_grace_covers_helper_reset() {
        assert!(CLIENT_REPLACE_GRACE_MS >= 5_000);
        assert!(HELPER_REPLACE_GRACE_MS >= 1_000);
        assert!(CLIENT_REPLACE_GRACE_MS > HELPER_REPLACE_GRACE_MS);
    }

    #[test]
    fn rejects_symlink_pidfile_and_lockfile() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("victim.txt");
        fs::write(&target, "original").unwrap();

        let sock = dir.path().join("h.sock");
        std::os::unix::fs::symlink(&target, pid_path(&sock)).unwrap();
        assert!(write_pidfile(&sock, 4242).is_err());
        assert!(read_pidfile(&sock).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "original");

        let sock2 = dir.path().join("h2.sock");
        std::os::unix::fs::symlink(&target, lock_path(&sock2)).unwrap();
        assert!(InstanceLock::try_acquire(&sock2).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "original");
    }

    #[test]
    fn read_pidfile_rejects_pid_zero_and_one() {
        let dir = tempdir().unwrap();
        let sock0 = dir.path().join("p0.sock");
        write_pidfile(&sock0, 0).unwrap();
        assert_eq!(read_pidfile(&sock0).unwrap(), None);

        let sock1 = dir.path().join("p1.sock");
        write_pidfile(&sock1, 1).unwrap();
        assert_eq!(read_pidfile(&sock1).unwrap(), None);
    }

    #[test]
    fn dodo_exe_path_allowlist_and_terminate_refuses_non_dodo_process() {
        assert!(is_allowed_dodo_exe_path(
            "/Library/PrivilegedHelperTools/app.dodoplus.helper"
        ));
        assert!(is_allowed_dodo_exe_path(
            "/Applications/DodoPlus.app/Contents/Helpers/dodo-client"
        ));
        assert!(is_allowed_dodo_exe_path(
            "/Applications/DodoPlus.app/Contents/Helpers/dodo-helper"
        ));
        assert!(is_allowed_dodo_exe_path(
            "/Library/PrivilegedHelperTools/dodo-dns-stub"
        ));
        assert!(!is_allowed_dodo_exe_path("/bin/sleep"));
        assert!(!is_allowed_dodo_exe_path("/tmp/evil-dodo-helper"));

        let sleep = if cfg!(target_os = "android") {
            "/system/bin/sleep"
        } else {
            "/bin/sleep"
        };
        let mut child = std::process::Command::new(sleep).arg("5").spawn().unwrap();
        let pid = child.id();
        terminate_pid(pid, 50);
        assert!(
            child.try_wait().unwrap().is_none(),
            "terminate_pid must not signal non-dodo process"
        );
        let _ = child.kill();
        let _ = child.wait();
    }
}
