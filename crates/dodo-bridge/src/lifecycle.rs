//! Single-instance flock + pidfile helpers shared by helper and client.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

pub fn lock_path(sock: &Path) -> PathBuf {
    PathBuf::from(format!("{}.lock", sock.display()))
}

pub fn pid_path(sock: &Path) -> PathBuf {
    PathBuf::from(format!("{}.pid", sock.display()))
}

pub struct InstanceLock {
    _file: File,
    sock: PathBuf,
}

impl InstanceLock {
    /// Exclusive non-blocking flock. Err if another live holder.
    pub fn try_acquire(sock: &Path) -> anyhow::Result<Self> {
        let path = lock_path(sock);
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&path)?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            anyhow::bail!("instance lock held: {}", path.display());
        }
        write_pidfile(sock, std::process::id())?;
        Ok(Self {
            _file: file,
            sock: sock.to_path_buf(),
        })
    }
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(pid_path(&self.sock));
        let _ = fs::remove_file(lock_path(&self.sock));
        // flock released when `_file` closes
    }
}

pub fn write_pidfile(sock: &Path, pid: u32) -> std::io::Result<()> {
    let mut f = File::create(pid_path(sock))?;
    writeln!(f, "{pid}")
}

pub fn read_pidfile(sock: &Path) -> std::io::Result<Option<u32>> {
    let p = pid_path(sock);
    if !p.exists() {
        return Ok(None);
    }
    let mut s = String::new();
    File::open(p)?.read_to_string(&mut s)?;
    Ok(s.trim().parse().ok())
}

/// SIGTERM grace for `dodo-client --replace`. Must cover helper `reset_all`
/// (`networksetup` + `route`); a 500ms SIGKILL leaves Capture DNS/routes behind.
pub const CLIENT_REPLACE_GRACE_MS: u64 = 8_000;
/// SIGTERM grace for helper `--replace` (its own handler already calls `reset_all`).
pub const HELPER_REPLACE_GRACE_MS: u64 = 3_000;

/// SIGTERM → wait `grace_ms` → SIGKILL if still alive. Best-effort; ignores ESRCH.
pub fn terminate_pid(pid: u32, grace_ms: u64) {
    if pid == 0 || pid == std::process::id() {
        return;
    }
    unsafe {
        libc::kill(pid as i32, libc::SIGTERM);
    }
    std::thread::sleep(std::time::Duration::from_millis(grace_ms));
    let still_alive = unsafe { libc::kill(pid as i32, 0) } == 0;
    if still_alive {
        unsafe {
            libc::kill(pid as i32, libc::SIGKILL);
        }
    }
}

#[cfg(test)]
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
}
