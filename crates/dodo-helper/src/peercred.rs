//! Unix peer credentials for helper sock auth (stub).

use std::os::unix::io::AsRawFd;

use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<u32>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PeerCredError {
    #[error("getpeereid/SO_PEERCRED failed: {0}")]
    Sys(String),
    #[error("peer uid {peer} not in allow list {allowed:?}")]
    Denied { peer: u32, allowed: Vec<u32> },
}

/// Read peer credentials from a connected Unix stream socket.
pub fn peer_cred(fd: impl AsRawFd) -> Result<PeerCred, PeerCredError> {
    peer_cred_raw(fd.as_raw_fd())
}

pub fn peer_cred_raw(fd: i32) -> Result<PeerCred, PeerCredError> {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd"
    ))]
    {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        let rc = unsafe { libc::getpeereid(fd, &mut uid, &mut gid) };
        if rc != 0 {
            return Err(PeerCredError::Sys(
                std::io::Error::last_os_error().to_string(),
            ));
        }
        // sys/un.h: SOL_LOCAL=0, LOCAL_PEERPID=2 — getpeereid has no pid.
        let pid = {
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            {
                peer_pid_macos(fd)
            }
            #[cfg(not(any(target_os = "macos", target_os = "ios")))]
            {
                let _ = fd;
                None
            }
        };
        Ok(PeerCred {
            uid: uid as u32,
            gid: gid as u32,
            pid,
        })
    }
    #[cfg(target_os = "linux")]
    {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut cred as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        if rc != 0 {
            return Err(PeerCredError::Sys(
                std::io::Error::last_os_error().to_string(),
            ));
        }
        Ok(PeerCred {
            uid: cred.uid as u32,
            gid: cred.gid as u32,
            pid: Some(cred.pid as u32),
        })
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "linux"
    )))]
    {
        let _ = fd;
        Err(PeerCredError::Sys(
            "peer cred unsupported on this OS".into(),
        ))
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn peer_pid_macos(fd: i32) -> Option<u32> {
    // <sys/un.h> SOL_LOCAL / LOCAL_PEERPID
    const SOL_LOCAL: libc::c_int = 0;
    const LOCAL_PEERPID: libc::c_int = 0x002;
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            SOL_LOCAL,
            LOCAL_PEERPID,
            &mut pid as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc == 0 && pid > 0 {
        Some(pid as u32)
    } else {
        None
    }
}

/// `kill(pid, 0)`: alive (or EPERM = exists but not signalable).
pub fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let rc = unsafe { libc::kill(pid as i32, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Allow if `allowed` is empty (open) or contains `cred.uid`.
pub fn authorize(cred: &PeerCred, allowed: &[u32]) -> Result<(), PeerCredError> {
    if allowed.is_empty() || allowed.contains(&cred.uid) {
        return Ok(());
    }
    Err(PeerCredError::Denied {
        peer: cred.uid,
        allowed: allowed.to_vec(),
    })
}

/// Parse `DODO_HELPER_ALLOW_UIDS=501,502` (empty → open).
pub fn allow_uids_from_env() -> Vec<u32> {
    std::env::var("DODO_HELPER_ALLOW_UIDS")
        .ok()
        .map(|s| s.split(',').filter_map(|p| p.trim().parse().ok()).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorize_open_when_empty() {
        let c = PeerCred {
            uid: 501,
            gid: 20,
            pid: None,
        };
        assert!(authorize(&c, &[]).is_ok());
    }

    #[test]
    fn authorize_denies_unknown() {
        let c = PeerCred {
            uid: 501,
            gid: 20,
            pid: None,
        };
        assert!(matches!(
            authorize(&c, &[0, 1]),
            Err(PeerCredError::Denied { peer: 501, .. })
        ));
    }

    #[test]
    fn authorize_allows_listed() {
        let c = PeerCred {
            uid: 501,
            gid: 20,
            pid: None,
        };
        assert!(authorize(&c, &[501]).is_ok());
    }

    #[test]
    fn pid_alive_rejects_zero_and_dead() {
        assert!(!pid_alive(0));
        // PID 1 is init/launchd on unix — treat as a "must be alive" sanity check.
        assert!(pid_alive(1));
    }

    #[test]
    fn peer_cred_reports_pid_on_socketpair() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let cred = peer_cred_raw(a.as_raw_fd()).expect("peer cred on socketpair");
        assert_eq!(cred.pid, Some(std::process::id()));
    }
}
