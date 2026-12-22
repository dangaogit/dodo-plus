//! Platform hook for sockets that must bypass VPN capture.

use std::{io, os::fd::RawFd};

/// Called before connect or other network I/O. The descriptor is borrowed
/// for the duration of the call. An error must abort the dial.
pub trait SocketProtector: Send + Sync {
    fn protect(&self, fd: RawFd) -> io::Result<()>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NoopProtector;

impl SocketProtector for NoopProtector {
    fn protect(&self, _: RawFd) -> io::Result<()> {
        Ok(())
    }
}

/// Raise the process soft descriptor limit without changing the hard limit.
/// Call once at startup, before detecting resource budgets.
pub fn raise_nofile_soft_limit() -> io::Result<(u64, u64)> {
    let mut limits = crate::fd_pressure::rlimit_nofile()?;
    let target = limits.rlim_max;
    // Darwin's <sys/syslimits.h> OPEN_MAX is not exported by libc 0.2.186.
    // In particular, passing RLIM_INFINITY as the soft limit can fail with EINVAL.
    #[cfg(target_os = "macos")]
    let target = target.min(10_240);
    if limits.rlim_cur < target {
        limits.rlim_cur = target;
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limits) } != 0 {
            return Err(io::Error::last_os_error());
        }
        limits = crate::fd_pressure::rlimit_nofile()?;
    }
    Ok((limits.rlim_cur as u64, limits.rlim_max as u64))
}
