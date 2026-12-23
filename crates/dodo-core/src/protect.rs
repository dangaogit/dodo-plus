//! Platform hook for sockets that must bypass VPN capture.

use std::io;

#[cfg(unix)]
pub type NativeSocket = std::os::fd::RawFd;
#[cfg(windows)]
pub type NativeSocket = std::os::windows::io::RawSocket;

/// The caller borrows the native socket and must not close it.
pub trait AsNativeSocket {
    fn as_native_socket(&self) -> NativeSocket;
}

macro_rules! native_sockets {
    ($($ty:ty),+ $(,)?) => {$(
        impl AsNativeSocket for $ty {
            fn as_native_socket(&self) -> NativeSocket {
                #[cfg(unix)]
                { std::os::fd::AsRawFd::as_raw_fd(self) }
                #[cfg(windows)]
                { std::os::windows::io::AsRawSocket::as_raw_socket(self) }
            }
        }
    )+};
}

native_sockets!(
    std::net::UdpSocket,
    std::net::TcpStream,
    tokio::net::UdpSocket,
    tokio::net::TcpSocket,
    tokio::net::TcpStream,
);

/// Called before connect or other network I/O. The descriptor is borrowed
/// for the duration of the call. An error must abort the dial.
pub trait SocketProtector: Send + Sync {
    fn protect(&self, sock: NativeSocket) -> io::Result<()>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NoopProtector;

impl SocketProtector for NoopProtector {
    fn protect(&self, _: NativeSocket) -> io::Result<()> {
        Ok(())
    }
}

/// Raise the process soft descriptor limit without changing the hard limit.
/// Call once at startup, before detecting resource budgets.
#[cfg(unix)]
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

/// Windows has no RLIMIT_NOFILE. Use the same budget as handle telemetry.
#[cfg(windows)]
pub fn raise_nofile_soft_limit() -> io::Result<(u64, u64)> {
    use crate::fd_pressure::HANDLE_LIMIT;
    Ok((HANDLE_LIMIT, HANDLE_LIMIT))
}
