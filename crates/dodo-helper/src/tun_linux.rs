//! Reserved Linux TUN queue creation API. The macOS helper protocol does not
//! select this path. FDs carry raw L3 (IFF_NO_PI), requiring a Linux I/O adapter.
use anyhow::{Context, Result, ensure};
use std::{
    ffi::CStr,
    fs::OpenOptions,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::fs::OpenOptionsExt,
    },
};

/// Create/attach bounded queues to one nonpersistent TUN. Closing all returned
/// FDs removes a newly created interface. Failure closes every acquired queue.
pub fn create_tun_queues(name: &str, queues: usize) -> Result<(String, Vec<OwnedFd>)> {
    ensure!((1..=64).contains(&queues), "TUN queue count must be 1..64");
    ensure!(
        !name.is_empty() && name.len() < libc::IFNAMSIZ && !name.contains('\0'),
        "invalid TUN interface name"
    );
    let mut name = name.to_owned();
    let mut fds = Vec::with_capacity(queues);
    for _ in 0..queues {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open("/dev/net/tun")
            .context("open TUN queue")?;
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        for (dst, byte) in request.ifr_name.iter_mut().zip(name.bytes()) {
            *dst = byte as libc::c_char;
        }
        request.ifr_ifru.ifru_flags =
            (libc::IFF_TUN | libc::IFF_NO_PI | if queues > 1 { libc::IFF_MULTI_QUEUE } else { 0 })
                as libc::c_short;
        if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut request) } < 0 {
            return Err(std::io::Error::last_os_error()).context("attach TUN queue");
        }
        // ifr_name is a fixed, initially zeroed IFNAMSIZ buffer. Linux returns
        // a terminated interface name; force the last byte before reading it.
        request.ifr_name[libc::IFNAMSIZ - 1] = 0;
        name = unsafe { CStr::from_ptr(request.ifr_name.as_ptr()) }
            .to_str()?
            .to_owned();
        fds.push(file.into());
    }
    Ok((name, fds))
}
