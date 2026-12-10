//! macOS utun creation via `PF_SYSTEM` / `com.apple.net.utun_control`.
//! Port of legacy Go `helper/main.go` `createTUN`.

use std::ffi::CStr;
use std::io;
use std::mem;
use std::os::fd::{FromRawFd, OwnedFd};

use anyhow::{Context, Result, bail};

const PF_SYSTEM: i32 = 32;
const AF_SYSTEM: u8 = 32;
const SYSPROTO_CONTROL: i32 = 2;
const UTUN_OPT_IFNAME: i32 = 2;
/// `_IOWR('N', 3, struct ctl_info)` — matches Darwin kernel.
const CTLIOCGINFO: libc::c_ulong = 0xc0644e03;
const UTUN_CONTROL_NAME: &str = "com.apple.net.utun_control";

#[repr(C)]
struct CtlInfo {
    ctl_id: u32,
    ctl_name: [libc::c_char; 96],
}

#[repr(C)]
struct SockaddrCtl {
    sc_len: u8,
    sc_family: u8,
    ss_sysaddr: u16,
    sc_id: u32,
    sc_unit: u32,
    sc_reserved: [u32; 5],
}

/// Open a kernel-assigned utun device. Returns `(ifname, fd)`.
pub fn create_utun() -> Result<(String, OwnedFd)> {
    let fd = unsafe { libc::socket(PF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("socket PF_SYSTEM");
    }

    let mut info = CtlInfo {
        ctl_id: 0,
        ctl_name: [0; 96],
    };
    for (dst, src) in info.ctl_name.iter_mut().zip(UTUN_CONTROL_NAME.bytes()) {
        *dst = src as libc::c_char;
    }

    let rc = unsafe { libc::ioctl(fd, CTLIOCGINFO, &mut info as *mut CtlInfo) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err).context("ioctl CTLIOCGINFO");
    }

    let sa = SockaddrCtl {
        sc_len: mem::size_of::<SockaddrCtl>() as u8,
        sc_family: AF_SYSTEM,
        ss_sysaddr: 0, // match legacy Go createTUN (zero-init)
        sc_id: info.ctl_id,
        sc_unit: 0, // OS assigns unit
        sc_reserved: [0; 5],
    };

    let rc = unsafe {
        libc::connect(
            fd,
            &sa as *const SockaddrCtl as *const libc::sockaddr,
            mem::size_of::<SockaddrCtl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err).context("connect utun");
    }

    let mut name_buf = [0u8; 64];
    let mut name_len = name_buf.len() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            name_buf.as_mut_ptr() as *mut libc::c_void,
            &mut name_len,
        )
    };

    let if_name = if rc == 0 && name_len > 0 {
        let len = name_len as usize;
        let slice = &name_buf[..len.min(name_buf.len())];
        CStr::from_bytes_until_nul(slice)
            .ok()
            .and_then(|c| c.to_str().ok())
            .map(|s| s.to_string())
            .unwrap_or_else(|| "utun?".to_string())
    } else {
        "utun?".to_string()
    };

    if if_name.is_empty() {
        bail!("empty utun ifname");
    }

    // SAFETY: fd is an open socket we own.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    Ok((if_name, owned))
}
