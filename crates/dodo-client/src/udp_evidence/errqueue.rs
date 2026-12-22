//! Linux error queue access. No payload buffer is supplied to recvmsg.
use super::IcmpSocketError;
use std::{
    io,
    mem::{size_of, size_of_val},
    net::{SocketAddr, SocketAddrV6, UdpSocket},
    os::fd::AsRawFd,
};

pub(super) fn enable(sock: &UdpSocket) {
    let set = |level, option| {
        let on: libc::c_int = 1;
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                level,
                option,
                (&on as *const libc::c_int).cast(),
                size_of_val(&on) as _,
            )
        };
        if rc != 0 {
            tracing::debug!(level, option, error = %io::Error::last_os_error(), "UDP error queue unavailable");
        }
    };
    set(libc::SOL_IP, libc::IP_RECVERR);
    if sock.local_addr().is_ok_and(|a| a.is_ipv6()) {
        set(libc::SOL_IPV6, libc::IPV6_RECVERR);
    }
}

pub(super) fn drain(sock: &UdpSocket, mut record: impl FnMut(IcmpSocketError)) {
    for _ in 0..16 {
        // Align ancillary storage for cmsghdr on both 32- and 64-bit ABIs.
        let mut control = [0usize; 64];
        let mut dst: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = (&mut dst as *mut libc::sockaddr_storage).cast();
        msg.msg_namelen = size_of_val(&dst) as _;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = size_of_val(&control) as _;
        let rc = unsafe {
            libc::recvmsg(
                sock.as_raw_fd(),
                &mut msg,
                libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT,
            )
        };
        if rc < 0 {
            break;
        }
        if msg.msg_flags & libc::MSG_CTRUNC != 0 {
            continue;
        }
        // SAFETY: recvmsg returned complete kernel cmsgs in the aligned buffer.
        // Check each payload length before reading the error and optional offender.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if matches!(
                    ((*cmsg).cmsg_level, (*cmsg).cmsg_type),
                    (libc::SOL_IP, libc::IP_RECVERR) | (libc::SOL_IPV6, libc::IPV6_RECVERR)
                ) {
                    let min = libc::CMSG_LEN(size_of::<libc::sock_extended_err>() as _) as usize;
                    let Some(rest) = ((*cmsg).cmsg_len as usize).checked_sub(min) else {
                        break;
                    };
                    let ptr = libc::CMSG_DATA(cmsg).cast::<libc::sock_extended_err>();
                    let ee = ptr.read_unaligned();
                    let offender = address(ptr.add(1).cast(), rest).map(|a| a.ip());
                    let destination = address(msg.msg_name.cast(), msg.msg_namelen as usize);
                    if let Some(error) = IcmpSocketError::parse(
                        ee.ee_origin,
                        ee.ee_type,
                        ee.ee_code,
                        ee.ee_info,
                        offender,
                        destination,
                    ) {
                        record(error);
                    }
                    break;
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }
    }
}

/// SAFETY: `ptr` must point to at least `len` initialized bytes of a kernel sockaddr.
unsafe fn address(ptr: *const u8, len: usize) -> Option<SocketAddr> {
    if len < size_of::<libc::sa_family_t>() {
        return None;
    }
    match unsafe { ptr.cast::<libc::sa_family_t>().read_unaligned() } as i32 {
        libc::AF_INET if len >= size_of::<libc::sockaddr_in>() => {
            let a = unsafe { ptr.cast::<libc::sockaddr_in>().read_unaligned() };
            Some(SocketAddr::from((
                a.sin_addr.s_addr.to_ne_bytes(),
                u16::from_be(a.sin_port),
            )))
        }
        libc::AF_INET6 if len >= size_of::<libc::sockaddr_in6>() => {
            let a = unsafe { ptr.cast::<libc::sockaddr_in6>().read_unaligned() };
            Some(SocketAddr::V6(SocketAddrV6::new(
                a.sin6_addr.s6_addr.into(),
                u16::from_be(a.sin6_port),
                u32::from_be(a.sin6_flowinfo),
                a.sin6_scope_id,
            )))
        }
        _ => None,
    }
}
