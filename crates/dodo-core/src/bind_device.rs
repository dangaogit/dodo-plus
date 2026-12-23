//! Bind an IPv4 socket to a network interface (DIRECT egress).

use crate::protect::NativeSocket;

/// Winsock expects the IPv4 interface index in network byte order.
pub const fn encode_windows_ipv4_unicast_if(ifindex: u32) -> u32 {
    ifindex.to_be()
}

/// Bind `fd` to `ifindex` so packets leave that iface (avoids utun hairpin).
pub fn bind_ipv4_ifindex(fd: NativeSocket, ifindex: u32) -> std::io::Result<()> {
    if ifindex == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "ifindex 0",
        ));
    }
    #[cfg(target_os = "macos")]
    {
        const IP_BOUND_IF: libc::c_int = 25;
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                IP_BOUND_IF,
                (&ifindex as *const u32).cast(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut name = [0u8; libc::IF_NAMESIZE];
        let ptr =
            unsafe { libc::if_indextoname(ifindex, name.as_mut_ptr().cast::<libc::c_char>()) };
        if ptr.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                name.as_ptr().cast(),
                libc::IF_NAMESIZE as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Networking::WinSock::{
            IP_UNICAST_IF, IPPROTO_IP, SOCKET_ERROR, WSAGetLastError, setsockopt,
        };
        let index = encode_windows_ipv4_unicast_if(ifindex);
        let rc = unsafe {
            setsockopt(
                fd as _,
                IPPROTO_IP,
                IP_UNICAST_IF,
                (&raw const index).cast(),
                size_of::<u32>() as i32,
            )
        };
        if rc == SOCKET_ERROR {
            return Err(std::io::Error::from_raw_os_error(unsafe {
                WSAGetLastError()
            }));
        }
        Ok(())
    }
    #[cfg(not(any(
        windows,
        target_os = "macos",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        let _ = fd;
        Err(std::io::Error::other("device bind unsupported on this OS"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_ipv4_interface_index_has_network_byte_order() {
        assert_eq!(
            encode_windows_ipv4_unicast_if(12).to_ne_bytes(),
            [0, 0, 0, 12]
        );
        assert_eq!(
            encode_windows_ipv4_unicast_if(0x12345678).to_ne_bytes(),
            [0x12, 0x34, 0x56, 0x78]
        );
    }

    #[test]
    fn rejects_zero_ifindex() {
        let err = bind_ipv4_ifindex(0, 0).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }
}
