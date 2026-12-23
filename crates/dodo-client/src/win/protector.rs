use dodo_core::{NativeSocket, SocketProtector, bind_ipv4_ifindex};
use std::{
    io,
    net::Ipv4Addr,
    sync::atomic::{AtomicU32, Ordering},
};
use windows_sys::Win32::Networking::WinSock::*;

static SOURCE: AtomicU32 = AtomicU32::new(0);
static INDEX: AtomicU32 = AtomicU32::new(0);
pub(crate) struct WindowsSocketProtector;
pub(super) fn update(index: u32, ip: Ipv4Addr) {
    INDEX.store(0, Ordering::Release);
    SOURCE.store(ip.into(), Ordering::Release);
    INDEX.store(index, Ordering::Release);
}
pub(crate) fn source() -> Ipv4Addr {
    SOURCE.load(Ordering::Acquire).into()
}
pub(crate) fn physical_index() -> io::Result<u32> {
    match INDEX.load(Ordering::Acquire) {
        0 => Err(io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            "no physical default route",
        )),
        n => Ok(n),
    }
}
impl SocketProtector for WindowsSocketProtector {
    fn protect(&self, sock: NativeSocket) -> io::Result<()> {
        let index = physical_index()?;
        let ip = source();
        bind_ipv4_ifindex(sock, index)?;
        // TCP sockets arrive before bind. UDP sockets were bound by their creator.
        unsafe {
            let mut local = SOCKADDR_INET::default();
            let mut len = size_of::<SOCKADDR_INET>() as i32;
            if getsockname(sock as _, (&raw mut local).cast(), &mut len) == SOCKET_ERROR {
                let err = WSAGetLastError();
                if err != WSAEINVAL {
                    return Err(io::Error::from_raw_os_error(err));
                }
                let addr = super::netcfg::address(ip.into());
                if bind(
                    sock as _,
                    (&raw const addr).cast(),
                    size_of::<SOCKADDR_IN>() as i32,
                ) == SOCKET_ERROR
                {
                    return Err(io::Error::from_raw_os_error(WSAGetLastError()));
                }
            } else if local.si_family == AF_INET
                && local.Ipv4.sin_addr.S_un.S_addr != u32::from_ne_bytes(ip.octets())
            {
                return Err(io::ErrorKind::AddrNotAvailable.into());
            }
        }
        if index != physical_index()? || ip != source() {
            return Err(io::ErrorKind::NetworkUnreachable.into());
        }
        Ok(())
    }
}
