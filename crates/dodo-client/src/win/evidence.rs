//! Driverless Windows diagnostics. Never export proxy URLs or userinfo.
use super::{netcfg, protector, wide};
use crate::flight_recorder::record;
use dodo_core::AsNativeSocket;
use serde_json::json;
use std::{
    io,
    net::{IpAddr, UdpSocket},
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::*,
    NetworkManagement::IpHelper::*,
    Networking::WinSock::*,
    System::{ProcessStatus::*, Registry::*, Threading::*},
};

pub(crate) fn disable_udp_reset(socket: &UdpSocket) -> io::Result<()> {
    let off = 0i32;
    let mut returned = 0;
    unsafe {
        if WSAIoctl(
            socket.as_native_socket() as _,
            SIO_UDP_CONNRESET,
            (&raw const off).cast(),
            4,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
            None,
        ) == SOCKET_ERROR
        {
            return Err(io::Error::from_raw_os_error(WSAGetLastError()));
        }
    }
    Ok(())
}
pub(crate) fn buffer_size(socket: &UdpSocket, option: i32) -> Option<i32> {
    let mut value = 0i32;
    let mut len = 4;
    let rc = unsafe {
        getsockopt(
            socket.as_native_socket() as _,
            SOL_SOCKET,
            option,
            (&raw mut value).cast(),
            &mut len,
        )
    };
    (rc == 0).then_some(value)
}
pub(crate) fn udp_error(e: &io::Error) {
    let event = match e.raw_os_error() {
        Some(WSAEMSGSIZE) => "WSAEMSGSIZE",
        Some(WSAECONNRESET) => "WSAECONNRESET",
        _ => return,
    };
    record(
        "winsock_udp",
        json!({"event":event,"code":e.raw_os_error()}),
    )
}
// Session 0 HKCU belongs to LocalSystem. Use the pipe peer's loaded user hive
// for WinINET. Never retain the SID, the process token, or the proxy string.
static CLIENT_PID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
pub(crate) fn client(pid: u32) {
    CLIENT_PID.store(pid, std::sync::atomic::Ordering::Release);
}
fn client_sid() -> Option<String> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Security::{Authorization::ConvertSidToStringSidW, *};
    let pid = CLIENT_PID.load(std::sync::atomic::Ordering::Acquire);
    if pid == 0 {
        return None;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let process = OwnedHandle::from_raw_handle(h);
        let mut t = null_mut();
        if OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut t) == 0 {
            return None;
        }
        let token = OwnedHandle::from_raw_handle(t);
        let mut size = 0;
        let mut buf = [0u64; 64];
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buf.as_mut_ptr().cast(),
            size_of_val(&buf) as _,
            &mut size,
        ) == 0
        {
            return None;
        }
        let user = &*buf.as_ptr().cast::<TOKEN_USER>();
        let mut sid = null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut sid) == 0 {
            return None;
        }
        let mut len = 0;
        while *sid.add(len) != 0 {
            len += 1;
        }
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(sid, len));
        LocalFree(sid.cast());
        Some(text)
    }
}
fn proxy() -> serde_json::Value {
    let settings = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let (root, key, scope) = match client_sid() {
        Some(sid) => (
            HKEY_USERS,
            wide(format!(r"{sid}\{settings}")),
            "pipe client",
        ),
        None => (HKEY_CURRENT_USER, wide(settings), "process HKCU"),
    };
    let mut enabled = 0u32;
    let mut len = 4;
    let mut server = [0u16; 2048];
    let mut bytes = size_of_val(&server) as u32;
    let configured = unsafe {
        RegGetValueW(
            root,
            key.as_ptr(),
            wide("ProxyEnable").as_ptr(),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&raw mut enabled).cast(),
            &mut len,
        );
        RegGetValueW(
            root,
            key.as_ptr(),
            wide("ProxyServer").as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            server.as_mut_ptr().cast(),
            &mut bytes,
        ) == 0
            && server[0] != 0
    };
    let present = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
    let http = present("HTTP_PROXY");
    let https = present("HTTPS_PROXY");
    json!({"scope":scope,"ProxyEnable":enabled!=0,"ProxyServerConfigured":configured,"HTTP_PROXY":http,"HTTPS_PROXY":https,"possible_conflict":enabled!=0||http||https})
}
pub(crate) fn refresh() {
    let mut memory = PROCESS_MEMORY_COUNTERS::default();
    let mut handles = 0;
    unsafe {
        let process = GetCurrentProcess();
        GetProcessMemoryInfo(
            process,
            &mut memory,
            size_of::<PROCESS_MEMORY_COUNTERS>() as _,
        );
        GetProcessHandleCount(process, &mut handles);
    }
    let active = netcfg::active();
    crate::network_evidence::set_platform_network_snapshot(Some(json!({
    "platform":"windows","interfaces":netcfg::adapters().ok(),"wintun":active,"wfp_dynamic":active,
    "netcfg":netcfg::snapshot(),"working_set_bytes":memory.WorkingSetSize,"handles":handles,"proxy":proxy()
    })));
}
pub(crate) fn echo(ip: IpAddr) {
    let IpAddr::V4(peer) = ip else { return };
    let source = protector::source();
    if source.is_unspecified() {
        return;
    }
    unsafe {
        let h = IcmpCreateFile();
        if h == INVALID_HANDLE_VALUE {
            return;
        }
        let mut buffer = [0u64; 64];
        let payload = [0u8; 32];
        let n = IcmpSendEcho2Ex(
            h,
            null_mut(),
            None,
            null(),
            u32::from_ne_bytes(source.octets()),
            u32::from_ne_bytes(peer.octets()),
            payload.as_ptr().cast(),
            32,
            null(),
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as _,
            1000,
        );
        let error = GetLastError();
        IcmpCloseHandle(h);
        let reply = &*buffer.as_ptr().cast::<ICMP_ECHO_REPLY>();
        record(
            "icmp_observer",
            json!({"peer":peer,"source":source,"replies":n,"status":if n>0{reply.Status}else{error},"rtt_ms":(n>0).then_some(reply.RoundTripTime)}),
        );
    }
}
