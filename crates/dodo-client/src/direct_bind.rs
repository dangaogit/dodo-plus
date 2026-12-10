//! Resolve the physical default iface and bind IPv4 sockets to it.

use std::io;
use std::net::UdpSocket as StdUdp;
use std::os::fd::AsRawFd;
use std::process::Command;

use dodo_core::bind_ipv4_ifindex;
use tokio::net::UdpSocket;

/// Parse `interface:` from `route -n get default` (macOS) output.
pub fn parse_default_iface(stdout: &str) -> Option<&str> {
    for line in stdout.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("interface:") {
            let name = rest.trim();
            if !name.is_empty() {
                return Some(name);
            }
        }
    }
    None
}

pub fn ifindex_of(name: &str) -> io::Result<u32> {
    let cname = std::ffi::CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "iface name"))?;
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if idx == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(idx)
}

/// Physical ifindex for DIRECT egress. Override: `DODO_BIND_IFINDEX` / `DODO_BIND_IFACE`.
pub fn physical_ifindex() -> io::Result<u32> {
    if let Ok(v) = std::env::var("DODO_BIND_IFINDEX") {
        if let Ok(i) = v.parse::<u32>() {
            if i != 0 {
                return Ok(i);
            }
        }
    }
    if let Ok(name) = std::env::var("DODO_BIND_IFACE") {
        if !name.is_empty() {
            return ifindex_of(&name);
        }
    }
    let name = default_iface_name()?;
    ifindex_of(&name)
}

fn default_iface_name() -> io::Result<String> {
    let out = Command::new("/sbin/route")
        .args(["-n", "get", "default"])
        .output()
        .or_else(|_| {
            Command::new("route")
                .args(["-n", "get", "default"])
                .output()
        })?;
    if !out.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_default_iface(&stdout)
        .map(str::to_string)
        .ok_or_else(|| io::Error::other("no interface in route get default"))
}

/// UDP socket bound to `ifindex` (wildcard local port).
pub fn bound_udp_socket(ifindex: u32) -> io::Result<UdpSocket> {
    let std = StdUdp::bind("0.0.0.0:0")?;
    bind_ipv4_ifindex(std.as_raw_fd(), ifindex)?;
    std.set_nonblocking(true)?;
    UdpSocket::from_std(std)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_macos_route_get() {
        let sample = "\
   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING>
";
        assert_eq!(parse_default_iface(sample), Some("en0"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn lo0_ifindex_nonzero() {
        assert!(ifindex_of("lo0").unwrap() > 0);
    }
}
