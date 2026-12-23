//! DNS hijack / host route bookkeeping and (optional) real macOS exec.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tracing::{info, warn};

/// `networksetup` / `route` / `ifconfig` hang the helper accept loop if unbounded.
const CMD_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Default, Clone)]
pub struct NetcfgState {
    pub mock: bool,
    pub dns: BTreeMap<String, Vec<String>>,
    /// Snapshot taken before hijack (real mode); used when restore map is empty.
    pub prev_dns: BTreeMap<String, Vec<String>>,
    pub routes: Vec<String>,
    /// Last requested utun MTU (create_tun); apply_global_routes reuses it.
    pub tun_mtu: Option<u32>,
}

impl NetcfgState {
    pub fn new(mock: bool) -> Self {
        Self {
            mock,
            dns: BTreeMap::new(),
            prev_dns: BTreeMap::new(),
            routes: Vec::new(),
            tun_mtu: None,
        }
    }
}

fn validate_dns_iface(iface: &str) -> Result<()> {
    if iface.is_empty()
        || iface.len() > 128
        || iface.starts_with('-')
        || iface.chars().any(|c| c.is_control() || c == '\0')
    {
        bail!("invalid DNS network service name: {iface:?}");
    }
    Ok(())
}

fn validate_tun_iface(mock: bool, tun: &str) -> Result<()> {
    if !valid_iface(tun) {
        bail!("invalid TUN interface name: {tun:?}");
    }
    if !mock {
        #[cfg(target_os = "macos")]
        if !tun.starts_with("utun") {
            bail!("real TUN interface on macOS must start with utun, got {tun:?}");
        }
        #[cfg(target_os = "linux")]
        if !tun.starts_with("tun") && !tun.starts_with("dodo") {
            bail!("real TUN interface on Linux must start with tun or dodo, got {tun:?}");
        }
    }
    Ok(())
}

fn parse_ipv4_addr(raw: &str, label: &str) -> Result<Ipv4Addr> {
    if raw.is_empty() || raw.starts_with('-') {
        bail!("invalid {label} IPv4 address: {raw:?}");
    }
    raw.parse::<Ipv4Addr>()
        .with_context(|| format!("invalid {label} IPv4 address: {raw:?}"))
}

fn parse_ip_addr(raw: &str, label: &str) -> Result<IpAddr> {
    if raw.is_empty() || raw.starts_with('-') {
        bail!("invalid {label} IP address: {raw:?}");
    }
    raw.parse::<IpAddr>()
        .with_context(|| format!("invalid {label} IP address: {raw:?}"))
}

fn parse_ipv4_cidr(raw: &str) -> Result<(Ipv4Addr, u8)> {
    if raw.is_empty() || raw.starts_with('-') {
        bail!("invalid IPv4 CIDR: {raw:?}");
    }
    let (addr_s, p) = match raw.split_once('/') {
        Some((a, p)) => (
            a,
            p.parse::<u8>()
                .with_context(|| format!("invalid CIDR prefix in {raw:?}"))?,
        ),
        None => (raw, 32u8),
    };
    if !(1..=32).contains(&p) {
        bail!("CIDR prefix out of range (1..=32): {raw:?}");
    }
    let addr = parse_ipv4_addr(addr_s, "CIDR")?;
    let mask = u32::MAX << (32 - p);
    let network = Ipv4Addr::from(u32::from(addr) & mask);
    Ok((network, p))
}

pub fn hijack_dns(state: &mut NetcfgState, ifaces: &[String], servers: &[String]) -> Result<()> {
    if ifaces.is_empty() {
        bail!("hijack_dns requires at least one iface");
    }
    if servers.is_empty() {
        bail!("hijack_dns requires at least one DNS server");
    }
    for iface in ifaces {
        validate_dns_iface(iface)?;
    }
    let mut validated_servers = Vec::with_capacity(servers.len());
    for s in servers {
        let ip = parse_ip_addr(s, "hijack_dns server")?;
        if !ip.is_loopback() {
            bail!("hijack_dns refuses non-loopback DNS server {ip}");
        }
        validated_servers.push(ip.to_string());
    }

    if state.mock {
        for iface in ifaces {
            state.prev_dns.entry(iface.clone()).or_insert_with(Vec::new);
            state.dns.insert(iface.clone(), validated_servers.clone());
        }
        info!(?ifaces, servers = ?validated_servers, "mock hijack_dns");
        return Ok(());
    }

    for iface in ifaces {
        if !state.prev_dns.contains_key(iface) {
            let current = get_dnsservers(iface)
                .with_context(|| format!("snapshot dns before hijack ({iface})"))?;
            let stored = read_snapshot().and_then(|s| s.prev_dns.get(iface).cloned());
            let prev = snapshot_prev_dns(current, stored);
            state.prev_dns.insert(iface.clone(), prev);
        }
        let mut args = vec!["-setdnsservers".to_string(), iface.clone()];
        args.extend(validated_servers.iter().cloned());
        run_networksetup(&args).with_context(|| format!("hijack dns {iface}"))?;
        state.dns.insert(iface.clone(), validated_servers.clone());
    }
    persist_snapshot(state);
    flush_dns_cache();
    Ok(())
}

pub fn restore_dns(state: &mut NetcfgState, restore: &BTreeMap<String, Vec<String>>) -> Result<()> {
    // Empty map → restore from snapshot taken at hijack (preferred for real mode).
    let map: BTreeMap<String, Vec<String>> = if restore.is_empty() {
        std::mem::take(&mut state.prev_dns)
    } else {
        restore.clone()
    };

    for (iface, servers) in &map {
        validate_dns_iface(iface)?;
        for s in servers {
            if s != "Empty" {
                let _ = parse_ip_addr(s, "restore_dns server")?;
            }
        }
    }

    if state.mock {
        if map.is_empty() {
            state.dns.clear();
            state.prev_dns.clear();
            info!("mock restore_dns cleared all");
            return Ok(());
        }
        for (iface, servers) in &map {
            if servers.is_empty() {
                state.dns.remove(iface);
            } else {
                state.dns.insert(iface.clone(), servers.clone());
            }
        }
        state.prev_dns.clear();
        info!(?map, "mock restore_dns");
        return Ok(());
    }

    if map.is_empty() {
        // Helper restart loses in-memory prev_dns. If we still hijacked to 127.0.0.1,
        // push Empty so the physical iface is not left on the stub forever.
        let hijacked: Vec<String> = state.dns.keys().cloned().collect();
        if hijacked.is_empty() {
            info!("restore_dns: nothing to restore");
            state.dns.clear();
            return Ok(());
        }
        for iface in &hijacked {
            validate_dns_iface(iface)?;
        }
        warn!(
            ?hijacked,
            "restore_dns: no snapshot; setting hijacked ifaces to Empty"
        );
        for iface in hijacked {
            run_networksetup(&["-setdnsservers".into(), iface, "Empty".into()])?;
        }
        state.dns.clear();
        flush_dns_cache();
        return Ok(());
    }

    for (iface, servers) in &map {
        let mut args = vec!["-setdnsservers".to_string(), iface.clone()];
        if servers.is_empty() {
            args.push("Empty".into());
        } else {
            for s in servers {
                if s == "Empty" {
                    args.push("Empty".into());
                } else {
                    args.push(parse_ip_addr(s, "restore_dns server")?.to_string());
                }
            }
        }
        run_networksetup(&args).with_context(|| format!("restore dns {iface}"))?;
        state.dns.remove(iface);
    }
    state.prev_dns.clear();
    flush_dns_cache();
    Ok(())
}

pub fn ensure_host_route(
    state: &mut NetcfgState,
    dest: &str,
    gateway: Option<&str>,
    iface: Option<&str>,
) -> Result<()> {
    let dest_ip = parse_ipv4_addr(dest, "dest")?;
    let dest_s = dest_ip.to_string();
    let gw_s = gateway
        .map(|g| parse_ipv4_addr(g, "gateway").map(|ip| ip.to_string()))
        .transpose()?;
    if let Some(ifn) = iface {
        validate_tun_iface(state.mock, ifn)?;
    }
    if gw_s.is_none() && iface.is_none() {
        bail!("ensure_host_route needs gateway or iface");
    }

    if state.mock {
        if !state.routes.iter().any(|r| r == &dest_s) {
            state.routes.push(dest_s);
        }
        info!(%dest, ?gateway, ?iface, "mock ensure_host_route");
        return Ok(());
    }

    let mut args = vec!["-n".into(), "add".into(), "-host".into(), dest_s.clone()];
    if let Some(ref gw) = gw_s {
        args.push(gw.clone());
    } else if let Some(ifn) = iface {
        args.push("-interface".into());
        args.push(ifn.to_string());
    } else {
        bail!("ensure_host_route needs gateway or iface");
    }

    match run_route(&args) {
        Ok(()) => {}
        Err(e) => {
            let msg = e.to_string();
            if !msg.contains("File exists") && !msg.contains("exists") {
                return Err(e);
            }
            if state.routes.iter().any(|r| r == &dest_s) {
                args[1] = "change".into();
                run_route(&args).context("refresh owned server exclusion gateway")?;
            } else {
                bail!(
                    "server exclusion {dest_s} already exists without ownership; refusing to replace it"
                );
            }
        }
    }
    if !state.routes.iter().any(|r| r == &dest_s) {
        state.routes.push(dest_s);
    }
    persist_snapshot(state);
    Ok(())
}

pub fn remove_host_route(state: &mut NetcfgState, dest: &str) -> Result<()> {
    if dest.is_empty() {
        bail!("remove_host_route requires dest");
    }
    if !state.routes.iter().any(|r| r == dest) {
        bail!("refusing to remove unowned route {dest}");
    }

    if dest.starts_with("v6-") {
        if state.mock {
            state.routes.retain(|r| r != dest);
            info!(%dest, "mock remove_host_route");
            return Ok(());
        }
        return remove_ipv6_owned(state, dest);
    }
    let args = if let Some(rest) = dest.strip_prefix("ifscope:") {
        // Bookkeeping key `ifscope:<iface>:default`.
        let iface = rest.strip_suffix(":default").unwrap_or("");
        if !valid_iface(iface) {
            bail!("ifscope route invalid iface: {dest}");
        }
        vec![
            "-n".into(),
            "delete".into(),
            "-ifscope".into(),
            iface.to_string(),
            "default".into(),
        ]
    } else if let Some(local) = dest.strip_prefix(TUN_LOCAL_PREFIX) {
        let local = parse_ipv4_addr(local, "TUN local route")?;
        vec![
            "-n".into(),
            "delete".into(),
            "-host".into(),
            local.to_string(),
            "-interface".into(),
            "lo0".into(),
        ]
    } else if let Some(cidr) = dest
        .strip_prefix(BYPASS_PREFIX)
        .or_else(|| dest.strip_prefix(TUN_CIDR_PREFIX))
    {
        // Only delete CIDRs we recorded under bypass: / tun-cidr:. Never a raw 192.168/16.
        route_delete_cidr_args(cidr)?
    } else if dest == "0.0.0.0/1" || dest == "128.0.0.0/1" {
        let base = if dest.starts_with("128.") {
            "128.0.0.0"
        } else {
            "0.0.0.0"
        };
        vec![
            "-n".into(),
            "delete".into(),
            "-net".into(),
            base.into(),
            "-netmask".into(),
            "128.0.0.0".into(),
        ]
    } else if dest.contains('/') {
        let (net, prefix) = parse_ipv4_cidr(dest)?;
        if prefix == 32 {
            vec![
                "-n".into(),
                "delete".into(),
                "-host".into(),
                net.to_string(),
            ]
        } else {
            vec![
                "-n".into(),
                "delete".into(),
                "-net".into(),
                net.to_string(),
                "-netmask".into(),
                ipv4_netmask(prefix).to_string(),
            ]
        }
    } else {
        let ip = parse_ipv4_addr(dest, "dest")?;
        vec![
            "-n".into(),
            "delete".into(),
            "-host".into(),
            ip.to_string(),
        ]
    };

    if state.mock {
        state.routes.retain(|r| r != dest);
        info!(%dest, "mock remove_host_route");
        return Ok(());
    }

    match run_route(&args) {
        Ok(()) => {}
        Err(e) => {
            let msg = e.to_string();
            if !msg.contains("not in table") && !msg.contains("not found") {
                return Err(e);
            }
            warn!(%dest, "route already absent");
        }
    }
    state.routes.retain(|r| r != dest);
    persist_snapshot(state);
    Ok(())
}

/// OpenVPN-style split default via TUN (`0.0.0.0/1` + `128.0.0.0/1`).
pub fn ensure_net_route(state: &mut NetcfgState, cidr: &str, iface: &str) -> Result<()> {
    validate_tun_iface(state.mock, iface)?;
    let (net_ip, prefix) = parse_ipv4_cidr(cidr)?;
    let key = format!("{net_ip}/{prefix}");
    if state.mock {
        if !state.routes.iter().any(|r| r == &key) {
            state.routes.push(key);
        }
        info!(%cidr, %iface, "mock ensure_net_route");
        return Ok(());
    }
    let args = if prefix == 32 {
        vec![
            "-n".into(),
            "add".into(),
            "-host".into(),
            net_ip.to_string(),
            "-interface".into(),
            iface.to_string(),
        ]
    } else {
        vec![
            "-n".into(),
            "add".into(),
            "-net".into(),
            net_ip.to_string(),
            "-netmask".into(),
            ipv4_netmask(prefix).to_string(),
            "-interface".into(),
            iface.to_string(),
        ]
    };
    match run_route(&args) {
        Ok(()) => {}
        Err(e) => {
            let msg = e.to_string();
            if !msg.contains("File exists") && !msg.contains("exists") {
                return Err(e);
            }
            warn!(%key, "net route already exists");
        }
    }
    if !state.routes.iter().any(|r| r == &key) {
        state.routes.push(key);
    }
    persist_snapshot(state);
    Ok(())
}

/// Default point-to-point addresses for a freshly created utun.
/// Without a local address, macOS silently refuses usable `-interface` routes.
pub fn default_tun_ipv4() -> (String, String) {
    let local = std::env::var("DODO_TUN_LOCAL").unwrap_or_else(|_| "10.8.0.2".into());
    let peer = std::env::var("DODO_TUN_PEER").unwrap_or_else(|_| "10.8.0.1".into());
    (local, peer)
}

/// Requested MTU, else `DODO_TUN_MTU`, else 1380. Range 576..=1500.
pub fn resolve_tun_mtu(requested: Option<u32>) -> u32 {
    requested
        .or_else(|| {
            std::env::var("DODO_TUN_MTU")
                .ok()
                .and_then(|s| s.parse().ok())
        })
        .filter(|&n| (576..=1500).contains(&n))
        .unwrap_or(1380)
}

/// `ifconfig <tun> inet <local> <peer> up` so split-default routes can bind to the iface.
pub fn configure_tun_ipv4(state: &NetcfgState, tun: &str, local: &str, peer: &str) -> Result<()> {
    validate_tun_iface(state.mock, tun)?;
    let local_ip = parse_ipv4_addr(local, "tun local")?;
    let peer_ip = parse_ipv4_addr(peer, "tun peer")?;
    let local_s = local_ip.to_string();
    let peer_s = peer_ip.to_string();
    if state.mock {
        info!(%tun, local = %local_s, peer = %peer_s, "mock configure_tun_ipv4");
        return Ok(());
    }
    let out = run_with_timeout(
        "/sbin/ifconfig",
        &[
            tun.to_string(),
            "inet".into(),
            local_s.clone(),
            peer_s.clone(),
            "up".into(),
        ],
        CMD_TIMEOUT,
    )
    .context("exec /sbin/ifconfig")?;
    if !out.status.success() {
        bail!(
            "ifconfig {tun} inet {local_s} {peer_s} up: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let mtu = resolve_tun_mtu(state.tun_mtu);
    let mtu_out = run_with_timeout(
        "/sbin/ifconfig",
        &[tun.to_string(), "mtu".into(), mtu.to_string()],
        CMD_TIMEOUT,
    )
    .context("exec ifconfig mtu")?;
    if !mtu_out.status.success() {
        warn!(
            %tun,
            mtu,
            err = %String::from_utf8_lossy(&mtu_out.stderr),
            "ifconfig mtu failed (continuing)"
        );
    } else {
        info!(%tun, mtu, "tun mtu set");
    }
    info!(%tun, local = %local_s, peer = %peer_s, "tun ipv4 configured");
    Ok(())
}

fn route_uses_iface(dest: &str, iface: &str) -> Result<bool> {
    let dest_ip = parse_ip_addr(dest, "route get dest")?;
    let out = run_with_timeout(
        "/sbin/route",
        &["-n".into(), "get".into(), dest_ip.to_string()],
        CMD_TIMEOUT,
    )
    .context("exec route get")?;
    if !out.status.success() {
        bail!("route get {dest_ip}: {}", String::from_utf8_lossy(&out.stderr));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    Ok(stdout.lines().any(|l| {
        let l = l.trim();
        l.starts_with("interface:") && l.contains(iface)
    }))
}

/// Bookkeeping key for the physical-iface scoped default (`route add -ifscope`).
fn ifscope_default_key(iface: &str) -> String {
    format!("ifscope:{iface}:default")
}

/// Keep DIRECT egress working after split-default: `IP_BOUND_IF` sockets on the
/// physical iface otherwise get ENETUNREACH because 8.8.8.8's best route is utun.
fn ensure_ifscope_default(state: &mut NetcfgState, iface: &str, gateway: &str) -> Result<()> {
    if !valid_iface(iface) {
        bail!("invalid physical interface name: {iface:?}");
    }
    let gw_ip = parse_ipv4_addr(gateway, "ifscope gateway")?;
    let gw_s = gw_ip.to_string();
    let key = ifscope_default_key(iface);
    if state.mock {
        if !state.routes.iter().any(|r| r == &key) {
            state.routes.push(key);
        }
        info!(%iface, gateway = %gw_s, "mock ensure_ifscope_default");
        return Ok(());
    }
    let mut args = vec![
        "-n".into(),
        "add".into(),
        "-ifscope".into(),
        iface.to_string(),
        "default".into(),
        gw_s.clone(),
    ];
    match run_route(&args) {
        Ok(()) => {}
        Err(e) => {
            let msg = e.to_string();
            if !msg.contains("File exists") && !msg.contains("exists") {
                return Err(e);
            }
            if state.routes.contains(&key) {
                args[1] = "change".into();
                run_route(&args).context("refresh owned scoped default gateway")?;
            } else {
                // The OS often already owns this scoped default. Do not claim it.
                return Ok(());
            }
        }
    }
    if !state.routes.iter().any(|r| r == &key) {
        state.routes.push(key);
    }
    persist_snapshot(state);
    info!(%iface, gateway = %gw_s, "ifscope default applied");
    Ok(())
}

fn iface_for_dest(dest: &str) -> Result<String> {
    let dest_ip = parse_ip_addr(dest, "iface_for_dest")?;
    let out = run_with_timeout(
        "/sbin/route",
        &["-n".into(), "get".into(), dest_ip.to_string()],
        CMD_TIMEOUT,
    )
    .context("exec route get dest")?;
    if !out.status.success() {
        bail!(
            "route get {dest_ip}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("interface:") {
            let name = rest.trim();
            if !name.is_empty() {
                return Ok(name.to_string());
            }
        }
    }
    bail!("no interface in route get {dest_ip}")
}

fn ipv4_netmask(prefix: u8) -> Ipv4Addr {
    let bits = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    Ipv4Addr::from(bits)
}

/// Normalize a client-supplied IPv4 CIDR. Rejects `/0`–`/7`, IPv6, `0.0.0.0/n`,
/// loopback (`127.0.0.0/8`), multicast (`224.0.0.0/4`), and Class E (`240.0.0.0/4`).
fn parse_safe_ipv4_cidr(raw: &str) -> Option<(Ipv4Addr, u8)> {
    let (addr_s, p) = match raw.split_once('/') {
        Some((a, p)) => (a, p.parse().ok()?),
        None => (raw, 32u8),
    };
    let addr: Ipv4Addr = addr_s.parse().ok()?;
    if !(8..=32).contains(&p) {
        return None;
    }
    let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
    let network = Ipv4Addr::from(u32::from(addr) & mask);
    if network.is_unspecified()
        || network.is_loopback()
        || network.is_multicast()
        || network.octets()[0] >= 240
    {
        return None;
    }
    Some((network, p))
}

fn normalize_cidrs(raw: &[String]) -> HashSet<String> {
    raw.iter()
        .filter_map(|s| parse_safe_ipv4_cidr(s))
        .map(|(addr, p)| format!("{addr}/{p}"))
        .collect()
}

fn route_delete_cidr_args(cidr: &str) -> Result<Vec<String>> {
    let (addr, prefix) = parse_safe_ipv4_cidr(cidr)
        .with_context(|| format!("invalid owned CIDR route: {cidr:?}"))?;
    if prefix == 32 {
        return Ok(vec![
            "-n".into(),
            "delete".into(),
            "-host".into(),
            addr.to_string(),
        ]);
    }
    Ok(vec![
        "-n".into(),
        "delete".into(),
        "-net".into(),
        addr.to_string(),
        "-netmask".into(),
        ipv4_netmask(prefix).to_string(),
    ])
}

fn route_add_cidr_args(addr: Ipv4Addr, prefix: u8, via: RouteVia<'_>) -> Vec<String> {
    let mut args = vec!["-n".into(), "add".into()];
    if prefix == 32 {
        args.push("-host".into());
        args.push(addr.to_string());
    } else {
        args.push("-net".into());
        args.push(addr.to_string());
        args.push("-netmask".into());
        args.push(ipv4_netmask(prefix).to_string());
    }
    match via {
        RouteVia::Gateway(gw) => args.push(gw.to_string()),
        RouteVia::Interface(iface) => {
            args.push("-interface".into());
            args.push(iface.to_string());
        }
    }
    args
}

enum RouteVia<'a> {
    Gateway(&'a str),
    Interface(&'a str),
}

fn route_gateway_of(dest: &str) -> Option<String> {
    let dest_ip = parse_ip_addr(dest, "route_gateway_of").ok()?;
    let out = run_with_timeout(
        "/sbin/route",
        &["-n".into(), "get".into(), dest_ip.to_string()],
        CMD_TIMEOUT,
    )
    .ok()?;
    if !out.status.success() {
        return None;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("gateway:") {
            let gw = rest.trim();
            if !gw.is_empty() {
                return Some(gw.to_string());
            }
        }
    }
    None
}

fn remember_route(state: &mut NetcfgState, key: String) {
    if !state.routes.iter().any(|r| r == &key) {
        state.routes.push(key);
    }
    persist_snapshot(state);
}

fn sync_keyed_cidrs(
    state: &mut NetcfgState,
    prefix: &str,
    want: &HashSet<String>,
    mut add: impl FnMut(&mut NetcfgState, &str),
) {
    let have: HashSet<String> = state
        .routes
        .iter()
        .filter_map(|r| r.strip_prefix(prefix).map(str::to_string))
        .collect();
    for extra in have.difference(want) {
        let key = format!("{prefix}{extra}");
        let _ = remove_host_route(state, &key);
    }
    for cidr in want.difference(&have) {
        add(state, cidr);
    }
}

fn ensure_bypass_route(state: &mut NetcfgState, cidr: &str, gateway: &str) {
    let Some((addr, prefix)) = parse_safe_ipv4_cidr(cidr) else {
        warn!(%cidr, "skip invalid DIRECT bypass cidr");
        return;
    };
    let Ok(gw_ip) = parse_ipv4_addr(gateway, "bypass gateway") else {
        warn!(%gateway, "skip DIRECT bypass with invalid gateway");
        return;
    };
    let gw_s = gw_ip.to_string();
    let key = format!("{BYPASS_PREFIX}{addr}/{prefix}");
    if state.routes.iter().any(|r| r == &key) {
        return;
    }
    if state.mock {
        remember_route(state, key);
        info!(%cidr, gateway = %gw_s, "mock ensure_bypass_route");
        return;
    }
    let args = route_add_cidr_args(addr, prefix, RouteVia::Gateway(&gw_s));
    match run_route(&args) {
        Ok(()) => remember_route(state, key),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("File exists") || msg.contains("exists") {
                // Only claim a pre-existing route when it already points at our gateway.
                // Connected /24s and the explicit TUN local host route stay more
                // specific and are never booked here.
                let sample = addr.to_string();
                if route_gateway_of(&sample).as_deref() == Some(gw_s.as_str()) {
                    warn!(%cidr, gateway = %gw_s, "bypass exists via our gateway; taking ownership");
                    remember_route(state, key);
                } else {
                    warn!(
                        %cidr,
                        gateway = %gw_s,
                        "bypass already exists via another nexthop; not taking ownership"
                    );
                }
            } else {
                warn!(error = %e, %cidr, "ensure bypass route failed");
            }
        }
    }
}

fn ensure_tun_cidr_route(state: &mut NetcfgState, cidr: &str, tun: &str) {
    if validate_tun_iface(state.mock, tun).is_err() {
        warn!(%tun, "skip tun-cidr for invalid tun");
        return;
    }
    let Some((addr, prefix)) = parse_safe_ipv4_cidr(cidr) else {
        warn!(%cidr, "skip invalid tun-cidr");
        return;
    };
    let key = format!("{TUN_CIDR_PREFIX}{addr}/{prefix}");
    if state.routes.iter().any(|r| r == &key) {
        return;
    }
    if state.mock {
        remember_route(state, key);
        info!(%cidr, %tun, "mock ensure_tun_cidr_route");
        return;
    }
    let args = route_add_cidr_args(addr, prefix, RouteVia::Interface(tun));
    match run_route(&args) {
        Ok(()) => remember_route(state, key),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("File exists") || msg.contains("exists") {
                if route_uses_iface(&addr.to_string(), tun).unwrap_or(false) {
                    warn!(%cidr, %tun, "tun-cidr exists on tun; taking ownership");
                    remember_route(state, key);
                } else {
                    warn!(%cidr, %tun, "tun-cidr exists off-tun; not taking ownership");
                }
            } else {
                warn!(error = %e, %cidr, "ensure tun-cidr failed");
            }
        }
    }
}

fn sync_bypass_routes(state: &mut NetcfgState, gateway: &str, direct_cidrs: &[String]) {
    let want = normalize_cidrs(direct_cidrs);
    sync_keyed_cidrs(state, BYPASS_PREFIX, &want, |st, cidr| {
        ensure_bypass_route(st, cidr, gateway);
    });
}

fn sync_tun_cidr_routes(state: &mut NetcfgState, tun: &str, tunnel_cidrs: &[String]) {
    let want = normalize_cidrs(tunnel_cidrs);
    sync_keyed_cidrs(state, TUN_CIDR_PREFIX, &want, |st, cidr| {
        ensure_tun_cidr_route(st, cidr, tun);
    });
}

const BYPASS_PREFIX: &str = "bypass:";
const TUN_CIDR_PREFIX: &str = "tun-cidr:";
const TUN_LOCAL_PREFIX: &str = "tun-local:";

/// macOS point-to-point configuration installs a route to the peer, but does
/// not necessarily install one to the local address. Without this host route,
/// same-host UDP (including WebRTC ICE) follows a DIRECT bypass or split default.
fn ensure_tun_local_route(state: &mut NetcfgState, local: &str) -> Result<()> {
    let local: Ipv4Addr = local.parse().context("invalid TUN local IPv4 address")?;
    let key = format!("{TUN_LOCAL_PREFIX}{local}");
    let stale: Vec<_> = state
        .routes
        .iter()
        .filter(|r| r.starts_with(TUN_LOCAL_PREFIX) && *r != &key)
        .cloned()
        .collect();
    for route in stale {
        remove_host_route(state, &route)?;
    }
    if state.mock {
        remember_route(state, key);
        return Ok(());
    }
    // Retry even when booked: an external route deletion must be repaired on
    // reload. A pre-existing loopback route can be used without claiming it.
    match run_route(&[
        "-n".into(),
        "add".into(),
        "-host".into(),
        local.to_string(),
        "-interface".into(),
        "lo0".into(),
    ]) {
        Ok(()) => remember_route(state, key),
        Err(error) => {
            let message = error.to_string();
            if !message.contains("exists") {
                return Err(error).context("install TUN local loopback route");
            }
        }
    }
    if !route_uses_iface(&local.to_string(), "lo0")? {
        bail!(
            "TUN local address {local} is not routed to lo0; refusing to replace an existing route"
        );
    }
    Ok(())
}

/// Global mode: host route to `server` via physical `gateway`, then split-default via `tun`.
///
/// `direct_cidrs` are installed via `gateway` and booked as `bypass:<cidr>` — only those
/// keys are deleted later. `tunnel_cidrs` overlapping a DIRECT bypass stay on `tun`
/// (`tun-cidr:<cidr>`). Neither list is guessed from RFC1918; missing snapshot must not
/// delete a LAN route we never recorded.
pub fn apply_global_routes(
    state: &mut NetcfgState,
    tun: &str,
    server: &str,
    gateway: &str,
    direct_cidrs: &[String],
    tunnel_cidrs: &[String],
) -> Result<()> {
    validate_tun_iface(state.mock, tun)?;
    let server_ip = parse_ipv4_addr(server, "server")?;
    let gw_ip = parse_ipv4_addr(gateway, "gateway")?;
    let server_s = server_ip.to_string();
    let gw_s = gw_ip.to_string();

    let (local, peer) = default_tun_ipv4();
    configure_tun_ipv4(state, tun, &local, &peer)?;
    ensure_tun_local_route(state, &local)?;
    ensure_host_route(state, &server_s, Some(&gw_s), None)?;
    // Scoped default must exist *before* /1 capture, otherwise `route get <gw>`
    // may already list utun and DIRECT bind stays black-holed.
    if state.mock {
        ensure_ifscope_default(state, "mock-en0", &gw_s)?;
    } else if let Ok(ifn) = iface_for_dest(&gw_s) {
        if ifn != tun {
            if let Err(e) = ensure_ifscope_default(state, &ifn, &gw_s) {
                warn!(error = %e, %ifn, "ifscope default failed; DIRECT public IPs will be unreachable");
            }
        }
    } else {
        warn!(gateway = %gw_s, "no physical iface for ifscope default");
    }
    // Bypass before /1 so LAN already has a more-specific physical route.
    sync_bypass_routes(state, &gw_s, direct_cidrs);
    sync_tun_cidr_routes(state, tun, tunnel_cidrs);
    ensure_net_route(state, "0.0.0.0/1", tun)?;
    ensure_net_route(state, "128.0.0.0/1", tun)?;
    if !state.mock {
        // Fail loud when route(8) "succeeds" but traffic still leaves via en0
        // (typical when utun had no address — historical silent break).
        if !route_uses_iface("8.8.8.8", tun)? {
            bail!("global routes did not take effect: route get 8.8.8.8 is not via {tun}");
        }
    }
    persist_snapshot(state);
    info!(
        %tun,
        %server,
        %gateway,
        bypass = direct_cidrs.len(),
        tun_cidrs = tunnel_cidrs.len(),
        "global routes applied"
    );
    Ok(())
}

fn valid_iface(iface: &str) -> bool {
    iface
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphabetic)
        && iface.len() <= 32
        && iface
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

fn ipv6_route_args(verb: &str, iface: &str, cidr: &str) -> Result<Vec<String>> {
    if !valid_iface(iface) || !matches!(cidr, "::/1" | "8000::/1" | "fc00::/7") {
        bail!("invalid owned IPv6 route");
    }
    Ok(["-n", verb, "-inet6", "-net", cidr, "-interface", iface]
        .into_iter()
        .map(str::to_owned)
        .collect())
}

fn remove_ipv6_owned(state: &mut NetcfgState, key: &str) -> Result<()> {
    // Never remove a route merely because it resembles our capture layout.
    if !state.routes.iter().any(|r| r == key) {
        return Ok(());
    }
    if let Some(tun) = key.strip_prefix("v6-addr:") {
        if !valid_iface(tun) {
            bail!("invalid owned IPv6 interface");
        }
        let out = run_with_timeout(
            "/sbin/ifconfig",
            &[
                tun.into(),
                "inet6".into(),
                "fd00:d0d0::1".into(),
                "delete".into(),
            ],
            CMD_TIMEOUT,
        )?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            if !err.contains("Can't assign requested address") && !err.contains("does not exist") {
                bail!("remove IPv6 address: {err}");
            }
        }
    } else if let Some(rest) = key.strip_prefix("v6-route:") {
        let (iface, cidr) = rest.split_once(':').context("invalid owned IPv6 key")?;
        if let Err(e) = run_route(&ipv6_route_args("delete", iface, cidr)?) {
            if !e.to_string().contains("not in table") && !e.to_string().contains("not found") {
                return Err(e);
            }
        }
    } else {
        bail!("invalid IPv6 ownership key");
    }
    state.routes.retain(|r| r != key);
    persist_snapshot(state);
    Ok(())
}

/// Capture global IPv6 into the local rejector. Book only successful additions;
/// existing routes are never replaced or claimed. Snapshot recovery uses the
/// same ownership keys as normal teardown and owner-watch cleanup.
pub fn ensure_ipv6_capture(
    state: &mut NetcfgState,
    tun: &str,
    gateway: &str,
    lan_bypass: bool,
) -> Result<()> {
    validate_tun_iface(state.mock, tun)?;
    let gw_for_real = if state.mock {
        if gateway.is_empty()
            || gateway.starts_with('-')
            || gateway.chars().any(|c| c.is_control() || c == '\0')
        {
            bail!("invalid IPv6 capture gateway");
        }
        gateway.to_string()
    } else {
        parse_ipv4_addr(gateway, "IPv6 capture gateway")?.to_string()
    };
    let physical = if lan_bypass {
        let iface = if state.mock {
            "mock-en0".to_owned()
        } else {
            iface_for_dest(&gw_for_real)?
        };
        if !valid_iface(&iface) || iface == tun || iface.starts_with("utun") {
            bail!("IPv6 LAN bypass requires physical interface");
        }
        Some(iface)
    } else {
        None
    };
    let addr_key = format!("v6-addr:{tun}");
    let mut desired = vec![(tun, "::/1"), (tun, "8000::/1")];
    if let Some(ref iface) = physical {
        desired.insert(0, (iface, "fc00::/7"));
    }
    let desired_keys: Vec<String> = desired
        .iter()
        .map(|(iface, cidr)| format!("v6-route:{iface}:{cidr}"))
        .collect();
    let stale: Vec<_> = state
        .routes
        .iter()
        .filter(|k| {
            (k.starts_with("v6-route:") && !desired_keys.contains(k))
                || (k.starts_with("v6-addr:") && *k != &addr_key)
        })
        .cloned()
        .collect();
    for key in stale.into_iter().rev() {
        remove_host_route(state, &key)?;
    }
    if !state.routes.contains(&addr_key) {
        if !state.mock {
            let current = run_with_timeout("/sbin/ifconfig", &[tun.into()], CMD_TIMEOUT)?;
            if String::from_utf8_lossy(&current.stdout)
                .split_whitespace()
                .any(|word| word == "fd00:d0d0::1")
            {
                bail!("IPv6 TUN address already exists without ownership");
            }
            let out = run_with_timeout(
                "/sbin/ifconfig",
                &[
                    tun.into(),
                    "inet6".into(),
                    "fd00:d0d0::1".into(),
                    "prefixlen".into(),
                    "128".into(),
                    "alias".into(),
                ],
                CMD_TIMEOUT,
            )?;
            if !out.status.success() {
                bail!(
                    "configure IPv6 TUN: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
        remember_route(state, addr_key);
    }
    for ((iface, cidr), key) in desired.into_iter().zip(desired_keys) {
        let owned = state.routes.contains(&key);
        if !state.mock {
            if let Err(e) = run_route(&ipv6_route_args("add", iface, cidr)?) {
                // Repair deleted owned routes; never adopt an existing foreign route.
                if !owned || !e.to_string().contains("exists") {
                    return Err(e);
                }
            }
        }
        if !owned {
            remember_route(state, key);
        }
    }
    if !state.mock {
        for dest in ["2001:4860:4860::8888", "9000::1"] {
            let out = run_with_timeout(
                "/sbin/route",
                &["-n".into(), "get".into(), "-inet6".into(), dest.into()],
                CMD_TIMEOUT,
            )?;
            let uses_tun = out.status.success()
                && String::from_utf8_lossy(&out.stdout).lines().any(|l| {
                    l.trim()
                        .strip_prefix("interface:")
                        .is_some_and(|i| i.trim() == tun)
                });
            if !uses_tun {
                bail!("IPv6 capture verification failed for {dest}");
            }
        }
    }
    persist_snapshot(state);
    Ok(())
}

pub fn clear_ipv6_capture(state: &mut NetcfgState) -> Result<()> {
    let owned: Vec<_> = state
        .routes
        .iter()
        .filter(|r| r.starts_with("v6-"))
        .cloned()
        .collect();
    let mut error = None;
    for key in owned.into_iter().rev() {
        if let Err(e) = remove_host_route(state, &key) {
            error = Some(e);
        }
    }
    match error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Remove split-default, booked bypass / tun-cidr routes, and optional server exclude.
pub fn clear_global_routes(state: &mut NetcfgState, server: Option<&str>) -> Result<()> {
    let server_ip = server
        .map(|s| parse_ipv4_addr(s, "server").map(|ip| ip.to_string()))
        .transpose()?;
    let owned: Vec<String> = state
        .routes
        .iter()
        .filter(|r| {
            r.starts_with("ifscope:")
                || r.starts_with(BYPASS_PREFIX)
                || r.starts_with(TUN_CIDR_PREFIX)
                || r.starts_with(TUN_LOCAL_PREFIX)
        })
        .cloned()
        .collect();
    for key in owned {
        let _ = remove_host_route(state, &key);
    }
    let _ = remove_host_route(state, "0.0.0.0/1");
    let _ = remove_host_route(state, "128.0.0.0/1");
    if let Some(ref s) = server_ip {
        let _ = remove_host_route(state, s);
    }
    persist_snapshot(state);
    info!(?server, "global routes cleared");
    Ok(())
}

/// Best-effort cleanup of the two fixed split-default routes when helper lost
/// bookkeeping (crash/replace before first snapshot). Never accepts arbitrary destinations.
fn remove_split_default_leftover(cidr: &str) {
    let base = match cidr {
        "0.0.0.0/1" => "0.0.0.0",
        "128.0.0.0/1" => "128.0.0.0",
        _ => return,
    };
    let _ = run_route(&[
        "-n".into(),
        "delete".into(),
        "-net".into(),
        base.into(),
        "-netmask".into(),
        "128.0.0.0".into(),
    ]);
}

/// Restore every recorded DNS iface and delete every recorded host route.
pub fn reset_all(state: &mut NetcfgState) -> Result<()> {
    let ipv6_result = clear_ipv6_capture(state);
    let routes: Vec<String> = state.routes.clone();
    for dest in routes {
        if dest.starts_with("v6-") {
            continue;
        }
        let _ = remove_host_route(state, &dest);
    }
    // Always try the Capture leftovers even if bookkeeping was lost (helper replace).
    if !state.mock {
        for cidr in ["0.0.0.0/1", "128.0.0.0/1"] {
            remove_split_default_leftover(cidr);
        }
    }
    // Empty map → restore from prev_dns snapshot (or clear mock).
    restore_dns(state, &BTreeMap::new())?;
    state.dns.clear();
    state.prev_dns.clear();
    state.routes.retain(|key| key.starts_with("v6-"));
    if let Err(e) = ipv6_result {
        persist_snapshot(state);
        return Err(e).context("IPv6 cleanup incomplete; ownership snapshot retained");
    }
    if !state.mock {
        clear_snapshot();
    }
    Ok(())
}

/// On helper start: restore Capture from the on-disk snapshot (client SIGKILL).
pub fn recover_leftover_capture(state: &mut NetcfgState) -> Result<()> {
    if state.mock {
        return Ok(());
    }
    if let Some(snap) = read_snapshot() {
        info!(
            routes = snap.routes.len(),
            dns_ifaces = snap.prev_dns.len(),
            "recover leftover capture from snapshot"
        );
        let mut prev = snap.prev_dns;
        for servers in prev.values_mut() {
            if is_dodo_stub_dns(servers) {
                servers.clear();
            }
        }
        state.prev_dns = prev;
        state.routes = snap.routes;
        return reset_all(state);
    }
    // No snapshot (upgrade / crash before first persist): restore stub DNS and
    // the well-known /1 leftovers only. Do *not* delete RFC1918 / 169.254 — those
    // may be the OS connected routes, not ours.
    if let Ok(dns) = get_dnsservers("Wi-Fi") {
        if is_dodo_stub_dns(&dns) {
            warn!("Wi-Fi DNS is 127.0.0.1 with no snapshot; restoring Empty");
            let _ = run_networksetup(&["-setdnsservers".into(), "Wi-Fi".into(), "Empty".into()]);
            flush_dns_cache();
        }
    }
    for cidr in ["0.0.0.0/1", "128.0.0.0/1"] {
        remove_split_default_leftover(cidr);
    }
    Ok(())
}

#[derive(Debug, Clone, Default)]
struct NetcfgSnapshot {
    prev_dns: BTreeMap<String, Vec<String>>,
    routes: Vec<String>,
}

pub(crate) fn is_dodo_stub_dns(servers: &[String]) -> bool {
    matches!(
        servers,
        [s] if s == "127.0.0.1" || s == "::1"
    )
}

/// If the iface is already pointing at our stub, do not record that as "original" DNS.
pub(crate) fn snapshot_prev_dns(current: Vec<String>, stored: Option<Vec<String>>) -> Vec<String> {
    if is_dodo_stub_dns(&current) {
        stored.unwrap_or_default()
    } else {
        current
    }
}

const VAR_RUN_SNAPSHOT_PATH: &str = "/var/run/dodo-plus/netcfg-snapshot.json";

fn snapshot_path_for(euid: u32, env_override: Option<&str>, sys_dir_exists: bool) -> PathBuf {
    if euid == 0 {
        return PathBuf::from(VAR_RUN_SNAPSHOT_PATH);
    }
    if let Some(p) = env_override {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    let sys = PathBuf::from(VAR_RUN_SNAPSHOT_PATH);
    if sys_dir_exists {
        return sys;
    }
    PathBuf::from("/tmp/dodo-plus-netcfg-snapshot.json")
}

fn snapshot_path() -> PathBuf {
    let euid = unsafe { libc::geteuid() } as u32;
    let env_override = std::env::var("DODO_NETCFG_SNAPSHOT").ok();
    let sys_dir_exists = Path::new(VAR_RUN_SNAPSHOT_PATH)
        .parent()
        .is_some_and(|p| p.is_dir());
    snapshot_path_for(euid, env_override.as_deref(), sys_dir_exists)
}

fn persist_snapshot(state: &NetcfgState) {
    if state.mock {
        return;
    }
    let _ = write_snapshot_to(&snapshot_path(), state);
}

fn clear_snapshot() {
    let p = snapshot_path();
    let euid = unsafe { libc::geteuid() } as u32;
    if let Ok(meta) = fs::symlink_metadata(&p) {
        if !meta.file_type().is_symlink() && meta.file_type().is_file() && meta.uid() == euid {
            let _ = fs::remove_file(&p);
        }
    }
}

fn read_snapshot() -> Option<NetcfgSnapshot> {
    read_snapshot_from(&snapshot_path())
}

fn write_snapshot_to(path: &Path, state: &NetcfgState) -> Result<()> {
    let euid = unsafe { libc::geteuid() } as u32;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && parent != Path::new("/") {
            fs::create_dir_all(parent)
                .with_context(|| format!("create snapshot parent {}", parent.display()))?;
            if euid == 0 && parent == Path::new("/var/run/dodo-plus") {
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o755));
            }
        }
    }
    if let Ok(lmeta) = fs::symlink_metadata(path) {
        if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
            bail!("refusing symlink or non-regular snapshot path {}", path.display());
        }
    }
    let v = serde_json::json!({
        "prev_dns": state.prev_dns,
        "routes": state.routes,
    });
    let bytes = serde_json::to_vec_pretty(&v)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("open netcfg snapshot {}", path.display()))?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != euid {
        bail!(
            "refusing snapshot {} with unexpected type or owner (uid {}, expected {euid})",
            path.display(),
            meta.uid()
        );
    }
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(&bytes)
        .with_context(|| format!("write netcfg snapshot {}", path.display()))?;
    file.sync_all()?;
    Ok(())
}

fn read_snapshot_from(path: &Path) -> Option<NetcfgSnapshot> {
    let euid = unsafe { libc::geteuid() } as u32;
    let lmeta = fs::symlink_metadata(path).ok()?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        warn!(path = %path.display(), "refusing symlink or non-regular netcfg snapshot");
        return None;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let fmeta = file.metadata().ok()?;
    if !fmeta.is_file() || fmeta.uid() != euid || (fmeta.mode() & 0o022) != 0 {
        warn!(
            path = %path.display(),
            uid = fmeta.uid(),
            mode = format!("{:o}", fmeta.mode() & 0o777),
            "refusing untrusted netcfg snapshot"
        );
        return None;
    }
    let mut raw = Vec::new();
    file.take(1024 * 1024).read_to_end(&mut raw).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    Some(NetcfgSnapshot {
        prev_dns: serde_json::from_value(v.get("prev_dns")?.clone()).ok()?,
        routes: serde_json::from_value(v.get("routes")?.clone()).ok()?,
    })
}

/// Spawn + wait with a hard kill so a wedged `networksetup` cannot pin the helper.
pub(crate) fn run_with_timeout(
    program: &str,
    args: &[String],
    timeout: Duration,
) -> Result<std::process::Output> {
    let child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawn {program}"))?;
    let pid = child.id();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    match rx.recv_timeout(timeout) {
        Ok(out) => out.with_context(|| format!("wait {program}")),
        Err(_) => {
            unsafe {
                libc::kill(pid as i32, libc::SIGKILL);
            }
            let _ = rx.recv_timeout(Duration::from_secs(2));
            bail!(
                "{program} timed out after {}ms (killed pid {pid})",
                timeout.as_millis()
            );
        }
    }
}

/// Read current DNS servers for a network service (`networksetup -getdnsservers`).
pub fn get_dnsservers(iface: &str) -> Result<Vec<String>> {
    validate_dns_iface(iface)?;
    let out = run_with_timeout(
        "/usr/sbin/networksetup",
        &["-getdnsservers".into(), iface.to_string()],
        CMD_TIMEOUT,
    )
    .context("exec /usr/sbin/networksetup -getdnsservers")?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() {
        bail!(
            "networksetup -getdnsservers {iface}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    if stdout.contains("aren't any DNS") {
        return Ok(Vec::new());
    }
    Ok(stdout
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect())
}

/// Parse `route -n get default` for the IPv4 gateway.
pub fn detect_default_gateway() -> Result<String> {
    let out = run_with_timeout(
        "/sbin/route",
        &["-n".into(), "get".into(), "default".into()],
        CMD_TIMEOUT,
    )
    .context("exec route get default")?;
    if !out.status.success() {
        bail!(
            "route get default: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("gateway:") {
            let gw = rest.trim();
            if !gw.is_empty() {
                return Ok(gw.to_string());
            }
        }
    }
    bail!("no gateway in route get default output")
}

fn run_networksetup(args: &[String]) -> Result<()> {
    let out = run_with_timeout("/usr/sbin/networksetup", args, CMD_TIMEOUT)
        .context("exec /usr/sbin/networksetup")?;
    if !out.status.success() {
        bail!(
            "networksetup {:?}: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

fn run_route(args: &[String]) -> Result<()> {
    let out = run_with_timeout("/sbin/route", args, CMD_TIMEOUT).context("exec /sbin/route")?;
    if !out.status.success() {
        bail!("route {:?}: {}", args, String::from_utf8_lossy(&out.stderr));
    }
    Ok(())
}

/// Best-effort OS resolver flush. Skips exec in mock so unit tests do not
/// restart the developer's mDNSResponder.
pub fn flush_system_dns_cache(state: &NetcfgState) {
    if state.mock {
        info!("mock flush_dns_cache");
        return;
    }
    flush_dns_cache();
}

fn flush_dns_cache() {
    let _ = run_with_timeout(
        "/usr/bin/dscacheutil",
        &["-flushcache".into()],
        Duration::from_secs(2),
    );
    let _ = run_with_timeout(
        "/usr/bin/killall",
        &["-HUP".into(), "mDNSResponder".into()],
        Duration::from_secs(2),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_hijack_route_roundtrip() {
        let mut st = NetcfgState::new(true);
        hijack_dns(&mut st, &["mock-iface".into()], &["127.0.0.1".into()]).unwrap();
        flush_system_dns_cache(&st);
        assert_eq!(
            st.dns.get("mock-iface").map(|s| s.as_slice()),
            Some(["127.0.0.1".to_string()].as_slice())
        );
        ensure_host_route(&mut st, "1.2.3.4", None, Some("mock0")).unwrap();
        assert_eq!(st.routes, vec!["1.2.3.4".to_string()]);
        remove_host_route(&mut st, "1.2.3.4").unwrap();
        assert!(st.routes.is_empty());
        restore_dns(&mut st, &BTreeMap::new()).unwrap();
        assert!(st.dns.is_empty());
    }

    #[test]
    fn reset_all_clears_mock_state() {
        let mut st = NetcfgState::new(true);
        hijack_dns(&mut st, &["mock-iface".into()], &["127.0.0.1".into()]).unwrap();
        ensure_host_route(&mut st, "1.2.3.4", None, Some("mock0")).unwrap();
        assert!(!st.dns.is_empty());
        assert!(!st.routes.is_empty());
        reset_all(&mut st).unwrap();
        assert!(st.dns.is_empty());
        assert!(st.prev_dns.is_empty());
        assert!(st.routes.is_empty());
    }

    #[test]
    fn mock_global_routes() {
        let mut st = NetcfgState::new(true);
        apply_global_routes(&mut st, "mock0", "9.9.9.9", "1.1.1.1", &[], &[]).unwrap();
        assert!(st.routes.iter().any(|r| r == "0.0.0.0/1"));
        assert!(st.routes.iter().any(|r| r == "128.0.0.0/1"));
        assert!(st.routes.iter().any(|r| r == "9.9.9.9"));
        assert!(st.routes.iter().any(|r| r == "ifscope:mock-en0:default"));
        clear_global_routes(&mut st, Some("9.9.9.9")).unwrap();
        assert!(st.routes.is_empty());
    }

    #[test]
    fn capture_preserves_tun_self_delivery_across_reload_and_cleanup() {
        let mut st = NetcfgState::new(true);
        let (local, _) = default_tun_ipv4();
        let local_key = format!("tun-local:{local}");
        let direct = vec!["10.0.0.0/8".into()];
        for _ in 0..2 {
            apply_global_routes(&mut st, "mock0", "9.9.9.9", "1.1.1.1", &direct, &[]).unwrap();
            assert_eq!(
                st.routes.iter().filter(|r| *r == &local_key).count(),
                1,
                "Capture must preserve TUN local delivery even inside a DIRECT bypass"
            );
        }
        // Local delivery remains necessary without a private bypass (global mode).
        apply_global_routes(&mut st, "mock0", "9.9.9.9", "1.1.1.1", &[], &[]).unwrap();
        assert!(st.routes.contains(&local_key));
        st.routes.push("unrelated-host".into());
        clear_global_routes(&mut st, Some("9.9.9.9")).unwrap();
        assert_eq!(st.routes, vec!["unrelated-host"]);
    }

    #[test]
    fn tun_local_route_tracks_address_changes_and_snapshot_recovery() {
        let mut st = NetcfgState::new(true);
        st.routes.push("192.168.2.52".into());
        ensure_tun_local_route(&mut st, "10.8.0.2").unwrap();
        ensure_tun_local_route(&mut st, "172.20.1.2").unwrap();
        assert!(!st.routes.contains(&"tun-local:10.8.0.2".into()));
        assert!(st.routes.contains(&"tun-local:172.20.1.2".into()));
        assert!(st.routes.contains(&"192.168.2.52".into()));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("snapshot.json");
        write_snapshot_to(&path, &st).unwrap();
        let mut recovered = NetcfgState::new(true);
        recovered.routes = read_snapshot_from(&path).unwrap().routes;
        reset_all(&mut recovered).unwrap();
        assert!(recovered.routes.is_empty());
    }

    #[test]
    fn mock_bypass_routes_are_booked_and_cleared() {
        let mut st = NetcfgState::new(true);
        let direct = vec![
            "10.0.0.0/8".into(),
            "192.168.0.0/16".into(),
            "169.254.0.0/16".into(),
            "0.0.0.0/1".into(), // rejected
        ];
        let tun_ex = vec!["192.168.0.104/32".into(), "8.8.8.8/32".into()];
        apply_global_routes(&mut st, "mock0", "9.9.9.9", "1.1.1.1", &direct, &tun_ex).unwrap();
        assert!(st.routes.iter().any(|r| r == "bypass:10.0.0.0/8"));
        assert!(st.routes.iter().any(|r| r == "bypass:192.168.0.0/16"));
        assert!(st.routes.iter().any(|r| r == "bypass:169.254.0.0/16"));
        assert!(st.routes.iter().any(|r| r == "tun-cidr:192.168.0.104/32"));
        assert!(st.routes.iter().any(|r| r == "tun-cidr:8.8.8.8/32"));
        assert!(!st.routes.iter().any(|r| r == "bypass:0.0.0.0/1"));
        assert!(!st.routes.iter().any(|r| r == "192.168.0.0/16"));

        // Reload: drop 10/8, keep LAN, add 172.16/12. Do not touch a user host route.
        ensure_host_route(&mut st, "1.2.3.4", None, Some("mock0")).unwrap();
        apply_global_routes(
            &mut st,
            "mock0",
            "9.9.9.9",
            "1.1.1.1",
            &["192.168.0.0/16".into(), "172.16.0.0/12".into()],
            &["192.168.0.104/32".into()],
        )
        .unwrap();
        assert!(!st.routes.iter().any(|r| r == "bypass:10.0.0.0/8"));
        assert!(st.routes.iter().any(|r| r == "bypass:192.168.0.0/16"));
        assert!(st.routes.iter().any(|r| r == "bypass:172.16.0.0/12"));
        assert!(!st.routes.iter().any(|r| r == "bypass:169.254.0.0/16"));
        assert!(st.routes.iter().any(|r| r == "tun-cidr:192.168.0.104/32"));
        assert!(!st.routes.iter().any(|r| r == "tun-cidr:8.8.8.8/32"));
        assert!(st.routes.iter().any(|r| r == "1.2.3.4"));

        clear_global_routes(&mut st, Some("9.9.9.9")).unwrap();
        assert!(!st.routes.iter().any(|r| r.starts_with("bypass:")));
        assert!(!st.routes.iter().any(|r| r.starts_with("tun-cidr:")));
        assert!(!st.routes.iter().any(|r| r == "0.0.0.0/1"));
        assert!(
            st.routes.iter().any(|r| r == "1.2.3.4"),
            "must not drop unrelated host route"
        );
    }

    #[test]
    fn remove_raw_lan_cidr_is_not_used_as_bypass_key() {
        let mut st = NetcfgState::new(true);
        st.routes.push("192.168.12.0/24".into());
        // A raw connected prefix is not a bypass key; clearing Capture leaves it.
        apply_global_routes(
            &mut st,
            "mock0",
            "9.9.9.9",
            "1.1.1.1",
            &["192.168.0.0/16".into()],
            &[],
        )
        .unwrap();
        clear_global_routes(&mut st, Some("9.9.9.9")).unwrap();
        assert_eq!(st.routes, vec!["192.168.12.0/24".to_string()]);
    }

    #[test]
    fn resolve_tun_mtu_default_1380() {
        if std::env::var("DODO_TUN_MTU").is_ok() {
            return;
        }
        assert_eq!(resolve_tun_mtu(None), 1380);
        assert_eq!(resolve_tun_mtu(Some(1280)), 1280);
        assert_eq!(resolve_tun_mtu(Some(2000)), 1380);
    }

    #[test]
    fn stub_dns_is_not_recorded_as_previous() {
        assert_eq!(
            snapshot_prev_dns(vec!["127.0.0.1".into()], Some(vec!["192.168.1.1".into()])),
            vec!["192.168.1.1".to_string()]
        );
        assert!(snapshot_prev_dns(vec!["127.0.0.1".into()], None).is_empty());
        assert_eq!(
            snapshot_prev_dns(vec!["8.8.8.8".into()], None),
            vec!["8.8.8.8".to_string()]
        );
        assert!(is_dodo_stub_dns(&["127.0.0.1".into()]));
        assert!(!is_dodo_stub_dns(&["8.8.8.8".into()]));
    }

    #[test]
    fn snapshot_file_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("snap.json");
        let mut st = NetcfgState::new(true);
        hijack_dns(&mut st, &["Wi-Fi".into()], &["127.0.0.1".into()]).unwrap();
        ensure_host_route(&mut st, "198.51.100.10", None, Some("mock0")).unwrap();
        ensure_ipv6_capture(&mut st, "utun99", "mock-gw", true).unwrap();
        write_snapshot_to(&path, &st).unwrap();
        let snap = read_snapshot_from(&path).expect("snapshot");
        assert_eq!(snap.routes, st.routes);
        assert!(snap.prev_dns.contains_key("Wi-Fi"));
    }

    #[test]
    fn ensure_ipv6_capture_records_routes_and_reset_clears() {
        let mut st = NetcfgState::new(true);
        ensure_ipv6_capture(&mut st, "utun99", "mock-gw", true).unwrap();
        let before = st.routes.clone();
        assert_eq!(before.len(), 4);
        assert!(before.contains(&"v6-route:utun99:8000::/1".into()));
        assert!(before.contains(&"v6-route:mock-en0:fc00::/7".into()));
        ensure_ipv6_capture(&mut st, "utun99", "mock-gw", true).unwrap();
        assert_eq!(before, st.routes);
        ensure_ipv6_capture(&mut st, "utun99", "mock-gw", false).unwrap();
        assert_eq!(st.routes.len(), 3);
        st.routes.push("user-route".into());
        clear_ipv6_capture(&mut st).unwrap();
        assert_eq!(st.routes, vec!["user-route"]);
        ensure_ipv6_capture(&mut st, "utun98", "mock-gw", true).unwrap();
        reset_all(&mut st).unwrap();
        assert!(st.routes.is_empty());
    }

    #[test]
    fn ipv6_route_commands_are_family_and_interface_specific() {
        assert_eq!(
            ipv6_route_args("delete", "utun99", "8000::/1").unwrap(),
            [
                "-n",
                "delete",
                "-inet6",
                "-net",
                "8000::/1",
                "-interface",
                "utun99"
            ]
        );
        assert!(ipv6_route_args("add", "-foo", "::/1").is_err());
        assert!(ipv6_route_args("add", "bad iface", "::/1").is_err());
        assert!(ipv6_route_args("add", "utun99", "::/0").is_err());
    }

    #[test]
    fn run_with_timeout_kills_sleep() {
        let err = run_with_timeout("/bin/sleep", &["8".into()], Duration::from_millis(200))
            .expect_err("sleep must time out");
        let msg = err.to_string();
        assert!(msg.contains("timed out"), "unexpected error: {msg}");
    }

    #[test]
    fn rejects_non_tun_ifaces_in_real_mode() {
        let mut real = NetcfgState::new(false);
        assert!(configure_tun_ipv4(&real, "en0", "10.8.0.2", "10.8.0.1").is_err());
        assert!(ensure_net_route(&mut real, "0.0.0.0/1", "en0").is_err());
        assert!(apply_global_routes(&mut real, "en0", "1.1.1.1", "192.168.1.1", &[], &[]).is_err());
        assert!(ensure_host_route(&mut real, "1.1.1.1", None, Some("en0")).is_err());
        assert!(ensure_ipv6_capture(&mut real, "en0", "192.168.1.1", true).is_err());
    }

    #[test]
    fn rejects_flag_injected_routes_and_gateways() {
        let mut st = NetcfgState::new(true);
        assert!(ensure_host_route(&mut st, "-blackhole", Some("1.1.1.1"), None).is_err());
        assert!(ensure_host_route(&mut st, "1.1.1.1", Some("-iface"), None).is_err());
        assert!(ensure_net_route(&mut st, "-blackhole", "mock0").is_err());
        assert!(ensure_net_route(&mut st, "0.0.0.0/0", "mock0").is_err());
        assert!(apply_global_routes(&mut st, "mock0", "-host", "1.1.1.1", &[], &[]).is_err());
        assert!(apply_global_routes(&mut st, "mock0", "1.1.1.1", "-gw", &[], &[]).is_err());
        assert!(clear_global_routes(&mut st, Some("-blackhole")).is_err());
    }

    #[test]
    fn hijack_dns_requires_loopback_and_restore_validates_entries() {
        let mut st = NetcfgState::new(true);
        assert!(hijack_dns(&mut st, &["Wi-Fi".into()], &["8.8.8.8".into()]).is_err());
        assert!(hijack_dns(&mut st, &["-Wi-Fi".into()], &["127.0.0.1".into()]).is_err());
        assert!(hijack_dns(&mut st, &["".into()], &["127.0.0.1".into()]).is_err());
        assert!(hijack_dns(&mut st, &["Wi\0Fi".into()], &["127.0.0.1".into()]).is_err());
        assert!(hijack_dns(&mut st, &["Wi-Fi".into()], &["::1".into()]).is_ok());

        let mut bad_restore = BTreeMap::new();
        bad_restore.insert("-Wi-Fi".into(), vec!["Empty".into()]);
        assert!(restore_dns(&mut st, &bad_restore).is_err());

        let mut bad_server = BTreeMap::new();
        bad_server.insert("Wi-Fi".into(), vec!["-bad".into()]);
        assert!(restore_dns(&mut st, &bad_server).is_err());

        let mut ok_restore = BTreeMap::new();
        ok_restore.insert("Wi-Fi".into(), vec!["Empty".into()]);
        assert!(restore_dns(&mut st, &ok_restore).is_ok());
    }

    #[test]
    fn remove_host_route_refuses_unowned_route() {
        let mut mock = NetcfgState::new(true);
        assert!(remove_host_route(&mut mock, "8.8.8.8").is_err());

        let mut real = NetcfgState::new(false);
        assert!(remove_host_route(&mut real, "192.168.1.1").is_err());
        assert!(remove_host_route(&mut real, "0.0.0.0/1").is_err());
    }

    #[test]
    fn root_snapshot_path_never_falls_back_to_tmp_and_read_rejects_untrusted() {
        assert_eq!(
            snapshot_path_for(0, Some("/tmp/evil.json"), false),
            PathBuf::from(VAR_RUN_SNAPSHOT_PATH)
        );
        assert_eq!(
            snapshot_path_for(0, None, false),
            PathBuf::from(VAR_RUN_SNAPSHOT_PATH)
        );

        let dir = tempfile::tempdir().unwrap();
        let snap_path = dir.path().join("snap.json");
        let mut st = NetcfgState::new(true);
        hijack_dns(&mut st, &["Wi-Fi".into()], &["127.0.0.1".into()]).unwrap();
        write_snapshot_to(&snap_path, &st).unwrap();
        assert!(read_snapshot_from(&snap_path).is_some());

        // Group/world-writable snapshot must be rejected.
        fs::set_permissions(&snap_path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(read_snapshot_from(&snap_path).is_none());

        // Symlink snapshot must be rejected for both read and write.
        let link_path = dir.path().join("snap-link.json");
        std::os::unix::fs::symlink(&snap_path, &link_path).unwrap();
        assert!(read_snapshot_from(&link_path).is_none());
        assert!(write_snapshot_to(&link_path, &st).is_err());
    }
}
