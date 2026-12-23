//! IP Helper state. Route ownership is journaled by exact LUID, prefix and next hop.
use super::{check, protector, wfp, wide, wintun_adapter};
use crate::{
    control_server::{PlatformTun, PlatformTunProvider, TunRequest},
    tun_io::WindowsTunHandle,
};
use anyhow::{Context, Result};
use dodo_bridge::control::{ControlResponse, WINDOWS_WINTUN_ADAPTER_NAME as NAME};
use dodo_core::{TunSubnet, allocate_tun_subnet, plan_windows_routes};
use serde::{Deserialize, Serialize};
use std::{
    ffi::c_void,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr::{null, null_mut},
    sync::{Arc, Mutex},
};
use windows_sys::{
    Win32::{
        Foundation::*,
        NetworkManagement::{IpHelper::*, Ndis::*},
        Networking::WinSock::*,
        System::{LibraryLoader::*, Registry::*},
    },
    core::GUID,
};

pub(super) fn address(ip: IpAddr) -> SOCKADDR_INET {
    let mut a = SOCKADDR_INET::default();
    match ip {
        IpAddr::V4(v) => {
            a.Ipv4.sin_family = AF_INET;
            a.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v.octets());
        }
        IpAddr::V6(v) => {
            a.Ipv6.sin6_family = AF_INET6;
            a.Ipv6.sin6_addr.u.Byte = v.octets();
        }
    }
    a
}
fn ip(addr: &SOCKADDR_INET) -> Option<IpAddr> {
    unsafe {
        match addr.si_family {
            AF_INET => Some(Ipv4Addr::from(addr.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into()),
            AF_INET6 => Some(Ipv6Addr::from(addr.Ipv6.sin6_addr.u.Byte).into()),
            _ => None,
        }
    }
}
unsafe fn socket_ip(a: SOCKET_ADDRESS) -> Option<IpAddr> {
    if a.lpSockaddr.is_null() {
        return None;
    }
    let mut addr = SOCKADDR_INET::default();
    let n = usize::try_from(a.iSockaddrLength)
        .ok()?
        .min(size_of::<SOCKADDR_INET>());
    unsafe {
        std::ptr::copy_nonoverlapping(a.lpSockaddr.cast::<u8>(), (&raw mut addr).cast(), n);
    }
    ip(&addr)
}
unsafe fn string(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe {
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }
}
#[derive(Serialize)]
pub(super) struct Adapter {
    name: String,
    index: u32,
    luid: u64,
    mtu: u32,
    metric: u32,
    metric6: u32,
    up: bool,
    kind: u32,
    description: String,
    addresses: Vec<String>,
    dns: Vec<IpAddr>,
}
pub(super) fn adapters() -> io::Result<Vec<Adapter>> {
    let mut size = 16 * 1024;
    loop {
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let mut cur = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // All nested pointers refer to buf and are copied before it is released.
        unsafe {
            let code = GetAdaptersAddresses(
                AF_UNSPEC as _,
                GAA_FLAG_INCLUDE_PREFIX,
                null(),
                cur,
                &mut size,
            );
            if code == ERROR_BUFFER_OVERFLOW {
                continue;
            }
            check(code)?;
            let mut result = Vec::new();
            while let Some(a) = cur.as_ref() {
                let mut addresses = vec![];
                let mut dns = vec![];
                let mut u = a.FirstUnicastAddress;
                while let Some(entry) = u.as_ref() {
                    if let Some(addr) = socket_ip(entry.Address) {
                        addresses.push(format!("{addr}/{}", entry.OnLinkPrefixLength))
                    }
                    u = entry.Next;
                }
                let mut d = a.FirstDnsServerAddress;
                while let Some(entry) = d.as_ref() {
                    if let Some(addr) = socket_ip(entry.Address) {
                        dns.push(addr)
                    }
                    d = entry.Next;
                }
                result.push(Adapter {
                    name: string(a.FriendlyName),
                    index: a.Anonymous1.Anonymous.IfIndex,
                    luid: a.Luid.Value,
                    mtu: a.Mtu,
                    metric: a.Ipv4Metric,
                    metric6: a.Ipv6Metric,
                    up: a.OperStatus == IfOperStatusUp,
                    kind: a.IfType,
                    description: string(a.Description),
                    addresses,
                    dns,
                });
                cur = a.Next;
            }
            return Ok(result);
        }
    }
}
pub(crate) fn ifindex(name: &str) -> io::Result<u32> {
    adapters()?
        .into_iter()
        .find(|a| a.name == name || (name == "lo" && a.kind == IF_TYPE_SOFTWARE_LOOPBACK))
        .map(|a| a.index)
        .ok_or(io::ErrorKind::NotFound.into())
}
fn table() -> io::Result<Vec<MIB_IPFORWARD_ROW2>> {
    let mut p = null_mut();
    unsafe {
        check(GetIpForwardTable2(AF_UNSPEC, &mut p))?;
        let rows = std::slice::from_raw_parts(
            (&raw const (*p).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*p).NumEntries as usize,
        )
        .to_vec();
        FreeMibTable(p.cast());
        Ok(rows)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Default)]
struct Physical {
    index: u32,
    luid: u64,
    source: Option<Ipv4Addr>,
    gateway: Option<Ipv4Addr>,
    dns: Vec<String>,
    prefixes: Vec<String>,
}
fn physical() -> io::Result<Physical> {
    let adapters = adapters()?;
    let routes = table()?;
    let mut out = Physical::default();
    let mut best = u64::MAX;
    for a in adapters.iter().filter(|a| {
        a.up && a.name != NAME
            && !a.description.to_lowercase().contains("wintun")
            && !matches!(a.kind, IF_TYPE_SOFTWARE_LOOPBACK | IF_TYPE_TUNNEL)
    }) {
        out.prefixes
            .extend(a.addresses.iter().filter(|p| !p.contains(':')).cloned());
        for row in routes
            .iter()
            .filter(|r| r.InterfaceIndex == a.index && r.DestinationPrefix.PrefixLength == 0)
        {
            let Some(IpAddr::V4(gateway)) = ip(&row.NextHop) else {
                continue;
            };
            let cost = u64::from(row.Metric) + u64::from(a.metric);
            if cost >= best {
                continue;
            }
            let mut route = MIB_IPFORWARD_ROW2::default();
            let mut src = SOCKADDR_INET::default();
            let dst = address(Ipv4Addr::new(1, 1, 1, 1).into());
            if unsafe { GetBestRoute2(null(), a.index, null(), &dst, 0, &mut route, &mut src) } != 0
            {
                continue;
            }
            let Some(IpAddr::V4(source)) = ip(&src) else {
                continue;
            };
            best = cost;
            out.index = a.index;
            out.luid = a.luid;
            out.gateway = Some(gateway);
            out.source = Some(source);
            out.dns = a
                .dns
                .iter()
                .filter(|ip| ip.is_ipv4() && !ip.is_loopback() && !ip.is_unspecified())
                .map(ToString::to_string)
                .collect();
        }
    }
    if out.dns.is_empty() {
        out.dns = vec!["223.5.5.5".into(), "1.1.1.1".into()]
    }
    out.prefixes.sort();
    out.prefixes.dedup();
    Ok(out)
}

fn configure(luid: u64, tun: &TunSubnet, mtu: u32) -> io::Result<()> {
    unsafe {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        InitializeUnicastIpAddressEntry(&mut row);
        row.InterfaceLuid.Value = luid;
        row.Address = address(tun.local_ip.into());
        row.OnLinkPrefixLength = 30;
        row.DadState = IpDadStatePreferred;
        let result = CreateUnicastIpAddressEntry(&row);
        if result != ERROR_OBJECT_ALREADY_EXISTS {
            check(result)?
        }
        set_mtu(luid, mtu)
    }
}
fn set_mtu(luid: u64, mtu: u32) -> io::Result<()> {
    let mut iface = MIB_IPINTERFACE_ROW::default();
    iface.Family = AF_INET;
    iface.InterfaceLuid.Value = luid;
    unsafe {
        check(GetIpInterfaceEntry(&mut iface))?;
        iface.NlMtu = mtu;
        iface.SitePrefixLength = 0;
        iface.UseAutomaticMetric = false;
        iface.Metric = 1;
        check(SetIpInterfaceEntry(&mut iface))
    }
}

struct Library(HMODULE);
impl Drop for Library {
    fn drop(&mut self) {
        unsafe {
            FreeLibrary(self.0);
        }
    }
}
impl Library {
    fn system(name: &str) -> Option<Self> {
        let module = unsafe {
            LoadLibraryExW(
                wide(name).as_ptr(),
                null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            None
        } else {
            Some(Self(module))
        }
    }
}
fn flush() {
    unsafe {
        if let Some(lib) = Library::system("dnsapi.dll")
            && let Some(p) = GetProcAddress(lib.0, c"DnsFlushResolverCache".as_ptr().cast())
        {
            let f: unsafe extern "system" fn() -> i32 = std::mem::transmute(p);
            f();
        }
    }
}
fn set_dns(luid: u64, server: &str) -> io::Result<()> {
    let mut guid = GUID::from_u128(0);
    let mut name = wide(server);
    unsafe {
        check(ConvertInterfaceLuidToGuid(
            &NET_LUID_LH { Value: luid },
            &mut guid,
        ))?;
        // SetInterfaceDnsSettings is exported by IP Helper on supported Windows builds.
        for dll in ["dnsapi.dll", "iphlpapi.dll"] {
            if let Some(lib) = Library::system(dll)
                && let Some(p) = GetProcAddress(lib.0, c"SetInterfaceDnsSettings".as_ptr().cast())
            {
                let set: unsafe extern "system" fn(GUID, *const DNS_INTERFACE_SETTINGS) -> u32 =
                    std::mem::transmute(p);
                let settings = DNS_INTERFACE_SETTINGS {
                    Version: DNS_INTERFACE_SETTINGS_VERSION1,
                    Flags: DNS_SETTING_NAMESERVER as _,
                    NameServer: name.as_mut_ptr(),
                    ..Default::default()
                };
                return check(set(guid, &settings));
            }
        }
        let id = uuid::Uuid::from_fields(guid.data1, guid.data2, guid.data3, &guid.data4);
        let key = wide(format!(
            r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{{{id}}}"
        ));
        check(RegSetKeyValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            wide("NameServer").as_ptr(),
            REG_SZ,
            name.as_ptr().cast(),
            (name.len() * 2) as _,
        ))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Debug)]
struct Route {
    luid: u64,
    network: IpAddr,
    len: u8,
    gateway: IpAddr,
}
impl Route {
    fn row(self) -> MIB_IPFORWARD_ROW2 {
        let mut row = MIB_IPFORWARD_ROW2::default();
        unsafe {
            InitializeIpForwardEntry(&mut row);
        }
        row.InterfaceLuid.Value = self.luid;
        row.DestinationPrefix.Prefix = address(self.network);
        row.DestinationPrefix.PrefixLength = self.len;
        row.SitePrefixLength = self.len;
        row.NextHop = address(self.gateway);
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row.Metric = 1;
        row
    }
    fn from_row(row: &MIB_IPFORWARD_ROW2) -> Option<Self> {
        Some(Self {
            luid: unsafe { row.InterfaceLuid.Value },
            network: ip(&row.DestinationPrefix.Prefix)?,
            len: row.DestinationPrefix.PrefixLength,
            gateway: ip(&row.NextHop)?,
        })
    }
    fn remove(self) -> io::Result<()> {
        let mut row = self.row();
        unsafe {
            let code = GetIpForwardEntry2(&mut row);
            if missing(code) {
                return Ok(());
            }
            check(code)?;
            if row.Protocol != MIB_IPPROTO_NETMGMT || row.Metric != 1 {
                return Err(io::Error::other("route ownership changed"));
            }
            let code = DeleteIpForwardEntry2(&row);
            if !missing(code) {
                check(code)?;
            }
        }
        Ok(())
    }
}
// ERROR_NOT_FOUND is Win32's "Element not found" (1168).
fn missing(code: u32) -> bool {
    matches!(code, ERROR_NOT_FOUND | ERROR_OBJECT_NOT_FOUND)
}

fn needed_rows(desired: &[Route], rows: &[MIB_IPFORWARD_ROW2]) -> Vec<Route> {
    let present: std::collections::HashSet<_> = rows.iter().filter_map(Route::from_row).collect();
    desired
        .iter()
        .copied()
        .filter(|r| !present.contains(r))
        .collect()
}

fn remove_obsolete(
    routes: &mut Vec<Route>,
    desired: &std::collections::HashSet<Route>,
    mut delete: impl FnMut(Route) -> io::Result<()>,
) -> io::Result<()> {
    let mut result = Ok(());
    routes.retain(|r| {
        if desired.contains(r) {
            return true;
        }
        match delete(*r) {
            Ok(()) => false,
            Err(e) => {
                result = Err(e);
                true
            }
        }
    });
    result
}

fn subnet(phy: &Physical) -> TunSubnet {
    allocate_tun_subnet(
        &phy.prefixes
            .iter()
            .filter_map(|p| p.parse().ok())
            .collect::<Vec<_>>(),
    )
}

fn delete_address(luid: u64, tun: TunSubnet) -> io::Result<()> {
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    row.InterfaceLuid.Value = luid;
    row.Address = address(tun.local_ip.into());
    let code = unsafe { DeleteUnicastIpAddressEntry(&row) };
    if missing(code) { Ok(()) } else { check(code) }
}
fn journal(routes: &[Route]) -> Result<()> {
    let path = super::program_data().join("capture-routes.json");
    if routes.is_empty() {
        let _ = std::fs::remove_file(path);
    } else {
        crate::persist::atomic_write(&path, &serde_json::to_vec(routes)?, 0o600)?;
    }
    Ok(())
}
fn remove(routes: &[Route]) -> Vec<Route> {
    routes
        .iter()
        .copied()
        .filter(|r| r.remove().is_err())
        .collect()
}
pub(crate) fn cleanup(_lock: &dodo_bridge::lifecycle::InstanceLock) -> Result<()> {
    let path = super::program_data().join("capture-routes.json");
    if let Ok(bytes) = std::fs::read(path)
        && let Ok(rows) = serde_json::from_slice::<Vec<Route>>(&bytes)
    {
        let remaining = remove(&rows);
        journal(&remaining)?;
        anyhow::ensure!(
            remaining.is_empty(),
            "stale capture routes could not be removed"
        );
    }
    if let Ok(adapters) = adapters()
        && let Some(old) = adapters.iter().find(|a| {
            a.name == NAME
                && (a.kind == IF_TYPE_PROP_VIRTUAL
                    || a.description.to_lowercase().contains("wintun"))
        })
    {
        let _ = set_dns(old.luid, "");
        wintun_adapter::cleanup();
    }
    Ok(())
}
fn plan(req: &TunRequest, tun: &TunSubnet, luid: u64, phy: &Physical) -> Result<Vec<Route>> {
    let direct = req
        .direct
        .iter()
        .map(|s| s.parse())
        .collect::<Result<Vec<_>, _>>()?;
    let exceptions = req
        .exceptions
        .iter()
        .map(|s| s.parse())
        .collect::<Result<Vec<_>, _>>()?;
    let plan = plan_windows_routes(
        &direct,
        &exceptions,
        req.server_ipv4,
        tun.subnet,
        Some("198.18.0.0/15".parse()?),
    );
    let mut routes = Vec::new();
    for net in plan.tun_capture_routes {
        // Include the connected /30 in desired rows. Do not own it unless
        // it disappeared and we had to recreate it ourselves.
        routes.push(Route {
            luid,
            network: net.network().into(),
            len: net.prefix_len(),
            gateway: Ipv4Addr::UNSPECIFIED.into(),
        });
    }
    if req.capture_ipv6 {
        for net in plan.ipv6_capture_routes {
            routes.push(Route {
                luid,
                network: net.network().into(),
                len: net.prefix_len(),
                gateway: Ipv6Addr::UNSPECIFIED.into(),
            });
        }
    }
    if let Some(gateway) = phy.gateway {
        for net in plan.physical_bypass_routes {
            routes.push(Route {
                luid: phy.luid,
                network: net.network().into(),
                len: net.prefix_len(),
                gateway: gateway.into(),
            });
        }
    }
    Ok(routes)
}
static ACTIVE: Mutex<Option<(Ipv4Addr, Vec<Route>, bool)>> = Mutex::new(None);
pub(crate) fn snapshot() -> ControlResponse {
    let mut dns = std::collections::BTreeMap::new();
    let mut routes = Vec::new();
    if let Some((peer, rows, v6)) = &*ACTIVE.lock().unwrap() {
        dns.insert(NAME.to_string(), vec![peer.to_string()]);
        routes.push(format!("Wintun {NAME} WFP dynamic IPv6={v6}"));
        routes.extend(
            rows.iter()
                .map(|r| format!("{}/{} via {} luid={}", r.network, r.len, r.gateway, r.luid)),
        );
    }
    if let Ok(index) = protector::physical_index() {
        routes.push(format!(
            "physical ifindex={index} source={}",
            protector::source()
        ));
    }
    ControlResponse::Netcfg {
        mock: false,
        dns,
        routes,
    }
}
pub(super) fn active() -> bool {
    ACTIVE.lock().unwrap().is_some()
}
struct Capture {
    refs: usize,
    luid: u64,
    tun: TunSubnet,
    spec: TunRequest,
    routes: Vec<Route>,
    engine: wfp::Engine,
    fd: WindowsTunHandle,
}
impl Capture {
    fn apply(&mut self, req: &TunRequest, phy: &Physical) -> Result<()> {
        let next = subnet(phy);
        let moved = next != self.tun;
        let desired = plan(req, &next, self.luid, phy)?;
        let needed = needed_rows(&desired, &table()?);
        let owned: std::collections::HashSet<_> = self.routes.iter().copied().collect();
        let desired: std::collections::HashSet<_> = desired.into_iter().collect();
        if !moved && self.spec == *req && needed.is_empty() && owned.is_subset(&desired) && active()
        {
            return Ok(());
        }
        // Write ahead so a forced stop between two IP Helper calls is recoverable.
        let mut pending = self.routes.clone();
        pending.extend(needed.iter().filter(|r| !owned.contains(r)));
        journal(&pending)?;
        let mut added = vec![];
        // Stage new rows first. Never claim ownership of an existing system route.
        let result = (|| -> Result<()> {
            if moved {
                configure(self.luid, &next, req.mtu)?;
                set_dns(self.luid, &next.peer_dns_ip.to_string())?;
            } else if self.spec.mtu != req.mtu {
                set_mtu(self.luid, req.mtu)?
            }
            for r in &needed {
                let code = unsafe { CreateIpForwardEntry2(&r.row()) };
                if code == ERROR_OBJECT_ALREADY_EXISTS {
                    continue;
                }
                check(code).with_context(|| format!("create route {r:?}"))?;
                added.push(*r);
            }

            self.engine
                .update(next.peer_dns_ip, req.capture_ipv6, req.ipv6_lan_bypass)?;
            if moved {
                delete_address(self.luid, self.tun)?;
            }
            Ok(())
        })();
        if let Err(e) = result {
            if moved {
                let _ = self.engine.update(
                    self.tun.peer_dns_ip,
                    self.spec.capture_ipv6,
                    self.spec.ipv6_lan_bypass,
                );
                let _ = set_dns(self.luid, &self.tun.peer_dns_ip.to_string());
                let _ = delete_address(self.luid, next);
            }
            if self.spec.mtu != req.mtu {
                let _ = set_mtu(self.luid, self.spec.mtu);
            }
            self.routes
                .extend(remove(&added).into_iter().filter(|r| !owned.contains(r)));
            let _ = journal(&self.routes);
            return Err(e);
        }
        self.tun = next;
        if moved && req.flush_dns {
            flush();
        }
        let removal = remove_obsolete(&mut self.routes, &desired, Route::remove);
        self.routes
            .extend(added.into_iter().filter(|r| !owned.contains(r)));
        if self.routes != pending
            && let Err(e) = journal(&self.routes)
        {
            tracing::warn!(%e,"could not compact capture route journal");
        }
        removal.context("remove obsolete capture route")?;
        self.spec = req.clone();
        *ACTIVE.lock().unwrap() =
            Some((self.tun.peer_dns_ip, self.routes.clone(), req.capture_ipv6));
        Ok(())
    }
}
impl Drop for Capture {
    fn drop(&mut self) {
        let _ = set_dns(self.luid, "");
        let _ = journal(&remove(&self.routes));
        if self.spec.flush_dns {
            flush();
        }
        *ACTIVE.lock().unwrap() = None;
    }
}
#[derive(Default)]
struct State {
    phy: Physical,
    active: Option<Capture>,
    retry_routes: bool,
}
pub(crate) struct WinPlatformProvider {
    pub protector: Arc<protector::WindowsSocketProtector>,
    state: Mutex<State>,
    // Drop last, after Capture has restored the machine's routes and DNS.
    _lock: dodo_bridge::lifecycle::InstanceLock,
}
impl WinPlatformProvider {
    pub fn new() -> Result<Self> {
        let lock = dodo_bridge::lifecycle::InstanceLock::capture()?;
        cleanup(&lock)?;
        let p = Self {
            _lock: lock,
            protector: Arc::new(protector::WindowsSocketProtector),
            state: Mutex::default(),
        };
        p.refresh();
        Ok(p)
    }
    pub fn refresh(&self) -> Option<(Vec<String>, bool)> {
        let phy = physical().unwrap_or_else(|e| {
            tracing::warn!(%e,"cannot resolve physical default route");
            Physical {
                dns: vec!["223.5.5.5".into(), "1.1.1.1".into()],
                ..Default::default()
            }
        });
        let mut state = self.state.lock().unwrap();
        let notify = state.phy != phy || state.retry_routes;
        let old_subnet = state.active.as_ref().map(|c| c.tun);
        let changed = (
            state.phy.index,
            state.phy.luid,
            state.phy.gateway,
            state.phy.source,
        ) != (phy.index, phy.luid, phy.gateway, phy.source);
        if changed {
            protector::update(phy.index, phy.source.unwrap_or(Ipv4Addr::UNSPECIFIED));
        }
        if state.phy.dns != phy.dns {
            crate::system_dns::set_platform_resolvers(phy.dns.clone(), true);
        }
        state.retry_routes = false;
        if let Some(c) = &mut state.active
            && let Err(e) = c.apply(&c.spec.clone(), &phy)
        {
            tracing::warn!(%e,"refresh physical bypass routes failed");
            // Keep the new physical binding even if IP Helper is still converging.
            state.retry_routes = true;
            tokio::spawn(async {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                CHANGED.notify_one()
            });
        }
        let moved = old_subnet != state.active.as_ref().map(|c| c.tun);
        if !notify && !moved && !state.retry_routes {
            return None;
        }
        state.phy = phy;
        super::evidence::refresh();
        Some((state.phy.prefixes.clone(), changed || moved))
    }
}
impl PlatformTunProvider for WinPlatformProvider {
    fn establish(&self, spec: &TunRequest) -> Result<PlatformTun> {
        let mut state = self.state.lock().unwrap();
        let phy = state.phy.clone();
        if let Some(c) = &mut state.active {
            if let Err(e) = c.apply(spec, &phy) {
                state.retry_routes = true;
                recheck();
                return Err(e);
            }
        } else {
            let tun = subnet(&phy);
            let (luid, fd) = wintun_adapter::Ring::start()?;
            configure(luid, &tun, spec.mtu)?;
            let engine = wfp::Engine::open(
                luid,
                tun.peer_dns_ip,
                spec.capture_ipv6,
                spec.ipv6_lan_bypass,
            )?;
            let mut c = Capture {
                refs: 0,
                luid,
                tun,
                spec: spec.clone(),
                routes: vec![],
                engine,
                fd,
            };
            set_dns(luid, &c.tun.peer_dns_ip.to_string())?;
            c.apply(spec, &phy)?;
            if spec.flush_dns {
                flush();
            }
            state.active = Some(c);
        }
        // Hot reload swaps TunFd before the last old pump reference disappears.
        let c = state.active.as_mut().unwrap();
        c.refs += 1;
        super::evidence::refresh();
        Ok(PlatformTun {
            name: NAME.into(),
            fd: c.fd.clone(),
            local: c.tun.local_ip,
            peer: c.tun.peer_dns_ip,
        })
    }
    fn current_subnet(&self) -> Option<TunSubnet> {
        self.state.lock().unwrap().active.as_ref().map(|c| c.tun)
    }
    fn release(&self) {
        let mut state = self.state.lock().unwrap();
        if let Some(c) = &mut state.active {
            c.refs -= 1;
            if c.refs == 0 {
                state.active = None;
                super::evidence::refresh();
            }
        }
    }
}

// Callbacks only wake Tokio. Never call IP Helper or cancel from a callback.
static CHANGED: tokio::sync::Notify = tokio::sync::Notify::const_new();
pub(crate) fn recheck() {
    CHANGED.notify_one()
}
unsafe extern "system" fn interface_change(
    _: *const c_void,
    _: *const MIB_IPINTERFACE_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    CHANGED.notify_one()
}
unsafe extern "system" fn route_change(
    _: *const c_void,
    _: *const MIB_IPFORWARD_ROW2,
    _: MIB_NOTIFICATION_TYPE,
) {
    CHANGED.notify_one()
}
pub(crate) struct Monitor([HANDLE; 2]);
// Only Drop uses the opaque registrations. Cancellation is thread independent.
unsafe impl Send for Monitor {}
impl Monitor {
    pub fn new() -> io::Result<Self> {
        let mut m = Self([null_mut(); 2]);
        unsafe {
            check(NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(interface_change),
                null(),
                true,
                &mut m.0[0],
            ))?;
            check(NotifyRouteChange2(
                AF_UNSPEC,
                Some(route_change),
                null(),
                true,
                &mut m.0[1],
            ))?;
        }
        Ok(m)
    }
    pub async fn changed(&mut self) {
        CHANGED.notified().await;
    }
}
impl Drop for Monitor {
    fn drop(&mut self) {
        for h in self.0 {
            if !h.is_null() {
                unsafe {
                    CancelMibChangeNotify2(h);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn subnet_changes_when_laptop_moves_and_not_on_duplicate_notifications() {
        let mut phy = Physical::default();
        let original = subnet(&phy);
        phy.prefixes.push(format!("{}/24", original.local_ip));
        let next = subnet(&phy);
        assert_ne!(original.local_ip, next.local_ip);
        assert_ne!(original.peer_dns_ip, next.peer_dns_ip);
        assert_eq!(next, subnet(&phy));
        assert!(missing(ERROR_NOT_FOUND) && missing(ERROR_OBJECT_NOT_FOUND));
        assert!(!missing(ERROR_ACCESS_DENIED));
    }
    #[test]
    fn windows_rows_use_the_right_family_luid_and_next_hop() {
        let tun = allocate_tun_subnet(&[]);
        let server = Ipv4Addr::new(203, 0, 113, 5);
        let gateway = Ipv4Addr::new(192, 168, 2, 1);
        let req = TunRequest {
            direct: vec![
                "198.18.0.0/15".into(),
                tun.subnet.to_string(),
                "192.0.2.0/24".into(),
            ],
            exceptions: vec![],
            capture_ipv6: true,
            ipv6_lan_bypass: true,
            mtu: 1280,
            server_ipv4: Some(server),
            flush_dns: false,
            underlying: vec![],
        };
        let phy = Physical {
            luid: 12,
            gateway: Some(gateway),
            ..Default::default()
        };
        let rows = plan(&req, &tun, 24, &phy).unwrap();
        assert_eq!(
            rows.iter()
                .filter(|r| r.network.is_ipv6() && r.len == 1 && r.luid == 24)
                .count(),
            2
        );
        assert!(
            rows.iter()
                .any(|r| r.network == IpAddr::V4(server) && r.len == 32 && r.luid == 12)
        );
        assert!(
            rows.iter()
                .any(|r| r.network == IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)) && r.luid == 24)
        );
        let mut obsolete = rows.clone();
        let desired = std::collections::HashSet::new();
        assert!(
            remove_obsolete(&mut obsolete, &desired, |r| if r.luid == 12 {
                Err(io::ErrorKind::PermissionDenied.into())
            } else {
                Ok(())
            })
            .is_err()
        );
        assert!(!obsolete.is_empty() && obsolete.iter().all(|r| r.luid == 12));
        remove_obsolete(&mut obsolete, &desired, |_| Ok(())).unwrap();
        assert!(obsolete.is_empty());
        let kernel: Vec<_> = rows.iter().map(|r| r.row()).collect();
        assert!(needed_rows(&rows, &kernel).is_empty());
        assert!(
            rows.iter()
                .any(|r| r.network == IpAddr::V4(tun.subnet.network()) && r.len == 30)
        );
        for (i, expected) in rows.iter().enumerate() {
            let mut missing = kernel.clone();
            missing.remove(i);
            assert_eq!(needed_rows(&rows, &missing), [*expected]);
        }
        for r in rows {
            let row = r.row();
            assert_eq!(row.Protocol, MIB_IPPROTO_NETMGMT);
            assert_eq!(unsafe { row.InterfaceLuid.Value }, r.luid);
            assert_eq!(ip(&row.DestinationPrefix.Prefix), Some(r.network));
            assert_eq!(ip(&row.NextHop), Some(r.gateway));
            if r.luid == 12 {
                assert_eq!(r.gateway, IpAddr::V4(gateway));
                assert!(r.len == 32 || r.len == 24)
            }
        }
    }
}
