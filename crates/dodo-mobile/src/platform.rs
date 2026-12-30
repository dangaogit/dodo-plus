use super::*;
use dodo_client::control_server::{PlatformTun, PlatformTunProvider, TunRequest};
use ipnet::Ipv4Net;
use std::os::fd::{FromRawFd, OwnedFd};

use std::sync::atomic::AtomicU64;
pub struct Protector {
    provider: Box<dyn MobileSocketProtector>,
    pub attempts: AtomicU64,
    pub failures: AtomicU64,
}
impl Protector {
    pub fn new(provider: Box<dyn MobileSocketProtector>) -> Self {
        Self {
            provider,
            attempts: AtomicU64::new(0),
            failures: AtomicU64::new(0),
        }
    }
}
impl dodo_core::SocketProtector for Protector {
    fn protect(&self, fd: i32) -> std::io::Result<()> {
        self.attempts.fetch_add(1, Ordering::Relaxed);
        self.provider.protect(fd).map_err(|err| {
            self.failures.fetch_add(1, Ordering::Relaxed);
            std::io::Error::other(err)
        })
    }
}
pub struct Provider(pub Box<dyn MobileTunProvider>);
fn prefix(net: Ipv4Net) -> MobileIpv4Prefix {
    MobileIpv4Prefix {
        addr: net.network().to_string(),
        prefix_len: net.prefix_len(),
    }
}
fn plan_tun(req: &TunRequest) -> anyhow::Result<(dodo_core::TunSubnet, MobileTunSpec)> {
    let underlying: Vec<Ipv4Net> = req
        .underlying
        .iter()
        .filter_map(|s| s.parse::<Ipv4Net>().ok())
        .filter(|p| p.prefix_len() != 0)
        .collect();
    let tun = dodo_core::allocate_tun_subnet(&underlying);
    let nets = |values: &[String]| {
        values
            .iter()
            .map(|s| s.parse())
            .collect::<Result<Vec<Ipv4Net>, _>>()
    };
    let plan = dodo_core::plan_android_routes(
        &nets(&req.direct)?,
        &nets(&req.exceptions)?,
        tun.subnet,
        Some("198.18.0.0/15".parse()?),
    );
    Ok((
        tun,
        MobileTunSpec {
            local_ipv4: tun.local_ip.to_string(),
            prefix_len: tun.subnet.prefix_len(),
            peer_dns_ipv4: tun.peer_dns_ip.to_string(),
            mtu: req.mtu,
            include_routes: plan.include_routes.into_iter().map(prefix).collect(),
            exclude_routes: plan.exclude_routes.into_iter().map(prefix).collect(),
            capture_ipv6_leak_guard: req.capture_ipv6,
        },
    ))
}

impl PlatformTunProvider for Provider {
    fn same_tun(&self, old: &TunRequest, new: &TunRequest) -> bool {
        // A different carrier prefix usually produces the very same Android
        // interface. An overlap, MTU or route change must still replace it.
        old == new || matches!((plan_tun(old), plan_tun(new)), (Ok(a), Ok(b)) if a == b)
    }

    fn establish(&self, req: &TunRequest) -> anyhow::Result<PlatformTun> {
        let (tun, spec) = plan_tun(req)?;
        let includes = spec.include_routes.len();
        let excludes = spec.exclude_routes.len();
        let fd = self.0.establish_tun(spec)?;
        anyhow::ensure!(fd >= 0, "invalid detached TUN fd");
        // SAFETY: establish_tun transfers sole ownership via ParcelFileDescriptor.detachFd().
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        flight_recorder::record(
            "mobile_tun_established",
            serde_json::json!({"include_count":includes, "exclude_count":excludes, "mtu":req.mtu}),
        );
        Ok(PlatformTun {
            name: "vpn".into(),
            fd,
            local: tun.local_ip,
            peer: tun.peer_dns_ip,
        })
    }
    fn release(&self) {
        self.0.release_tun()
    }
}
