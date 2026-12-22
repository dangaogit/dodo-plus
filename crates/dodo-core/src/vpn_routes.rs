//! IPv4 addresses and routes for Android's VpnService.Builder.

use ipnet::Ipv4Net;
use std::net::Ipv4Addr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunSubnet {
    pub subnet: Ipv4Net,
    pub local_ip: Ipv4Addr,
    pub peer_dns_ip: Ipv4Addr,
}

fn overlaps(a: Ipv4Net, b: Ipv4Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

/// Supply underlying on-link prefixes (omit the internet default route).
/// If all candidates conflict, keep the last candidate as a deterministic fallback.
pub fn allocate_tun_subnet(underlying_prefixes: &[Ipv4Net]) -> TunSubnet {
    // Reserve the wider /16 around the first two candidates to avoid nearby
    // addresses on physical and container interfaces.
    const CANDIDATES: [(Ipv4Addr, u8); 4] = [
        (Ipv4Addr::new(10, 8, 0, 0), 16),
        (Ipv4Addr::new(172, 31, 255, 0), 16),
        (Ipv4Addr::new(100, 64, 255, 0), 30),
        (Ipv4Addr::new(198, 19, 255, 0), 30),
    ];
    let (base, _) = CANDIDATES
        .into_iter()
        .find(|&(ip, len)| {
            let guard = Ipv4Net::new_assert(ip, len).trunc();
            !underlying_prefixes.iter().any(|&net| overlaps(guard, net))
        })
        .unwrap_or(CANDIDATES[3]);
    TunSubnet {
        subnet: Ipv4Net::new_assert(base, 30),
        local_ip: Ipv4Addr::from(u32::from(base) + 2),
        peer_dns_ip: Ipv4Addr::from(u32::from(base) + 1),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidRoutePlan {
    pub include_routes: Vec<Ipv4Net>,
    pub exclude_routes: Vec<Ipv4Net>,
}

// Parent prefixes sort before their children once host bits are cleared.
// Dropping covered networks makes both ends of the ranges monotonic.
fn disjoint_prefixes(nets: &[Ipv4Net]) -> Vec<Ipv4Net> {
    let mut sorted: Vec<_> = nets.iter().map(Ipv4Net::trunc).collect();
    sorted.sort_unstable();
    sorted.dedup_by(|next, previous| previous.contains(&*next));
    sorted
}

/// Return the exact, disjoint CIDR cover of base minus the union of holes.
pub fn subtract_ipv4_nets(base: Ipv4Net, holes: &[Ipv4Net]) -> Vec<Ipv4Net> {
    let mut result = Vec::new();
    subtract_into(base.trunc(), &disjoint_prefixes(holes), &mut result);
    result
}

// Only split prefixes containing a strictly smaller hole (at most 32 levels).
// With sorted disjoint holes, only the first possible overlap needs checking.
fn subtract_into(net: Ipv4Net, holes: &[Ipv4Net], out: &mut Vec<Ipv4Net>) {
    let first = holes.partition_point(|hole| hole.broadcast() < net.network());
    let Some(hole) = holes.get(first).filter(|h| h.network() <= net.broadcast()) else {
        out.push(net);
        return;
    };
    if hole.contains(&net) {
        return;
    }
    for child in net.subnets(net.prefix_len() + 1).expect("strict subprefix") {
        subtract_into(child, &holes[first..], out);
    }
}

/// Keep all protected prefixes out of excludeRoute, even if a DIRECT rule
/// equals or lies entirely inside one of them.
pub fn plan_android_routes(
    direct_cidrs: &[Ipv4Net],
    exception_cidrs: &[Ipv4Net],
    tun_subnet: Ipv4Net,
    fake_ip_subnet: Option<Ipv4Net>,
) -> AndroidRoutePlan {
    let mut protected = vec![tun_subnet.trunc()];
    protected.extend(fake_ip_subnet.map(|net| net.trunc()));
    protected.extend(exception_cidrs.iter().map(Ipv4Net::trunc));
    protected.sort_unstable();
    protected.dedup();

    let holes = disjoint_prefixes(&protected);
    let mut exclude_routes = Vec::new();
    for net in disjoint_prefixes(direct_cidrs) {
        subtract_into(net, &holes, &mut exclude_routes);
    }
    let mut include_routes = vec![Ipv4Net::default()];
    include_routes.extend(protected.into_iter().filter(|net| net.prefix_len() != 0));
    AndroidRoutePlan {
        include_routes,
        exclude_routes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> Ipv4Net {
        s.parse().unwrap()
    }

    fn private_routes(tun: TunSubnet) -> AndroidRoutePlan {
        plan_android_routes(
            &[
                net("10.0.0.0/8"),
                net("172.16.0.0/12"),
                net("192.168.0.0/16"),
            ],
            &[],
            tun.subnet,
            None,
        )
    }

    fn hits(plan: &AndroidRoutePlan, ip: &str) -> usize {
        let addr: Ipv4Addr = ip.parse().unwrap();
        plan.exclude_routes
            .iter()
            .filter(|n| n.contains(&addr))
            .count()
    }

    #[test]
    fn private_bypass_spares_virtual_dns_and_local_address() {
        let tun = allocate_tun_subnet(&[]);
        assert_eq!(tun.subnet, net("10.8.0.0/30"));
        assert_eq!(tun.peer_dns_ip, Ipv4Addr::new(10, 8, 0, 1));
        assert_eq!(tun.local_ip, Ipv4Addr::new(10, 8, 0, 2));
        let plan = private_routes(tun);
        assert_eq!(plan.include_routes, [net("0.0.0.0/0"), tun.subnet]);
        for addr in ["10.8.0.0", "10.8.0.1", "10.8.0.2", "10.8.0.3", "8.8.8.8"] {
            assert_eq!(hits(&plan, addr), 0, "{addr}");
        }
        for addr in [
            "10.0.0.1",
            "10.8.0.4",
            "10.9.1.1",
            "192.168.1.1",
            "172.31.255.1",
        ] {
            assert_eq!(hits(&plan, addr), 1, "{addr}");
        }
    }

    #[test]
    fn underlying_network_moves_the_protected_hole() {
        let tun = allocate_tun_subnet(&[net("10.8.0.0/24")]);
        assert_eq!(tun.subnet, net("172.31.255.0/30"));
        assert_eq!(tun.peer_dns_ip, Ipv4Addr::new(172, 31, 255, 1));
        let plan = private_routes(tun);
        assert_eq!(hits(&plan, "10.8.0.1"), 1);
        assert_eq!(hits(&plan, "172.31.255.4"), 1);
        assert!(
            plan.exclude_routes
                .iter()
                .all(|&n| !overlaps(n, tun.subnet))
        );

        let mut prefixes = vec![net("10.8.99.1/32"), net("172.16.0.0/12")];
        assert_eq!(
            allocate_tun_subnet(&prefixes).subnet,
            net("100.64.255.0/30")
        );
        prefixes.push(net("100.64.255.2/32"));
        assert_eq!(
            allocate_tun_subnet(&prefixes).subnet,
            net("198.19.255.0/30")
        );
    }

    #[test]
    fn fake_ip_exceptions_and_tun_win_over_nested_and_duplicate_directs() {
        let tun = net("10.8.0.0/30");
        let fake = net("198.18.0.0/15");
        let exception = net("10.10.0.0/16");
        let mut direct = [
            net("10.10.1.0/24"),
            net("10.1.2.3/8"),
            net("10.0.0.0/8"),
            net("198.0.0.0/8"),
            net("198.18.0.1/32"),
            net("10.9.0.0/16"),
        ];
        let plan = plan_android_routes(&direct, &[exception], tun, Some(fake));
        for protected in [tun, fake, exception] {
            assert!(plan.include_routes.contains(&protected));
            assert!(plan.exclude_routes.iter().all(|&n| !overlaps(n, protected)));
        }
        for addr in ["198.17.255.255", "198.20.0.0", "10.9.255.255", "10.11.0.0"] {
            assert_eq!(hits(&plan, addr), 1);
        }
        assert!(
            plan.exclude_routes
                .windows(2)
                .all(|pair| pair[0].broadcast() < pair[1].network())
        );
        direct.reverse();
        assert_eq!(
            plan,
            plan_android_routes(&direct, &[exception, exception], tun, Some(fake))
        );
    }

    #[test]
    fn all_addresses_match_exactly_the_difference_of_the_input_sets() {
        let direct = [
            net("10.1.1.0/25"),
            net("10.1.1.64/26"),
            net("10.1.1.192/26"),
        ];
        let tun = net("10.1.1.32/30");
        let exceptions = [net("10.1.1.0/28"), net("10.1.1.4/32"), net("10.1.1.255/32")];
        let plan = plan_android_routes(&direct, &exceptions, tun, None);
        for octet in 0..=255 {
            let ip = Ipv4Addr::new(10, 1, 1, octet);
            let bypass = direct.iter().any(|d| d.contains(&ip))
                && !tun.contains(&ip)
                && !exceptions.iter().any(|e| e.contains(&ip));
            assert_eq!(hits(&plan, &ip.to_string()), usize::from(bypass), "{ip}");
        }
    }

    #[test]
    fn subtraction_handles_boundaries_and_redundant_holes() {
        let base = net("255.255.255.248/29");
        let holes = [
            net("255.255.255.252/31"),
            net("255.255.255.252/32"),
            net("255.255.255.255/32"),
            net("0.0.0.0/32"),
        ];
        assert_eq!(
            subtract_ipv4_nets(base, &holes),
            [net("255.255.255.248/30"), net("255.255.255.254/32")]
        );
        assert!(subtract_ipv4_nets(base, &[base]).is_empty());
        assert!(subtract_ipv4_nets(base, &[net("0.0.0.0/0")]).is_empty());
        assert_eq!(
            subtract_ipv4_nets(net("0.0.0.0/0"), &[net("0.0.0.0/32")]).len(),
            32
        );
    }
}
