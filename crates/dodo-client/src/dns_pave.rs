//! Compat DNS answer → host-route pave (`DODO_DNS_PAVE=1` only).
//!
//! Product split plane is Capture + classify. This module keeps the legacy
//! per-A `/32` path for rollback / `verify-rule-dns-pave.sh`.

use std::net::Ipv4Addr;
#[cfg(unix)]
use std::path::Path;

#[cfg(unix)]
use anyhow::Result;
use dodo_core::{Config, MatchInput, Mode, OutboundKind, RuleEngine};
#[cfg(unix)]
use tracing::{info, warn};

#[cfg(unix)]
use crate::helper_client;

/// Compat: pave public A records into utun. Product path is Capture + classify.
pub fn pave_enabled() -> bool {
    std::env::var("DODO_DNS_PAVE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// True when `outbound` names a tunnel-type egress (PROXY / TUNNEL / …).
pub fn outbound_is_tunnel(cfg: &Config, outbound: &str) -> bool {
    if let Some(ob) = cfg
        .outbounds
        .iter()
        .find(|o| o.name.eq_ignore_ascii_case(outbound))
    {
        return matches!(ob.kind, OutboundKind::Tunnel);
    }
    let u = outbound.to_ascii_uppercase();
    !matches!(u.as_str(), "DIRECT" | "REJECT" | "BLOCK")
}

/// Skip RFC1918 / loopback / link-local / unspecified — and the VPN server peer.
pub fn should_pave_ip(ip: Ipv4Addr, server_peer: Option<Ipv4Addr>) -> bool {
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
    {
        return false;
    }
    if let Some(peer) = server_peer {
        if ip == peer {
            return false;
        }
    }
    true
}

/// Decide which of `ips` need a host route onto `tun` for `domain` in rule mode.
pub fn ips_to_pave(
    mode: Mode,
    rules: &RuleEngine,
    cfg: &Config,
    domain: &str,
    ips: &[Ipv4Addr],
    server_peer: Option<Ipv4Addr>,
) -> Vec<Ipv4Addr> {
    if mode != Mode::Rule {
        return Vec::new();
    }
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        return Vec::new();
    }
    let first = ips.first().copied().map(std::net::IpAddr::V4);
    let outbound = rules
        .match_route(&MatchInput {
            ip: first,
            domain: Some(&domain),
            country: None,
        })
        .outbound;
    if !outbound_is_tunnel(cfg, &outbound) {
        return Vec::new();
    }
    ips.iter()
        .copied()
        .filter(|ip| should_pave_ip(*ip, server_peer))
        .collect()
}

/// Pave host routes via helper (`-interface <tun>`). Best-effort; logs failures.
#[cfg(unix)]
pub fn pave_host_routes(helper_sock: &Path, tun: &str, ips: &[Ipv4Addr]) -> Result<usize> {
    let mut n = 0;
    for ip in ips {
        let dest = ip.to_string();
        match helper_client::ensure_host_route(helper_sock, dest.clone(), None, Some(tun.into())) {
            Ok(()) => {
                info!(%dest, %tun, "dns pave: host route");
                n += 1;
            }
            Err(e) => warn!(%dest, %tun, error = %e, "dns pave: ensure_host_route failed"),
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use dodo_core::{Outbound, RuleSpec};

    fn sample_cfg() -> Config {
        Config {
            sync_cloud: true,
            mode: Mode::Rule,
            default_outbound: Some("DIRECT".into()),
            outbounds: vec![
                Outbound {
                    name: "DIRECT".into(),
                    kind: OutboundKind::Direct,
                    interface: None,
                    dns_server: None,
                    use_system_dns: false,
                },
                Outbound {
                    name: "PROXY".into(),
                    kind: OutboundKind::Tunnel,
                    interface: None,
                    dns_server: None,
                    use_system_dns: false,
                },
            ],
            rules: vec![RuleSpec::Domain {
                domain: "google.com".into(),
                outbound: "PROXY".into(),
            }],
            dns: Default::default(),
        }
    }

    #[test]
    fn proxy_domain_paves_public_a() {
        let cfg = sample_cfg();
        let rules = RuleEngine::from_config(&cfg).unwrap();
        let ips = ips_to_pave(
            Mode::Rule,
            &rules,
            &cfg,
            "www.google.com",
            &[
                "142.251.45.14".parse().unwrap(),
                "10.0.0.1".parse().unwrap(),
            ],
            Some("198.51.100.10".parse().unwrap()),
        );
        assert_eq!(ips, vec!["142.251.45.14".parse::<Ipv4Addr>().unwrap()]);
    }

    #[test]
    fn direct_domain_skips() {
        let cfg = sample_cfg();
        let rules = RuleEngine::from_config(&cfg).unwrap();
        let ips = ips_to_pave(
            Mode::Rule,
            &rules,
            &cfg,
            "baidu.com",
            &["1.2.3.4".parse().unwrap()],
            None,
        );
        assert!(ips.is_empty());
    }

    #[test]
    fn global_mode_skips_per_ip_pave() {
        let cfg = sample_cfg();
        let rules = RuleEngine::from_config(&cfg).unwrap();
        let ips = ips_to_pave(
            Mode::Global,
            &rules,
            &cfg,
            "www.google.com",
            &["142.251.45.14".parse().unwrap()],
            None,
        );
        assert!(ips.is_empty());
    }

    #[test]
    fn never_paves_server_peer() {
        let peer: Ipv4Addr = "198.51.100.10".parse().unwrap();
        assert!(!should_pave_ip(peer, Some(peer)));
        assert!(should_pave_ip("1.1.1.1".parse().unwrap(), Some(peer)));
    }

    #[test]
    fn pave_disabled_by_default() {
        // Suite must not export DODO_DNS_PAVE; product default is off.
        if std::env::var("DODO_DNS_PAVE").ok().as_deref() == Some("1") {
            return;
        }
        assert!(!pave_enabled());
    }
}
