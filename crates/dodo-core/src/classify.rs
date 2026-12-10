//! Packet Delivery: reserved check + RuleEngine + Mode default.

use std::net::{IpAddr, Ipv4Addr};

use crate::config::{Config, Mode, OutboundKind};
use crate::geoip::GeoDb;
use crate::rule::{MatchInput, RuleEngine};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    Direct,
    Tunnel,
    Reject,
}

#[derive(Debug, Clone)]
pub struct ClassifyInput<'a> {
    pub dest: IpAddr,
    pub domain: Option<&'a str>,
    pub country: Option<&'a str>,
    pub server_peer: Option<IpAddr>,
}

/// Destination of an IPv4 L3 packet (no Ethernet).
pub fn ipv4_l3_dest(packet: &[u8]) -> Option<Ipv4Addr> {
    if packet.len() < 20 {
        return None;
    }
    if packet[0] >> 4 != 4 {
        return None;
    }
    Some(Ipv4Addr::new(
        packet[16], packet[17], packet[18], packet[19],
    ))
}

pub fn is_reserved_dest(ip: IpAddr, server_peer: Option<IpAddr>) -> bool {
    if server_peer == Some(ip) {
        return true;
    }
    match ip {
        IpAddr::V4(v) => {
            v.is_unspecified()
                || v.is_loopback()
                || v.is_private()
                || v.is_link_local()
                || v.is_multicast()
                || v.is_broadcast()
                || tun_p2p(v)
        }
        IpAddr::V6(v) => v.is_loopback() || v.is_multicast() || v.is_unspecified(),
    }
}

static TUN_LOCAL: std::sync::OnceLock<Option<Ipv4Addr>> = std::sync::OnceLock::new();

fn tun_p2p(v: Ipv4Addr) -> bool {
    let local = TUN_LOCAL
        .get_or_init(|| {
            std::env::var("DODO_TUN_LOCAL")
                .ok()
                .and_then(|s| s.parse().ok())
        })
        .unwrap_or_else(|| Ipv4Addr::new(10, 8, 0, 2));
    let oct = local.octets();
    v.octets()[0] == oct[0] && v.octets()[1] == oct[1] && v.octets()[2] == oct[2]
}

pub fn delivery_from_outbound(cfg: &Config, name: &str) -> Delivery {
    if let Some(ob) = cfg
        .outbounds
        .iter()
        .find(|o| o.name.eq_ignore_ascii_case(name))
    {
        return match ob.kind {
            OutboundKind::Direct => Delivery::Direct,
            OutboundKind::Tunnel => Delivery::Tunnel,
            OutboundKind::Reject => Delivery::Reject,
        };
    }
    if name.eq_ignore_ascii_case("DIRECT") {
        Delivery::Direct
    } else if name.eq_ignore_ascii_case("REJECT") || name.eq_ignore_ascii_case("BLOCK") {
        Delivery::Reject
    } else {
        Delivery::Tunnel
    }
}

/// Classify a dest IP (optional domain / precomputed country).
pub fn classify(cfg: &Config, engine: &RuleEngine, input: &ClassifyInput<'_>) -> Delivery {
    if is_reserved_dest(input.dest, input.server_peer) {
        return Delivery::Direct;
    }
    fast_delivery(
        cfg,
        engine,
        engine.route_fast(&MatchInput {
            ip: Some(input.dest),
            domain: input.domain,
            country: input.country,
        }),
        input.domain,
    )
}

fn fast_delivery(
    cfg: &Config,
    engine: &RuleEngine,
    outbound: &str,
    domain: Option<&str>,
) -> Delivery {
    if engine.mode() == Mode::Rule
        && engine.has_geoip_outbound("CN", "DIRECT")
        && outbound.eq_ignore_ascii_case(engine.default_outbound())
        && domain.is_some_and(crate::dns_route::likely_cn_domain)
        && !outbound.eq_ignore_ascii_case("REJECT")
    {
        return delivery_from_outbound(cfg, "DIRECT");
    }
    delivery_from_outbound(cfg, outbound)
}

/// Look up country from `geo` then classify.
pub fn classify_geo(
    cfg: &Config,
    engine: &RuleEngine,
    dest: IpAddr,
    domain: Option<&str>,
    server_peer: Option<IpAddr>,
    geo: Option<&GeoDb>,
) -> Delivery {
    if is_reserved_dest(dest, server_peer) {
        return Delivery::Direct;
    }
    if engine.mode() == Mode::Off {
        return delivery_from_outbound(cfg, "DIRECT");
    }
    let explicit = engine.match_fast(&MatchInput {
        ip: Some(dest),
        domain,
        country: None,
    });
    let outbound = explicit
        .or_else(|| {
            if !engine.has_geoip_rules() {
                return None;
            }
            let code = geo?.country_code(dest)?;
            engine.match_country(std::str::from_utf8(&code).ok()?)
        })
        .unwrap_or_else(|| engine.fallback());
    fast_delivery(cfg, engine, outbound, domain)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifyExplain {
    pub delivery: Delivery,
    pub outbound: String,
    pub country: Option<String>,
    pub reserved: bool,
    pub reserved_why: Option<String>,
    pub rule_kind: String,
    pub rule: Option<String>,
    pub likely_cn_override: bool,
}

pub fn classify_geo_explain(
    cfg: &Config,
    engine: &RuleEngine,
    dest: IpAddr,
    domain: Option<&str>,
    server_peer: Option<IpAddr>,
    geo: Option<&GeoDb>,
) -> ClassifyExplain {
    let country = geo.and_then(|g| g.country(dest));
    let mut exp = classify_explain(
        cfg,
        engine,
        &ClassifyInput {
            dest,
            domain,
            country: country.as_deref(),
            server_peer,
        },
    );
    if exp.country.is_none() {
        exp.country = country;
    }
    exp
}

pub fn classify_explain(
    cfg: &Config,
    engine: &RuleEngine,
    input: &ClassifyInput<'_>,
) -> ClassifyExplain {
    if let Some(why) = reserved_reason(input.dest, input.server_peer) {
        return ClassifyExplain {
            delivery: Delivery::Direct,
            outbound: "DIRECT".into(),
            country: input.country.map(str::to_ascii_uppercase),
            reserved: true,
            reserved_why: Some(why.into()),
            rule_kind: "reserved".into(),
            rule: Some(format!("reserved: {why}")),
            likely_cn_override: false,
        };
    }
    let hit = engine.match_route_explain(&MatchInput {
        ip: Some(input.dest),
        domain: input.domain,
        country: input.country,
    });
    let mut outbound = hit.outbound;
    let mut likely_cn_override = false;
    // DNS identity can name a CN site whose A is foreign (polluted) or whose
    // GeoIP country is missing. If rules want CN → DIRECT and no explicit
    // domain/cidr matched (still on the default), keep the site off the tunnel.
    if engine.mode() == Mode::Rule
        && engine.has_geoip_outbound("CN", "DIRECT")
        && outbound.eq_ignore_ascii_case(engine.default_outbound())
        && input.domain.is_some_and(crate::dns_route::likely_cn_domain)
        && !outbound.eq_ignore_ascii_case("REJECT")
    {
        outbound = "DIRECT".into();
        likely_cn_override = true;
    }
    ClassifyExplain {
        delivery: delivery_from_outbound(cfg, &outbound),
        outbound,
        country: input.country.map(str::to_ascii_uppercase),
        reserved: false,
        reserved_why: None,
        rule_kind: if likely_cn_override {
            "likely_cn".into()
        } else {
            hit.kind
        },
        rule: if likely_cn_override {
            Some("likely_cn_domain → DIRECT".into())
        } else {
            hit.rule
        },
        likely_cn_override,
    }
}

fn reserved_reason(ip: IpAddr, server_peer: Option<IpAddr>) -> Option<&'static str> {
    if server_peer == Some(ip) {
        return Some("server_peer");
    }
    match ip {
        IpAddr::V4(v) => {
            if v.is_unspecified() {
                Some("unspecified")
            } else if v.is_loopback() {
                Some("loopback")
            } else if v.is_private() {
                Some("private")
            } else if v.is_link_local() {
                Some("link_local")
            } else if v.is_multicast() {
                Some("multicast")
            } else if v.is_broadcast() {
                Some("broadcast")
            } else if tun_p2p(v) {
                Some("tun_p2p")
            } else {
                None
            }
        }
        IpAddr::V6(v) => {
            if v.is_loopback() {
                Some("loopback")
            } else if v.is_multicast() {
                Some("multicast")
            } else if v.is_unspecified() {
                Some("unspecified")
            } else {
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::rule::RuleEngine;

    fn pair() -> (Config, RuleEngine) {
        let cfg = Config::example();
        let engine = RuleEngine::from_config(&cfg).unwrap();
        (cfg, engine)
    }

    #[test]
    fn reserved_private_is_direct() {
        let (cfg, engine) = pair();
        let d = classify(
            &cfg,
            &engine,
            &ClassifyInput {
                dest: "10.1.2.3".parse().unwrap(),
                domain: None,
                country: None,
                server_peer: None,
            },
        );
        assert_eq!(d, Delivery::Direct);
    }

    #[test]
    fn server_peer_is_direct() {
        let (cfg, engine) = pair();
        let peer: IpAddr = "1.1.1.1".parse().unwrap();
        let d = classify(
            &cfg,
            &engine,
            &ClassifyInput {
                dest: peer,
                domain: None,
                country: None,
                server_peer: Some(peer),
            },
        );
        assert_eq!(d, Delivery::Direct);
    }

    #[test]
    fn rule_default_tunnels_public() {
        let (cfg, engine) = pair();
        let d = classify(
            &cfg,
            &engine,
            &ClassifyInput {
                dest: "8.8.8.8".parse().unwrap(),
                domain: None,
                country: None,
                server_peer: None,
            },
        );
        assert_eq!(d, Delivery::Tunnel);
    }

    #[test]
    fn global_default_tunnel() {
        let (cfg, mut engine) = pair();
        engine.set_mode(Mode::Global);
        let d = classify(
            &cfg,
            &engine,
            &ClassifyInput {
                dest: "8.8.8.8".parse().unwrap(),
                domain: None,
                country: None,
                server_peer: None,
            },
        );
        assert_eq!(d, Delivery::Tunnel);
    }

    #[test]
    fn domain_suffix_wins_over_geoip() {
        let (cfg, engine) = pair();
        let d = classify(
            &cfg,
            &engine,
            &ClassifyInput {
                dest: "1.2.3.4".parse().unwrap(),
                domain: Some("www.example.com"),
                country: Some("CN"),
                server_peer: None,
            },
        );
        assert_eq!(d, Delivery::Tunnel);
    }

    #[test]
    fn geoip_cn_is_direct_in_rule() {
        let (cfg, engine) = pair();
        let d = classify(
            &cfg,
            &engine,
            &ClassifyInput {
                dest: "1.2.3.4".parse().unwrap(),
                domain: None,
                country: Some("CN"),
                server_peer: None,
            },
        );
        assert_eq!(d, Delivery::Direct);
    }

    #[test]
    fn missing_geo_skips_country() {
        let (cfg, engine) = pair();
        let d = classify_geo(&cfg, &engine, "1.2.3.4".parse().unwrap(), None, None, None);
        assert_eq!(d, Delivery::Tunnel);
    }

    #[test]
    fn remembered_cn_domain_is_direct_without_country() {
        let (cfg, engine) = pair();
        let d = classify(
            &cfg,
            &engine,
            &ClassifyInput {
                dest: "1.2.3.4".parse().unwrap(),
                domain: Some("www.baidu.com"),
                country: None,
                server_peer: None,
            },
        );
        assert_eq!(d, Delivery::Direct);
    }

    #[test]
    fn remembered_bcebos_cdn_is_direct_without_country() {
        let (cfg, engine) = pair();
        let d = classify(
            &cfg,
            &engine,
            &ClassifyInput {
                dest: "103.235.47.176".parse().unwrap(),
                domain: Some("qifu-public.bj.bcebos.com"),
                country: None,
                server_peer: None,
            },
        );
        assert_eq!(d, Delivery::Direct);
    }

    #[test]
    fn ipv4_l3_dest_reads_header() {
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x45;
        pkt[16..20].copy_from_slice(&[8, 8, 4, 4]);
        assert_eq!(ipv4_l3_dest(&pkt), Some(Ipv4Addr::new(8, 8, 4, 4)));
    }

    #[test]
    fn classify_explain_reserved_and_likely_cn() {
        let (cfg, engine) = pair();
        let priv_ip = classify_explain(
            &cfg,
            &engine,
            &ClassifyInput {
                dest: "192.168.1.1".parse().unwrap(),
                domain: None,
                country: None,
                server_peer: None,
            },
        );
        assert!(priv_ip.reserved);
        assert_eq!(priv_ip.reserved_why.as_deref(), Some("private"));
        assert_eq!(priv_ip.delivery, Delivery::Direct);

        let cn = classify_explain(
            &cfg,
            &engine,
            &ClassifyInput {
                dest: "1.2.3.4".parse().unwrap(),
                domain: Some("www.baidu.com"),
                country: None,
                server_peer: None,
            },
        );
        assert!(cn.likely_cn_override);
        assert_eq!(cn.outbound, "DIRECT");
        assert_eq!(cn.rule_kind, "likely_cn");

        let tun = classify_explain(
            &cfg,
            &engine,
            &ClassifyInput {
                dest: "8.8.8.8".parse().unwrap(),
                domain: Some("www.google.com"),
                country: None,
                server_peer: None,
            },
        );
        assert!(!tun.likely_cn_override);
        assert_eq!(tun.delivery, Delivery::Tunnel);
        assert_eq!(tun.rule_kind, "default");
    }
}
