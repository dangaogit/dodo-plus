//! Resolve which DNS upstream to use for a domain (legacy dodo outbound DNS).

use crate::config::{Config, Mode, Outbound, OutboundKind};
use crate::rule::{MatchInput, RuleEngine, RuleMatchExplain};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRoute {
    /// Upstream resolver `host:port`.
    pub server: String,
    /// Outbound name selected for this query.
    pub outbound: String,
    /// When true, query must egress via the tunnel (PROXY / TUNNEL).
    pub via_tunnel: bool,
    /// REJECT — caller should SERVFAIL / drop.
    pub reject: bool,
}

/// Pick DNS upstream for `domain` using rules + outbound `dns_server` / `dns.default`.
///
/// Priority: `use_system_dns` / DIRECT+DHCP → outbound `dns_server` → `dns.default` → built-in.
pub fn resolve_dns_route(cfg: &Config, engine: &RuleEngine, domain: &str) -> DnsRoute {
    resolve_dns_route_with(cfg, engine, domain, None)
}

/// Like [`resolve_dns_route`], with an already-discovered DHCP/system resolver.
pub fn resolve_dns_route_with(
    cfg: &Config,
    engine: &RuleEngine,
    domain: &str,
    system_dns: Option<&str>,
) -> DnsRoute {
    let domain = domain.trim().trim_end_matches('.');
    let explicit = engine.match_fast(&MatchInput {
        ip: None,
        domain: Some(domain),
        country: None,
    });
    let outbound_name = explicit
        .unwrap_or_else(|| {
            if use_cn_fallback(engine, domain) {
                "DIRECT"
            } else {
                engine.fallback()
            }
        })
        .to_string();

    let ob = cfg
        .outbounds
        .iter()
        .find(|o| o.name.eq_ignore_ascii_case(&outbound_name));

    let kind = ob
        .map(|o| o.kind)
        .unwrap_or_else(|| infer_kind(&outbound_name));
    if matches!(kind, OutboundKind::Reject) {
        return DnsRoute {
            server: String::new(),
            outbound: outbound_name,
            via_tunnel: false,
            reject: true,
        };
    }

    let via_tunnel = matches!(kind, OutboundKind::Tunnel);
    let server = pick_upstream(cfg, ob, &outbound_name, system_dns);
    DnsRoute {
        server,
        outbound: outbound_name,
        via_tunnel,
        reject: false,
    }
}

/// DNS has no destination IP for GeoIP lookup. Only unmatched names may use
/// the CN heuristic, even when an explicit policy equals the mode fallback.
pub(crate) fn use_cn_fallback(engine: &RuleEngine, domain: &str) -> bool {
    engine.mode() == Mode::Rule
        && engine.has_geoip_outbound("CN", "DIRECT")
        && !engine.fallback().eq_ignore_ascii_case("REJECT")
        && likely_cn_domain(domain)
}

pub fn explain_domain_match(engine: &RuleEngine, domain: &str) -> RuleMatchExplain {
    let domain = domain.trim().trim_end_matches('.');
    let mut hit = engine.match_route_explain(&MatchInput {
        ip: None,
        domain: Some(domain),
        country: None,
    });
    if hit.source == crate::RuleSource::Default && use_cn_fallback(engine, domain) {
        hit.outbound = "DIRECT".into();
        hit.kind = "likely_cn".into();
        hit.rule = Some("likely_cn_domain → DIRECT".into());
    }
    hit
}

fn infer_kind(name: &str) -> OutboundKind {
    match name.to_ascii_uppercase().as_str() {
        "DIRECT" => OutboundKind::Direct,
        "REJECT" | "BLOCK" => OutboundKind::Reject,
        _ => OutboundKind::Tunnel,
    }
}

fn pick_upstream(
    cfg: &Config,
    ob: Option<&Outbound>,
    outbound_name: &str,
    system_dns: Option<&str>,
) -> String {
    let is_direct = outbound_name.eq_ignore_ascii_case("DIRECT")
        || ob.is_some_and(|o| o.kind == OutboundKind::Direct);
    let ob_server = ob.and_then(|o| {
        o.dns_server
            .as_ref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(normalize_dns_server)
    });
    let system = system_dns
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_dns_server);

    let want_system = ob.is_some_and(|o| o.use_system_dns)
        || (is_direct && ob_server.is_none())
        || (is_direct && cfg.dns.default.use_system);

    if want_system {
        if let Some(s) = system {
            return s;
        }
        if let Some(s) = ob_server {
            return s;
        }
    } else if let Some(s) = ob_server {
        return s;
    }

    let def = &cfg.dns.default;
    if def.use_system {
        if let Some(s) = system {
            return s;
        }
    }
    if let Some(ref s) = def.server {
        if !s.trim().is_empty() {
            return normalize_dns_server(s);
        }
    }
    if is_direct {
        "114.114.114.114:53".into()
    } else {
        "8.8.8.8:53".into()
    }
}

/// Compact CN-site heuristic for split-DNS (not a full geosite).
pub fn likely_cn_domain(domain: &str) -> bool {
    let d = domain.trim().trim_end_matches('.');
    if d.is_empty() {
        return false;
    }
    let ends = |suffix: &str| {
        d.get(d.len().saturating_sub(suffix.len())..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
    };
    if ends(".cn") || ends(".中国") {
        return true;
    }
    const SUFFIXES: &[&str] = &[
        "baidu.com",
        "baidubce.com",
        "bcebos.com",
        "bdimg.com",
        "bdstatic.com",
        "qq.com",
        "tencent.com",
        "weixin.com",
        "gtimg.com",
        "qcloud.com",
        "taobao.com",
        "tmall.com",
        "alicdn.com",
        "aliyun.com",
        "alipay.com",
        "aliyuncs.com",
        "alibabadns.com",
        "1688.com",
        "mmstat.com",
        "hzshudian.com",
        "jd.com",
        "360buyimg.com",
        "163.com",
        "126.com",
        "netease.com",
        "weibo.com",
        "sina.com",
        "zhihu.com",
        "bilibili.com",
        "hdslb.com",
        "douyin.com",
        "bytedance.com",
        "toutiao.com",
        "kugou.com",
        "kugou.net",
        "tencentmusic.com",
        "dingtalk.com",
        "dingtalkapps.com",
        "wpscdn.com",
        "ksord.com",
        "iqiyi.com",
        "youku.com",
        "meituan.com",
        "pinduoduo.com",
        "xiaomi.com",
        "mi.com",
        "huawei.com",
        "hicloud.com",
        "dbankcloud.com",
        "dbankcdn.com",
        "cdnhwc1.com",
        "cdnhwc2.com",
        "cdnhwc3.com",
        "dnsv1.com",
        "qiniudns.com",
        "qnydns.com",
        "clouddn.com",
        "alikunlun.com",
        "kunlunca.com",
        "kunlunar.com",
        "kunlungr.com",
        "bytefcdn.com",
        "volccdn.com",
        "volces.com",
        "bdydns.com",
        "jomodns.com",
        "wsglb0.com",
        "chinacache.net",
        "ourwebpic.com",
        "todesk.com",
        "csdn.net",
        "sohu.com",
        "sogou.com",
        "youdao.com",
        "ximalaya.com",
        "pinduoduo.net",
    ];
    SUFFIXES.iter().any(|sfx| {
        d.eq_ignore_ascii_case(sfx)
            || (d.len() > sfx.len() && d.as_bytes()[d.len() - sfx.len() - 1] == b'.' && ends(sfx))
    })
}

pub fn normalize_dns_server(s: &str) -> String {
    let s = s.trim();
    if s.contains(':') {
        s.to_string()
    } else {
        format!("{s}:53")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DnsConfig, DnsUpstream, Mode, Outbound, OutboundKind};
    use crate::rule::RuleSpec;

    fn sample_cfg() -> Config {
        Config {
            sync_cloud: true,
            mode: Mode::Rule,
            default_outbound: Some("DIRECT".into()),
            outbounds: vec![
                Outbound {
                    name: "DIRECT".into(),
                    kind: OutboundKind::Direct,
                    interface: Some("en0".into()),
                    dns_server: Some("114.114.114.114".into()),
                    use_system_dns: false,
                },
                Outbound {
                    name: "PROXY".into(),
                    kind: OutboundKind::Tunnel,
                    interface: None,
                    dns_server: Some("8.8.8.8".into()),
                    use_system_dns: false,
                },
            ],
            rules: vec![RuleSpec::Domain {
                domain: "google.com".into(),
                outbound: "PROXY".into(),
            }],
            dns: DnsConfig {
                listen: Some("127.0.0.1:53".into()),
                default: DnsUpstream {
                    server: Some("114.114.114.114".into()),
                    via: Some("DIRECT".into()),
                    use_system: false,
                },
            },
        }
    }

    #[test]
    fn proxy_domain_uses_tunnel_upstream() {
        let cfg = sample_cfg();
        let engine = RuleEngine::from_config(&cfg).unwrap();
        let route = resolve_dns_route(&cfg, &engine, "www.google.com");
        assert!(!route.reject);
        assert!(route.via_tunnel);
        assert_eq!(route.outbound, "PROXY");
        assert_eq!(route.server, "8.8.8.8:53");
    }

    #[test]
    fn direct_domain_uses_direct_upstream_not_tunnel() {
        let cfg = sample_cfg();
        let engine = RuleEngine::from_config(&cfg).unwrap();
        let route = resolve_dns_route(&cfg, &engine, "www.baidu.com");
        assert!(!route.reject);
        assert!(!route.via_tunnel);
        assert_eq!(route.outbound, "DIRECT");
        assert_eq!(route.server, "114.114.114.114:53");
    }

    fn cn_split_cfg() -> Config {
        Config {
            sync_cloud: true,
            mode: Mode::Rule,
            default_outbound: Some("TUNNEL".into()),
            outbounds: vec![
                Outbound {
                    name: "DIRECT".into(),
                    kind: OutboundKind::Direct,
                    interface: None,
                    dns_server: Some("114.114.114.114".into()),
                    use_system_dns: false,
                },
                Outbound {
                    name: "TUNNEL".into(),
                    kind: OutboundKind::Tunnel,
                    interface: None,
                    dns_server: Some("8.8.8.8".into()),
                    use_system_dns: false,
                },
            ],
            rules: vec![RuleSpec::GeoIp {
                geoip: "CN".into(),
                outbound: "DIRECT".into(),
            }],
            dns: DnsConfig {
                listen: Some("127.0.0.1:53".into()),
                default: DnsUpstream {
                    server: Some("114.114.114.114".into()),
                    via: Some("DIRECT".into()),
                    use_system: false,
                },
            },
        }
    }

    #[test]
    fn geoip_cn_direct_sends_baidu_dns_direct() {
        let cfg = cn_split_cfg();
        let engine = RuleEngine::from_config(&cfg).unwrap();
        let route = resolve_dns_route(&cfg, &engine, "www.baidu.com");
        assert!(!route.via_tunnel);
        assert_eq!(route.outbound, "DIRECT");
        assert_eq!(route.server, "114.114.114.114:53");
    }

    #[test]
    fn geoip_cn_direct_keeps_google_on_tunnel_dns() {
        let cfg = cn_split_cfg();
        let engine = RuleEngine::from_config(&cfg).unwrap();
        let route = resolve_dns_route(&cfg, &engine, "www.google.com");
        assert!(route.via_tunnel);
        assert_eq!(route.outbound, "TUNNEL");
        assert_eq!(route.server, "8.8.8.8:53");
    }

    #[test]
    fn likely_cn_matches_suffix_and_dot_cn() {
        assert!(likely_cn_domain("www.baidu.com"));
        assert!(likely_cn_domain("p210-contacts.icloud.com.cn"));
        assert!(!likely_cn_domain("www.google.com"));
        assert!(!likely_cn_domain("baidu.com.evil.test"));
    }

    #[test]
    fn likely_cn_matches_baidu_tencent_cdns() {
        assert!(likely_cn_domain("psstatic.cdn.bcebos.com"));
        assert!(likely_cn_domain("himg.bdimg.com"));
        assert!(likely_cn_domain("qifu-public.bj.bcebos.com"));
        assert!(likely_cn_domain("report.tencentmusic.com"));
        assert!(!likely_cn_domain("fonts.gstatic.com"));
    }

    #[test]
    fn likely_cn_matches_dingtalk_alibaba_aliases() {
        assert!(likely_cn_domain("aflow.dingtalk.com"));
        assert!(likely_cn_domain(
            "na-v6-cname.dingtalk.com.gds.alibabadns.com"
        ));
        assert!(likely_cn_domain("h-adashx-hk.ut.hzshudian.com"));
        assert!(likely_cn_domain("emogine.insights.1688.com"));
        assert!(likely_cn_domain("log.mmstat.com"));
        assert!(!likely_cn_domain("alibabadns.com.evil.test"));
    }

    #[test]
    fn geoip_cn_direct_sends_bcebos_dns_direct() {
        let cfg = cn_split_cfg();
        let engine = RuleEngine::from_config(&cfg).unwrap();
        let route = resolve_dns_route(&cfg, &engine, "psstatic.cdn.bcebos.com");
        assert!(!route.via_tunnel);
        assert_eq!(route.outbound, "DIRECT");
        assert_eq!(route.server, "114.114.114.114:53");
    }

    #[test]
    fn missing_outbound_dns_falls_back_to_dns_default() {
        let mut cfg = sample_cfg();
        cfg.outbounds[1].dns_server = None; // PROXY has no dns_server
        cfg.dns.default.server = Some("1.1.1.1".into());
        let engine = RuleEngine::from_config(&cfg).unwrap();
        let route = resolve_dns_route(&cfg, &engine, "www.google.com");
        assert!(route.via_tunnel);
        assert_eq!(route.server, "1.1.1.1:53");
    }

    #[test]
    fn use_system_dns_prefers_dhcp_over_outbound_server() {
        let mut cfg = sample_cfg();
        cfg.outbounds[0].use_system_dns = true;
        let engine = RuleEngine::from_config(&cfg).unwrap();
        let route = resolve_dns_route_with(&cfg, &engine, "www.baidu.com", Some("192.168.0.101"));
        assert!(!route.via_tunnel);
        assert_eq!(route.server, "192.168.0.101:53");
    }

    #[test]
    fn direct_without_dns_server_defaults_to_dhcp() {
        let mut cfg = sample_cfg();
        cfg.outbounds[0].dns_server = None;
        cfg.outbounds[0].use_system_dns = false;
        cfg.dns.default.server = Some("114.114.114.114".into());
        let engine = RuleEngine::from_config(&cfg).unwrap();
        let route = resolve_dns_route_with(&cfg, &engine, "www.baidu.com", Some("192.168.12.1"));
        assert!(!route.via_tunnel);
        assert_eq!(route.server, "192.168.12.1:53");
    }

    #[test]
    fn use_system_dns_falls_back_to_outbound_when_dhcp_missing() {
        let mut cfg = sample_cfg();
        cfg.outbounds[0].use_system_dns = true;
        let engine = RuleEngine::from_config(&cfg).unwrap();
        let route = resolve_dns_route_with(&cfg, &engine, "www.baidu.com", None);
        assert_eq!(route.server, "114.114.114.114:53");
    }

    #[test]
    fn pinned_direct_dns_server_wins_when_not_use_system() {
        let cfg = sample_cfg();
        let engine = RuleEngine::from_config(&cfg).unwrap();
        let route = resolve_dns_route_with(&cfg, &engine, "www.baidu.com", Some("192.168.0.101"));
        assert_eq!(route.server, "114.114.114.114:53");
    }
}
