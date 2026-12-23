//! In-memory recent DNS hits for the toolbox (not the 60s resolve cache).
//!
//! 100 unique names is a few KB and a linear scan — cheaper than one extra
//! UDP query. Domain-suffix *rules* are a different budget: matching is still
//! cheap at 100, but the table becomes hard to curate.

use std::net::Ipv4Addr;
use std::time::{SystemTime, UNIX_EPOCH};

use dodo_core::Config;
use dodo_core::rule::RuleSpec;

/// Unique names kept in the hit table (auto-evict oldest).
pub const HIT_CAP: usize = 100;
/// Start reminding the user to prune suffix rules.
pub const DOMAIN_RULE_SOFT: u32 = 80;
/// Suggested ceiling for suffix rules added from the log.
pub const DOMAIN_RULE_MAX: u32 = 100;

#[derive(Debug, Clone)]
pub struct DnsHit {
    pub rule_source: Option<String>,
    pub matched_rule: Option<String>,
    pub name: String,
    pub suffix: String,
    pub ip: Ipv4Addr,
    pub country: Option<String>,
    pub outbound: String,
    pub via_tunnel: bool,
    pub upstream: String,
    pub via: String,
    pub hits: u32,
    pub last_unix: u64,
}

#[derive(Debug, Default)]
pub struct DnsLog {
    entries: Vec<DnsHit>,
}

impl DnsLog {
    pub fn record(
        &mut self,
        name: &str,
        ip: Ipv4Addr,
        country: Option<String>,
        outbound: &str,
        via_tunnel: bool,
        upstream: &str,
        via: &str,
    ) -> &mut DnsHit {
        let now = unix_now();
        if let Some(index) = self.entries.iter().position(|e| e.name == name) {
            let e = &mut self.entries[index];
            e.ip = ip;
            e.country = country;
            e.outbound = outbound.to_string();
            e.via_tunnel = via_tunnel;
            e.upstream = upstream.to_string();
            e.via = via.to_string();
            e.hits = e.hits.saturating_add(1);
            e.last_unix = now;
            return e;
        }
        if self.entries.len() >= HIT_CAP {
            if let Some(i) = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.last_unix)
                .map(|(i, _)| i)
            {
                self.entries.swap_remove(i);
            }
        }
        self.entries.push(DnsHit {
            rule_source: None,
            matched_rule: None,
            name: name.to_string(),
            suffix: suggested_suffix(name),
            ip,
            country,
            outbound: outbound.to_string(),
            via_tunnel,
            upstream: upstream.to_string(),
            via: via.to_string(),
            hits: 1,
            last_unix: now,
        });
        self.entries.last_mut().unwrap()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Newest / hottest first.
    pub fn snapshot(&self) -> Vec<DnsHit> {
        let mut v = self.entries.clone();
        v.sort_by(|a, b| {
            b.hits
                .cmp(&a.hits)
                .then_with(|| b.last_unix.cmp(&a.last_unix))
        });
        v
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Suffix to pin: `api2.cursor.sh` → `cursor.sh`, `a.b.com.cn` → `b.com.cn`.
pub fn suggested_suffix(name: &str) -> String {
    let d = name.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = d.split('.').filter(|s| !s.is_empty()).collect();
    const MULTI: &[&str] = &[
        "com.cn", "net.cn", "org.cn", "gov.cn", "com.hk", "com.tw", "co.uk", "com.au",
    ];
    if labels.len() >= 3 {
        let tail2 = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
        if MULTI.iter().any(|s| *s == tail2) {
            return format!(
                "{}.{}.{}",
                labels[labels.len() - 3],
                labels[labels.len() - 2],
                labels[labels.len() - 1]
            );
        }
    }
    if labels.len() >= 2 {
        return format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    }
    d
}

pub fn count_domain_rules(cfg: &Config) -> u32 {
    cfg.rules
        .iter()
        .filter(|r| matches!(r, RuleSpec::Domain { .. }))
        .count() as u32
}

/// First domain-suffix rule that covers `name`.
pub fn covering_pin(cfg: &Config, name: &str) -> Option<(String, String)> {
    let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
    for r in &cfg.rules {
        if let RuleSpec::Domain { domain, outbound } = r {
            let suf = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            if n == suf || n.ends_with(&format!(".{suf}")) {
                return Some((suf, outbound.clone()));
            }
        }
    }
    None
}

pub fn normalize_pin_suffix(raw: &str) -> anyhow::Result<String> {
    let s = suggested_suffix(raw);
    if s.is_empty() {
        anyhow::bail!("empty suffix");
    }
    if s.parse::<std::net::Ipv4Addr>().is_ok() {
        anyhow::bail!("suffix must be a domain, not an IP");
    }
    if !s.contains('.') && s != "localhost" {
        anyhow::bail!("suffix needs a registrable domain");
    }
    Ok(s)
}

pub fn normalize_pin_outbound(raw: &str) -> anyhow::Result<String> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "DIRECT" => Ok("DIRECT".into()),
        "TUNNEL" | "PROXY" | "VPN" => Ok("TUNNEL".into()),
        other => anyhow::bail!("outbound must be DIRECT or TUNNEL, got {other}"),
    }
}

/// Insert or move a domain-suffix rule to the front (first match).
pub fn pin_domain_rule(cfg: &mut Config, suffix: &str, outbound: &str) {
    cfg.rules.retain(|r| match r {
        RuleSpec::Domain { domain, .. } => !domain.eq_ignore_ascii_case(suffix),
        _ => true,
    });
    cfg.rules.insert(
        0,
        RuleSpec::Domain {
            domain: suffix.to_string(),
            outbound: outbound.to_string(),
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use dodo_core::{Mode, Outbound, OutboundKind};

    #[test]
    fn suffix_strips_subdomain() {
        assert_eq!(suggested_suffix("api2.cursor.sh"), "cursor.sh");
        assert_eq!(suggested_suffix("www.baidu.com"), "baidu.com");
        assert_eq!(suggested_suffix("a.b.com.cn"), "b.com.cn");
        assert_eq!(suggested_suffix("baidu.com"), "baidu.com");
    }

    #[test]
    fn log_evicts_oldest_at_cap() {
        let mut log = DnsLog::default();
        for i in 0..HIT_CAP {
            log.record(
                &format!("n{i}.example.com"),
                Ipv4Addr::new(1, 2, 3, 4),
                None,
                "TUNNEL",
                true,
                "8.8.8.8:53",
                "capture:8.8.8.8:53",
            );
        }
        assert_eq!(log.entries.len(), HIT_CAP);
        log.record(
            "fresh.example.com",
            Ipv4Addr::new(9, 9, 9, 9),
            Some("US".into()),
            "TUNNEL",
            true,
            "8.8.8.8:53",
            "capture:8.8.8.8:53",
        );
        assert_eq!(log.entries.len(), HIT_CAP);
        assert!(log.entries.iter().any(|e| e.name == "fresh.example.com"));
        assert!(!log.entries.iter().any(|e| e.name == "n0.example.com"));
    }

    #[test]
    fn log_increments_hits() {
        let mut log = DnsLog::default();
        log.record(
            "www.baidu.com",
            Ipv4Addr::new(1, 1, 1, 1),
            Some("CN".into()),
            "DIRECT",
            false,
            "192.168.0.101:53",
            "direct:192.168.0.101:53",
        );
        log.record(
            "www.baidu.com",
            Ipv4Addr::new(1, 1, 1, 2),
            Some("CN".into()),
            "DIRECT",
            false,
            "192.168.0.101:53",
            "direct:192.168.0.101:53",
        );
        assert_eq!(log.entries.len(), 1);
        assert_eq!(log.entries[0].hits, 2);
        assert_eq!(log.entries[0].ip, Ipv4Addr::new(1, 1, 1, 2));
    }

    #[test]
    fn pin_moves_existing_to_front() {
        let mut cfg = Config {
            sync_cloud: true,
            mode: Mode::Rule,
            default_outbound: Some("TUNNEL".into()),
            outbounds: vec![
                Outbound {
                    name: "DIRECT".into(),
                    kind: OutboundKind::Direct,
                    interface: None,
                    dns_server: None,
                    use_system_dns: true,
                },
                Outbound {
                    name: "TUNNEL".into(),
                    kind: OutboundKind::Tunnel,
                    interface: None,
                    dns_server: Some("8.8.8.8".into()),
                    use_system_dns: false,
                },
            ],
            rules: vec![
                RuleSpec::IpCidr {
                    cidr: "10.0.0.0/8".into(),
                    outbound: "DIRECT".into(),
                },
                RuleSpec::Domain {
                    domain: "cursor.sh".into(),
                    outbound: "DIRECT".into(),
                },
            ],
            dns: Default::default(),
        };
        pin_domain_rule(&mut cfg, "cursor.sh", "TUNNEL");
        assert_eq!(count_domain_rules(&cfg), 1);
        match &cfg.rules[0] {
            RuleSpec::Domain { domain, outbound } => {
                assert_eq!(domain, "cursor.sh");
                assert_eq!(outbound, "TUNNEL");
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(&cfg.rules[1], RuleSpec::IpCidr { .. }));
        let yaml = serde_yaml::to_string(&cfg).unwrap();
        let parsed = dodo_core::parse_config_yaml(&yaml).unwrap();
        assert_eq!(count_domain_rules(&parsed), 1);
        assert_eq!(
            covering_pin(&parsed, "api2.cursor.sh"),
            Some(("cursor.sh".into(), "TUNNEL".into()))
        );
    }
}
