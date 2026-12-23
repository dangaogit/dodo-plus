mod regex_index;

use std::net::IpAddr;

use ipnet::IpNet;
use regex_index::RegexIndex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{CloudDomainRule, CloudRuleKind, Config, Mode, RuleSource};

const MAX_DOMAIN_REGEX_RULES: usize = 4096;
const MAX_REGEX_SIZE_LIMIT: usize = 256 * 1024;

#[derive(Clone, Default)]
struct DomainNode {
    children: std::collections::HashMap<String, usize>,
    suffix: Option<usize>,
    exact: Option<usize>,
}

#[derive(Clone)]
struct DomainRule {
    kind: CloudRuleKind,
    payload: String,
    outbound: String,
}

#[derive(Clone, Default)]
struct DomainIndex {
    nodes: Vec<DomainNode>,
    keywords: Vec<usize>,
    rules: Vec<DomainRule>,
}

impl DomainIndex {
    fn insert(&mut self, kind: CloudRuleKind, payload: &str, outbound: &str) {
        let i = self.rules.len();
        self.rules.push(DomainRule {
            kind,
            payload: payload.trim_end_matches('.').to_ascii_lowercase(),
            outbound: outbound.into(),
        });
        if kind == CloudRuleKind::DomainKeyword {
            self.keywords.push(i);
            return;
        }
        if self.nodes.is_empty() {
            self.nodes.push(DomainNode::default());
        }
        let mut node = 0;
        for label in self.rules[i].payload.rsplit('.') {
            node = if let Some(child) = self.nodes[node].children.get(label) {
                *child
            } else {
                let child = self.nodes.len();
                self.nodes.push(DomainNode::default());
                self.nodes[node].children.insert(label.into(), child);
                child
            };
        }
        if kind == CloudRuleKind::Domain {
            self.nodes[node].exact.get_or_insert(i);
        } else {
            self.nodes[node].suffix.get_or_insert(i);
        }
    }

    fn find(&self, domain: &str) -> Option<&DomainRule> {
        let mut first = self.rules.len();
        if !self.nodes.is_empty() {
            let mut node = 0;
            let mut labels = domain.rsplit('.').peekable();
            while let Some(label) = labels.next() {
                let Some(&child) = self.nodes[node].children.get(label) else {
                    break;
                };
                node = child;
                if let Some(i) = self.nodes[node].suffix {
                    first = first.min(i);
                }
                if labels.peek().is_none()
                    && let Some(i) = self.nodes[node].exact
                {
                    first = first.min(i);
                }
            }
        }
        // A keyword can only win if it precedes the first matching host rule.
        for &i in &self.keywords {
            if i >= first {
                break;
            }
            if domain.contains(&self.rules[i].payload) {
                return Some(&self.rules[i]);
            }
        }
        self.rules.get(first)
    }
}

#[derive(Clone, Default)]
struct CidrIndex {
    v4: Vec<std::collections::HashMap<u32, usize>>,
    v6: Vec<std::collections::HashMap<u128, usize>>,
}

impl CidrIndex {
    fn new(cidrs: &[(IpNet, String)]) -> Self {
        let mut index = Self {
            v4: (0..33).map(|_| Default::default()).collect(),
            v6: (0..129).map(|_| Default::default()).collect(),
        };
        for (i, (net, _)) in cidrs.iter().enumerate() {
            match net {
                IpNet::V4(n) => {
                    index.v4[n.prefix_len() as usize]
                        .entry(u32::from(n.network()))
                        .or_insert(i);
                }
                IpNet::V6(n) => {
                    index.v6[n.prefix_len() as usize]
                        .entry(u128::from(n.network()))
                        .or_insert(i);
                }
            }
        }
        index
    }

    fn find(&self, ip: IpAddr) -> Option<usize> {
        if self.v4.is_empty() {
            return None;
        }
        match ip {
            IpAddr::V4(ip) => self
                .v4
                .iter()
                .enumerate()
                .filter_map(|(prefix, bucket)| {
                    let mask = u32::MAX.checked_shl(32 - prefix as u32).unwrap_or(0);
                    bucket.get(&(u32::from(ip) & mask)).copied()
                })
                .min(),
            IpAddr::V6(ip) => self
                .v6
                .iter()
                .enumerate()
                .filter_map(|(prefix, bucket)| {
                    let mask = u128::MAX.checked_shl(128 - prefix as u32).unwrap_or(0);
                    bucket.get(&(u128::from(ip) & mask)).copied()
                })
                .min(),
        }
    }
}

#[derive(Clone)]
struct RuleIndex {
    cidrs: CidrIndex,
    cloud_cidrs: CidrIndex,
    countries: std::collections::HashMap<String, usize>,
    cn_direct: bool,
}

impl RuleIndex {
    fn new(
        cidrs: &[(IpNet, String)],
        cloud_cidrs: &[(IpNet, String)],
        countries: &[(String, String)],
    ) -> Self {
        let mut index = Self {
            cidrs: CidrIndex::new(cidrs),
            cloud_cidrs: if cloud_cidrs.is_empty() {
                CidrIndex::default()
            } else {
                CidrIndex::new(cloud_cidrs)
            },
            countries: Default::default(),
            cn_direct: false,
        };
        for (i, (code, outbound)) in countries.iter().enumerate() {
            index.countries.entry(code.clone()).or_insert(i);
            index.cn_direct |= code == "CN" && outbound.eq_ignore_ascii_case("DIRECT");
        }
        index
    }
    fn cidr(&self, ip: IpAddr) -> Option<usize> {
        self.cidrs.find(ip)
    }
    fn cloud_cidr(&self, ip: IpAddr) -> Option<usize> {
        self.cloud_cidrs.find(ip)
    }
}

#[derive(Debug, Error)]
pub enum RuleError {
    #[error("invalid cidr: {0}")]
    InvalidCidr(String),
    #[error("invalid domain-regex: {0}")]
    InvalidDomainRegex(String),
    #[error("unknown outbound: {0}")]
    UnknownOutbound(String),
}

/// Serialized rule forms (YAML/JSON config).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RuleSpec {
    IpCidr {
        #[serde(rename = "ip-cidr", alias = "cidr")]
        cidr: String,
        outbound: String,
    },
    Domain {
        domain: String,
        outbound: String,
    },
    DomainExact {
        #[serde(rename = "domain-exact")]
        domain: String,
        outbound: String,
    },
    DomainRegex {
        #[serde(rename = "domain-regex")]
        pattern: String,
        outbound: String,
    },
    GeoIp {
        geoip: String,
        outbound: String,
    },
}

#[derive(Debug, Clone)]
pub struct MatchInput<'a> {
    pub ip: Option<IpAddr>,
    pub domain: Option<&'a str>,
    /// ISO country code when GeoIP is enabled; stub may be None.
    pub country: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleOutcome {
    pub outbound: String,
}

/// First-match explanation for the toolbox path trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatchExplain {
    pub source: RuleSource,
    pub outbound: String,
    /// Matching rule directive or mode fallback.
    pub kind: String,
    pub rule: Option<String>,
}

/// Borrow the winning rule on the hot path. Format it only for diagnostics.
enum Hit<'a> {
    Domain(&'a DomainRule, RuleSource),
    Regex(&'a str, &'a str),
    Cidr(&'a IpNet, &'a str, RuleSource),
    GeoIp(&'a str, &'a str),
}

impl<'a> Hit<'a> {
    fn outbound(&self) -> &'a str {
        match self {
            Self::Domain(rule, _) => &rule.outbound,
            Self::Cidr(_, ob, _) => ob,
            Self::Regex(_, ob) | Self::GeoIp(_, ob) => ob,
        }
    }

    fn explain(self) -> RuleMatchExplain {
        let (source, kind, rule) = match self {
            Self::Domain(rule, source) => {
                let kind = match rule.kind {
                    CloudRuleKind::Domain => "domain-exact",
                    CloudRuleKind::DomainSuffix => "domain",
                    CloudRuleKind::DomainKeyword => "domain-keyword",
                    CloudRuleKind::IpCidr => "ip-cidr",
                };
                let text = if source == RuleSource::Cloud {
                    format!("{},{}", rule.kind.as_tag(), rule.payload)
                } else {
                    format!("{kind}: {}", rule.payload)
                };
                (source, kind, text)
            }
            Self::Regex(pattern, _) => (
                RuleSource::Custom,
                "domain-regex",
                format!("domain-regex: {pattern}"),
            ),
            Self::Cidr(net, _, source) => {
                let text = if source == RuleSource::Cloud {
                    format!("IP-CIDR,{net}")
                } else {
                    format!("ip-cidr: {net}")
                };
                (source, "ip-cidr", text)
            }
            Self::GeoIp(code, _) => (RuleSource::Custom, "geoip", format!("geoip: {code}")),
        };
        RuleMatchExplain {
            source,
            kind: kind.into(),
            rule: Some(rule),
            outbound: self.outbound().into(),
        }
    }
}

/// Local domains and CIDRs → cloud domains and CIDRs → local GeoIP → mode fallback.
#[derive(Clone)]
pub struct RuleEngine {
    index: RuleIndex,
    mode: Mode,
    default_outbound: String,
    cidrs: Vec<(IpNet, String)>,
    cloud_cidrs: Vec<(IpNet, String)>,
    domains: DomainIndex,
    cloud: DomainIndex,
    domain_regexes: Vec<(String, String)>,
    regex_index: Option<std::sync::Arc<RegexIndex>>,
    geoip: Vec<(String, String)>,
}

impl RuleEngine {
    pub fn has_domain_rules(&self) -> bool {
        !self.domains.rules.is_empty()
            || !self.domain_regexes.is_empty()
            || !self.cloud.rules.is_empty()
    }
    pub fn from_config(cfg: &Config) -> Result<Self, RuleError> {
        Self::from_config_with_cloud(cfg, &[])
    }

    pub fn from_config_with_cloud(
        cfg: &Config,
        cloud_rules: &[CloudDomainRule],
    ) -> Result<Self, RuleError> {
        let default_outbound = cfg
            .default_outbound
            .clone()
            .unwrap_or_else(|| "DIRECT".into());

        let known: std::collections::HashSet<&str> =
            cfg.outbounds.iter().map(|o| o.name.as_str()).collect();
        let check_ob = |name: &str| -> Result<(), RuleError> {
            if known.is_empty() {
                return Ok(());
            }
            if known.contains(name) {
                return Ok(());
            }
            Err(RuleError::UnknownOutbound(name.to_string()))
        };
        if !known.is_empty() {
            check_ob(&default_outbound)?;
        }

        let mut cidrs = Vec::new();
        let mut domains = DomainIndex::default();
        let mut domain_regexes = Vec::new();
        let mut geoip = Vec::new();

        for r in &cfg.rules {
            match r {
                RuleSpec::IpCidr { cidr, outbound } => {
                    check_ob(outbound)?;
                    let net: IpNet = cidr
                        .parse()
                        .map_err(|_| RuleError::InvalidCidr(cidr.clone()))?;
                    cidrs.push((net, outbound.clone()));
                }
                RuleSpec::Domain { domain, outbound } => {
                    check_ob(outbound)?;
                    domains.insert(CloudRuleKind::DomainSuffix, domain, outbound);
                }
                RuleSpec::DomainExact { domain, outbound } => {
                    check_ob(outbound)?;
                    domains.insert(CloudRuleKind::Domain, domain, outbound);
                }
                RuleSpec::DomainRegex { pattern, outbound } => {
                    check_ob(outbound)?;
                    if domain_regexes.len() >= MAX_DOMAIN_REGEX_RULES {
                        return Err(RuleError::InvalidDomainRegex(format!(
                            "too many domain-regex rules (max {MAX_DOMAIN_REGEX_RULES})"
                        )));
                    }
                    domain_regexes.push((pattern.clone(), outbound.clone()));
                }
                RuleSpec::GeoIp {
                    geoip: code,
                    outbound,
                } => {
                    check_ob(outbound)?;
                    geoip.push((code.to_ascii_uppercase(), outbound.clone()));
                }
            }
        }

        let mut cloud = DomainIndex::default();
        let mut cloud_cidrs = Vec::new();
        if cfg.sync_cloud {
            for rule in cloud_rules {
                match rule.kind {
                    CloudRuleKind::IpCidr => {
                        let net: IpNet = rule
                            .payload
                            .parse()
                            .map_err(|_| RuleError::InvalidCidr(rule.payload.clone()))?;
                        cloud_cidrs.push((net.trunc(), rule.engine_outbound().into()));
                    }
                    CloudRuleKind::Domain
                    | CloudRuleKind::DomainSuffix
                    | CloudRuleKind::DomainKeyword => {
                        cloud.insert(rule.kind, &rule.payload, rule.engine_outbound());
                    }
                }
            }
        }
        Ok(Self {
            cloud,
            regex_index: (!domain_regexes.is_empty())
                .then(|| RegexIndex::build(&domain_regexes).map(std::sync::Arc::new))
                .transpose()?,
            index: RuleIndex::new(&cidrs, &cloud_cidrs, &geoip),
            mode: cfg.mode,
            default_outbound,
            cidrs,
            cloud_cidrs,
            domains,
            domain_regexes,
            geoip,
        })
    }

    pub fn set_mode(&mut self, mode: Mode) {
        self.mode = mode;
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn default_outbound(&self) -> &str {
        &self.default_outbound
    }

    /// True when a GeoIP rule sends `code` to `outbound` (e.g. CN → DIRECT).
    pub fn has_geoip_outbound(&self, code: &str, outbound: &str) -> bool {
        if code.eq_ignore_ascii_case("CN") && outbound.eq_ignore_ascii_case("DIRECT") {
            return self.index.cn_direct;
        }
        let code = code.to_ascii_uppercase();
        self.geoip
            .iter()
            .any(|(c, o)| *c == code && o.eq_ignore_ascii_case(outbound))
    }

    pub fn match_route(&self, input: &MatchInput<'_>) -> RuleOutcome {
        RuleOutcome {
            outbound: self.route_fast(input).into(),
        }
    }

    pub fn has_geoip_rules(&self) -> bool {
        !self.geoip.is_empty()
    }

    /// Borrow the winning outbound; explicit class and insertion order match explain.
    pub fn route_fast(&self, input: &MatchInput<'_>) -> &str {
        self.match_fast(input).unwrap_or_else(|| self.fallback())
    }
    pub fn fallback(&self) -> &str {
        match self.mode {
            Mode::Off => "DIRECT",
            Mode::Global => "TUNNEL",
            Mode::Rule => &self.default_outbound,
        }
    }
    pub fn match_fast(&self, input: &MatchInput<'_>) -> Option<&str> {
        self.match_explicit(input).map(|hit| hit.outbound())
    }

    fn match_explicit(&self, input: &MatchInput<'_>) -> Option<Hit<'_>> {
        if self.mode == Mode::Off {
            return None;
        }
        let mut stack = [0u8; 253];
        let owned;
        let mut host = None;
        if let Some(domain) = input.domain {
            let domain = domain.trim_end_matches('.');
            // DNS names fit this stack buffer. Retain the legacy behavior for
            // arbitrary longer diagnostic strings through a rare owned fallback.
            let lower = if domain.len() <= stack.len() {
                stack[..domain.len()].copy_from_slice(domain.as_bytes());
                stack[..domain.len()].make_ascii_lowercase();
                std::str::from_utf8(&stack[..domain.len()]).expect("ASCII case preserves UTF-8")
            } else {
                owned = domain.to_ascii_lowercase();
                &owned
            };
            host = Some(lower);
            if let Some(rule) = self.domains.find(lower) {
                return Some(Hit::Domain(rule, RuleSource::Custom));
            }
            if let Some(i) = self
                .regex_index
                .as_ref()
                .and_then(|index| index.find(lower))
            {
                let (pattern, ob) = &self.domain_regexes[i];
                return Some(Hit::Regex(pattern, ob));
            }
        }
        if let Some(i) = input.ip.and_then(|ip| self.index.cidr(ip)) {
            let (net, ob) = &self.cidrs[i];
            return Some(Hit::Cidr(net, ob, RuleSource::Custom));
        }
        if let Some(rule) = host.and_then(|domain| self.cloud.find(domain)) {
            return Some(Hit::Domain(rule, RuleSource::Cloud));
        }
        if let Some(i) = input.ip.and_then(|ip| self.index.cloud_cidr(ip)) {
            let (net, ob) = &self.cloud_cidrs[i];
            return Some(Hit::Cidr(net, ob, RuleSource::Cloud));
        }
        self.country_hit(input.country?)
    }

    pub fn match_country(&self, country: &str) -> Option<&str> {
        self.country_hit(country).map(|hit| hit.outbound())
    }

    fn country_hit(&self, country: &str) -> Option<Hit<'_>> {
        let (code, ob) = if country.len() == 2 {
            let mut bytes = [0u8; 2];
            bytes.copy_from_slice(country.as_bytes());
            bytes.make_ascii_uppercase();
            let code = std::str::from_utf8(&bytes).expect("ASCII case preserves UTF-8");
            &self.geoip[*self.index.countries.get(code)?]
        } else {
            self.geoip
                .iter()
                .find(|(code, _)| code.eq_ignore_ascii_case(country))?
        };
        Some(Hit::GeoIp(code, ob))
    }

    pub fn match_route_explain(&self, input: &MatchInput<'_>) -> RuleMatchExplain {
        if let Some(hit) = self.match_explicit(input) {
            return hit.explain();
        }
        let (kind, rule) = match self.mode {
            Mode::Off => ("off", "mode: off".into()),
            Mode::Global => ("global", "mode: global".into()),
            Mode::Rule => (
                "default",
                format!("default_outbound: {}", self.default_outbound),
            ),
        };
        RuleMatchExplain {
            source: RuleSource::Default,
            outbound: self.fallback().into(),
            kind: kind.into(),
            rule: Some(rule),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, Mode, Outbound, OutboundKind};

    fn engine() -> RuleEngine {
        let cfg = Config {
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
                    name: "TUNNEL".into(),
                    kind: OutboundKind::Tunnel,
                    interface: None,
                    dns_server: None,
                    use_system_dns: false,
                },
                Outbound {
                    name: "REJECT".into(),
                    kind: OutboundKind::Reject,
                    interface: None,
                    dns_server: None,
                    use_system_dns: false,
                },
            ],
            rules: vec![
                RuleSpec::IpCidr {
                    cidr: "10.0.0.0/8".into(),
                    outbound: "DIRECT".into(),
                },
                RuleSpec::Domain {
                    domain: "example.com".into(),
                    outbound: "TUNNEL".into(),
                },
                RuleSpec::DomainRegex {
                    pattern: r"^ads\..+\.bad$".into(),
                    outbound: "REJECT".into(),
                },
                RuleSpec::GeoIp {
                    geoip: "CN".into(),
                    outbound: "DIRECT".into(),
                },
            ],
            dns: Default::default(),
        };
        RuleEngine::from_config(&cfg).unwrap()
    }

    #[test]
    fn cidr_match() {
        let e = engine();
        let out = e.match_route(&MatchInput {
            ip: Some("10.1.2.3".parse().unwrap()),
            domain: None,
            country: None,
        });
        assert_eq!(out.outbound, "DIRECT");
    }

    #[test]
    fn domain_suffix_match() {
        let e = engine();
        let out = e.match_route(&MatchInput {
            ip: None,
            domain: Some("www.example.com"),
            country: None,
        });
        assert_eq!(out.outbound, "TUNNEL");
    }

    #[test]
    fn domain_beats_cidr_when_both_present() {
        let mut cfg = Config::example();
        cfg.rules = vec![
            RuleSpec::IpCidr {
                cidr: "93.184.216.0/24".into(),
                outbound: "DIRECT".into(),
            },
            RuleSpec::Domain {
                domain: "example.com".into(),
                outbound: "TUNNEL".into(),
            },
        ];
        let e = RuleEngine::from_config(&cfg).unwrap();
        let out = e.match_route(&MatchInput {
            ip: Some("93.184.216.1".parse().unwrap()),
            domain: Some("www.example.com"),
            country: None,
        });
        assert_eq!(out.outbound, "TUNNEL");
    }

    #[test]
    fn domain_regex_reject() {
        let e = engine();
        let out = e.match_route(&MatchInput {
            ip: None,
            domain: Some("ads.foo.bad"),
            country: None,
        });
        assert_eq!(out.outbound, "REJECT");
    }

    #[test]
    fn invalid_domain_regex_errors() {
        let mut cfg = Config::example();
        cfg.rules = vec![RuleSpec::DomainRegex {
            pattern: "(unclosed".into(),
            outbound: "REJECT".into(),
        }];
        assert!(matches!(
            RuleEngine::from_config(&cfg),
            Err(RuleError::InvalidDomainRegex(_))
        ));
    }

    #[test]
    fn multiple_domain_regex_first_match() {
        let yaml = r#"
mode: rule
default_outbound: DIRECT
outbounds:
  - name: DIRECT
    type: direct
  - name: TUNNEL
    type: tunnel
  - name: REJECT
    type: reject
rules:
  - domain-regex: "^ads\\..+"
    outbound: REJECT
  - domain-regex: "^cdn\\..+"
    outbound: TUNNEL
"#;
        let cfg = crate::config::Config::from_yaml_str(yaml).unwrap();
        let e = RuleEngine::from_config(&cfg).unwrap();
        assert_eq!(
            e.match_route(&MatchInput {
                ip: None,
                domain: Some("ads.x"),
                country: None
            })
            .outbound,
            "REJECT"
        );
        assert_eq!(
            e.match_route(&MatchInput {
                ip: None,
                domain: Some("cdn.y"),
                country: None
            })
            .outbound,
            "TUNNEL"
        );
        assert_eq!(
            e.match_route(&MatchInput {
                ip: None,
                domain: Some("other"),
                country: None
            })
            .outbound,
            "DIRECT"
        );
    }

    #[test]
    fn geoip_country_match() {
        let e = engine();
        let out = e.match_route(&MatchInput {
            ip: Some("1.2.3.4".parse().unwrap()),
            domain: None,
            country: Some("cn"),
        });
        assert_eq!(out.outbound, "DIRECT");
        assert!(e.has_geoip_outbound("CN", "DIRECT"));
        assert!(!e.has_geoip_outbound("US", "DIRECT"));
    }

    #[test]
    fn mode_off_forces_direct() {
        let mut e = engine();
        e.set_mode(Mode::Off);
        let out = e.match_route(&MatchInput {
            ip: None,
            domain: Some("www.example.com"),
            country: None,
        });
        assert_eq!(out.outbound, "DIRECT");
    }

    #[test]
    fn mode_global_defaults_to_tunnel() {
        let mut e = engine();
        e.set_mode(Mode::Global);
        let out = e.match_route(&MatchInput {
            ip: Some("8.8.8.8".parse().unwrap()),
            domain: None,
            country: None,
        });
        assert_eq!(out.outbound, "TUNNEL");
    }

    #[test]
    fn mode_global_keeps_explicit_direct() {
        let mut e = engine();
        e.set_mode(Mode::Global);
        let out = e.match_route(&MatchInput {
            ip: Some("10.1.2.3".parse().unwrap()),
            domain: None,
            country: None,
        });
        assert_eq!(out.outbound, "DIRECT");
    }

    #[test]
    fn match_route_explain_names_the_hit() {
        let e = engine();
        let domain = e.match_route_explain(&MatchInput {
            ip: None,
            domain: Some("www.example.com"),
            country: None,
        });
        assert_eq!(domain.kind, "domain");
        assert_eq!(domain.rule.as_deref(), Some("domain: example.com"));
        assert_eq!(domain.outbound, "TUNNEL");

        let cidr = e.match_route_explain(&MatchInput {
            ip: Some("10.1.2.3".parse().unwrap()),
            domain: None,
            country: None,
        });
        assert_eq!(cidr.kind, "ip-cidr");
        assert_eq!(cidr.rule.as_deref(), Some("ip-cidr: 10.0.0.0/8"));

        let geo = e.match_route_explain(&MatchInput {
            ip: Some("1.2.3.4".parse().unwrap()),
            domain: None,
            country: Some("CN"),
        });
        assert_eq!(geo.kind, "geoip");
        assert_eq!(geo.rule.as_deref(), Some("geoip: CN"));

        let def = e.match_route_explain(&MatchInput {
            ip: Some("8.8.8.8".parse().unwrap()),
            domain: None,
            country: None,
        });
        assert_eq!(def.kind, "default");
        assert_eq!(def.outbound, "DIRECT");
    }

    #[test]
    fn domain_regex_size_limit_and_count_cap_enforced() {
        let mut cfg = Config::example();
        cfg.rules = (0..=MAX_DOMAIN_REGEX_RULES)
            .map(|i| RuleSpec::DomainRegex {
                pattern: format!("^d{i}$"),
                outbound: "REJECT".into(),
            })
            .collect();
        assert!(matches!(
            RuleEngine::from_config(&cfg),
            Err(RuleError::InvalidDomainRegex(_))
        ));

        let mut cfg = Config::example();
        cfg.rules = vec![RuleSpec::DomainRegex {
            pattern: "(a{100}){100}".into(),
            outbound: "REJECT".into(),
        }];
        assert!(matches!(
            RuleEngine::from_config(&cfg),
            Err(RuleError::InvalidDomainRegex(_))
        ));
    }
}
