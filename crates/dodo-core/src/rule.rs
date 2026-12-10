use std::net::IpAddr;

use ipnet::IpNet;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::Mode;

const MAX_DOMAIN_REGEX_RULES: usize = 4096;
const MAX_REGEX_SIZE_LIMIT: usize = 256 * 1024;

thread_local! {
    static REGEX_MATCHES: std::cell::RefCell<regex_automata::PatternSet> = std::cell::RefCell::new(regex_automata::PatternSet::new(0));
}

#[derive(Clone, Default)]
struct DomainNode {
    children: std::collections::HashMap<String, usize>,
    first: Option<usize>,
}

#[derive(Clone)]
struct RuleIndex {
    domains: Vec<DomainNode>,
    regexes: Option<regex_automata::meta::Regex>,
    v4: Vec<std::collections::HashMap<u32, usize>>,
    v6: Vec<std::collections::HashMap<u128, usize>>,
    countries: std::collections::HashMap<String, usize>,
    cn_direct: bool,
}

impl RuleIndex {
    fn new(
        domains: &[(String, String)],
        regexes: &[(Regex, String, String)],
        cidrs: &[(IpNet, String)],
        countries: &[(String, String)],
    ) -> Self {
        let mut index = Self {
            domains: vec![DomainNode::default()],
            // Preserve valid legacy configurations if the combined automaton
            // exceeds RegexSet's compilation budget; individual regexes remain.
            regexes: regex_automata::meta::Regex::builder()
                .configure(
                    regex_automata::meta::Regex::config()
                        .match_kind(regex_automata::MatchKind::All),
                )
                .build_many(&regexes.iter().map(|(_, _, p)| p).collect::<Vec<_>>())
                .ok(),
            v4: (0..33).map(|_| Default::default()).collect(),
            v6: (0..129).map(|_| Default::default()).collect(),
            countries: Default::default(),
            cn_direct: false,
        };
        for (i, (domain, _)) in domains.iter().enumerate() {
            let mut node = 0;
            for label in domain.rsplit('.') {
                node = if let Some(child) = index.domains[node].children.get(label) {
                    *child
                } else {
                    let child = index.domains.len();
                    index.domains.push(DomainNode::default());
                    index.domains[node].children.insert(label.into(), child);
                    child
                };
            }
            index.domains[node].first.get_or_insert(i);
        }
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
        for (i, (code, outbound)) in countries.iter().enumerate() {
            index.countries.entry(code.clone()).or_insert(i);
            index.cn_direct |= code == "CN" && outbound.eq_ignore_ascii_case("DIRECT");
        }
        index
    }
    fn domain(&self, domain: &str) -> Option<usize> {
        let (mut node, mut first) = (0, None);
        for label in domain.rsplit('.') {
            let Some(child) = self.domains[node].children.get(label) else {
                break;
            };
            node = *child;
            if let Some(i) = self.domains[node].first {
                first = Some(first.map_or(i, |old: usize| old.min(i)));
            }
        }
        first
    }
    fn cidr(&self, ip: IpAddr) -> Option<usize> {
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
    pub outbound: String,
    /// `off` / `global` / `domain` / `domain-regex` / `ip-cidr` / `geoip` / `default`.
    pub kind: String,
    pub rule: Option<String>,
}

/// First-match: domain suffix → domain-regex → CIDR → geoip equality → default.
#[derive(Clone)]
pub struct RuleEngine {
    index: RuleIndex,
    mode: Mode,
    default_outbound: String,
    cidrs: Vec<(IpNet, String)>,
    domains: Vec<(String, String)>,
    domain_regexes: Vec<(Regex, String, String)>,
    geoip: Vec<(String, String)>,
}

impl RuleEngine {
    pub fn has_domain_rules(&self) -> bool {
        !self.domains.is_empty() || !self.domain_regexes.is_empty()
    }
    pub fn from_config(cfg: &crate::config::Config) -> Result<Self, RuleError> {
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
        let mut domains = Vec::new();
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
                    domains.push((domain.to_ascii_lowercase(), outbound.clone()));
                }
                RuleSpec::DomainRegex { pattern, outbound } => {
                    check_ob(outbound)?;
                    if domain_regexes.len() >= MAX_DOMAIN_REGEX_RULES {
                        return Err(RuleError::InvalidDomainRegex(format!(
                            "too many domain-regex rules (max {MAX_DOMAIN_REGEX_RULES})"
                        )));
                    }
                    let re = RegexBuilder::new(pattern)
                        .size_limit(MAX_REGEX_SIZE_LIMIT)
                        .build()
                        .map_err(|e| RuleError::InvalidDomainRegex(format!("{pattern}: {e}")))?;
                    domain_regexes.push((re, outbound.clone(), pattern.clone()));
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

        Ok(Self {
            index: RuleIndex::new(&domains, &domain_regexes, &cidrs, &geoip),
            mode: cfg.mode,
            default_outbound,
            cidrs,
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
        if self.mode == Mode::Off {
            return "DIRECT";
        }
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
        if let Some(domain) = input.domain {
            // DNS names fit this stack buffer. Retain the legacy behavior for
            // arbitrary longer diagnostic strings through a rare owned fallback.
            let mut stack = [0u8; 253];
            let owned;
            let lower = if domain.len() <= stack.len() {
                stack[..domain.len()].copy_from_slice(domain.as_bytes());
                stack[..domain.len()].make_ascii_lowercase();
                std::str::from_utf8(&stack[..domain.len()]).expect("ASCII case preserves UTF-8")
            } else {
                owned = domain.to_ascii_lowercase();
                &owned
            };
            if let Some(i) = self.index.domain(lower) {
                return Some(&self.domains[i].1);
            }
            let regex = if let Some(set) = &self.index.regexes {
                REGEX_MATCHES.with(|scratch| {
                    let mut matches = scratch.borrow_mut();
                    if matches.capacity() < set.pattern_len() {
                        *matches = regex_automata::PatternSet::new(set.pattern_len());
                    }
                    matches.clear();
                    set.which_overlapping_matches(&regex_automata::Input::new(lower), &mut matches);
                    matches.iter().map(|id| id.as_usize()).min()
                })
            } else {
                self.domain_regexes
                    .iter()
                    .position(|(re, _, _)| re.is_match(lower))
            };
            if let Some(i) = regex {
                return Some(&self.domain_regexes[i].1);
            }
        }
        if let Some(i) = input.ip.and_then(|ip| self.index.cidr(ip)) {
            return Some(&self.cidrs[i].1);
        }
        input
            .country
            .and_then(|country| self.match_country(country))
    }
    pub fn match_country(&self, country: &str) -> Option<&str> {
        let mut bytes = [0u8; 2];
        let owned;
        let country = if country.len() == 2 {
            bytes.copy_from_slice(country.as_bytes());
            bytes.make_ascii_uppercase();
            std::str::from_utf8(&bytes).expect("ASCII case preserves UTF-8")
        } else {
            owned = country.to_ascii_uppercase();
            &owned
        };
        self.index
            .countries
            .get(country)
            .map(|i| self.geoip[*i].1.as_str())
    }

    pub fn match_route_explain(&self, input: &MatchInput<'_>) -> RuleMatchExplain {
        match self.mode {
            Mode::Off => RuleMatchExplain {
                outbound: "DIRECT".into(),
                kind: "off".into(),
                rule: Some("mode: off".into()),
            },
            Mode::Global => {
                self.match_explicit_explain(input)
                    .unwrap_or_else(|| RuleMatchExplain {
                        outbound: "TUNNEL".into(),
                        kind: "global".into(),
                        rule: Some("mode: global".into()),
                    })
            }
            Mode::Rule => self
                .match_explicit_explain(input)
                .unwrap_or_else(|| RuleMatchExplain {
                    outbound: self.default_outbound.clone(),
                    kind: "default".into(),
                    rule: Some(format!("default_outbound: {}", self.default_outbound)),
                }),
        }
    }

    /// First matching domain / regex / CIDR / GeoIP — no Mode default.
    fn match_explicit_explain(&self, input: &MatchInput<'_>) -> Option<RuleMatchExplain> {
        // Legacy order: domain → domain-regex → CIDR → GeoIP → default.
        if let Some(domain) = input.domain {
            let d = domain.to_ascii_lowercase();
            for (suffix, ob) in &self.domains {
                if domain_matches(&d, suffix) {
                    return Some(RuleMatchExplain {
                        outbound: ob.clone(),
                        kind: "domain".into(),
                        rule: Some(format!("domain: {suffix}")),
                    });
                }
            }
            for (re, ob, pattern) in &self.domain_regexes {
                if re.is_match(&d) {
                    return Some(RuleMatchExplain {
                        outbound: ob.clone(),
                        kind: "domain-regex".into(),
                        rule: Some(format!("domain-regex: {pattern}")),
                    });
                }
            }
        }

        if let Some(ip) = input.ip {
            for (net, ob) in &self.cidrs {
                if net.contains(&ip) {
                    return Some(RuleMatchExplain {
                        outbound: ob.clone(),
                        kind: "ip-cidr".into(),
                        rule: Some(format!("ip-cidr: {net}")),
                    });
                }
            }
        }

        if let Some(cc) = input.country {
            let cc = cc.to_ascii_uppercase();
            for (code, ob) in &self.geoip {
                if *code == cc {
                    return Some(RuleMatchExplain {
                        outbound: ob.clone(),
                        kind: "geoip".into(),
                        rule: Some(format!("geoip: {code}")),
                    });
                }
            }
        }

        None
    }
}

fn domain_matches(host: &str, rule: &str) -> bool {
    host == rule || host.ends_with(&format!(".{rule}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, Mode, Outbound, OutboundKind};

    fn engine() -> RuleEngine {
        let cfg = Config {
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
