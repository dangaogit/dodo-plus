//! Thin Clash-like rule-list ↔ internal [`Config`] adapter.
//!
//! Supports the UI/editor dialect (`DOMAIN-SUFFIX,host,Proxy`) without adopting
//! full Clash proxies / proxy-groups.

use crate::config::{Config, ConfigError, Mode, Outbound, OutboundKind};
use crate::rule::RuleSpec;

/// Parse either native structured rules YAML or Clash-style `rules:` CSV lines.
pub fn parse_config_yaml(s: &str) -> Result<Config, ConfigError> {
    if looks_like_clash_rules(s) {
        Ok(config_from_clash_yaml(s)?)
    } else {
        Config::from_yaml_str(s)
    }
}

fn looks_like_clash_rules(s: &str) -> bool {
    s.lines().any(|line| {
        let t = line.trim();
        t.starts_with("- DOMAIN")
            || t.starts_with("- IP-CIDR")
            || t.starts_with("- GEOIP")
            || t.starts_with("- MATCH")
            || t.starts_with("- DOMAIN-SUFFIX")
            || t.starts_with("- DOMAIN-KEYWORD")
    })
}

fn default_outbounds() -> Vec<Outbound> {
    vec![
        Outbound {
            name: "DIRECT".into(),
            kind: OutboundKind::Direct,
            interface: None,
            dns_server: None,
            use_system_dns: true,
        },
        Outbound {
            name: "PROXY".into(),
            kind: OutboundKind::Tunnel,
            interface: None,
            dns_server: Some("8.8.8.8".into()),
            use_system_dns: false,
        },
        Outbound {
            name: "TUNNEL".into(),
            kind: OutboundKind::Tunnel,
            interface: None,
            dns_server: Some("8.8.8.8".into()),
            use_system_dns: false,
        },
        Outbound {
            name: "REJECT".into(),
            kind: OutboundKind::Reject,
            interface: None,
            dns_server: None,
            use_system_dns: false,
        },
    ]
}

fn policy_token(raw: &str) -> &str {
    raw.split(',').next().unwrap_or(raw).trim()
}

fn map_policy(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "direct" => "DIRECT".into(),
        "reject" => "REJECT".into(),
        "proxy" | "tunnel" | "vpn" => "PROXY".into(),
        other => other.to_ascii_uppercase(),
    }
}

/// Build a [`Config`] from Clash-ish YAML (only `mode` / `rules` list matter).
pub fn config_from_clash_yaml(s: &str) -> Result<Config, ConfigError> {
    let mut mode = Mode::Rule;
    let mut default_outbound = Some("DIRECT".into());
    let mut rules: Vec<RuleSpec> = Vec::new();
    let mut in_rules = false;

    for line in s.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !in_rules {
            if let Some(rest) = trimmed.strip_prefix("mode:") {
                let m = rest.trim().to_ascii_lowercase();
                mode = match m.as_str() {
                    "global" => Mode::Global,
                    "off" | "direct" => Mode::Off,
                    _ => Mode::Rule,
                };
                continue;
            }
            if trimmed == "rules:" || trimmed.starts_with("rules:") {
                in_rules = true;
                continue;
            }
            continue;
        }
        if !trimmed.starts_with('-') {
            // next top-level key
            if trimmed.contains(':') && !trimmed.starts_with('-') {
                in_rules = false;
            }
            continue;
        }
        let body = trimmed.trim_start_matches('-').trim();
        let parts: Vec<&str> = body.splitn(3, ',').map(|p| p.trim()).collect();
        if parts.is_empty() {
            continue;
        }
        let kind = parts[0].to_ascii_uppercase();
        match kind.as_str() {
            "MATCH" => {
                let pol = parts.get(1).copied().unwrap_or("PROXY");
                default_outbound = Some(map_policy(policy_token(pol)));
            }
            "DOMAIN-SUFFIX" | "DOMAIN" => {
                if parts.len() < 3 {
                    continue;
                }
                rules.push(RuleSpec::Domain {
                    domain: parts[1].to_string(),
                    outbound: map_policy(policy_token(parts[2])),
                });
            }
            "DOMAIN-KEYWORD" => {
                if parts.len() < 3 {
                    continue;
                }
                let kw = regex::escape(parts[1]);
                rules.push(RuleSpec::DomainRegex {
                    pattern: format!(".*{kw}.*"),
                    outbound: map_policy(policy_token(parts[2])),
                });
            }
            "IP-CIDR" => {
                if parts.len() < 3 {
                    continue;
                }
                rules.push(RuleSpec::IpCidr {
                    cidr: parts[1].to_string(),
                    outbound: map_policy(policy_token(parts[2])),
                });
            }
            "GEOIP" => {
                if parts.len() < 3 {
                    continue;
                }
                rules.push(RuleSpec::GeoIp {
                    geoip: parts[1].to_ascii_uppercase(),
                    outbound: map_policy(policy_token(parts[2])),
                });
            }
            _ => {}
        }
    }

    Ok(Config {
        mode,
        default_outbound,
        outbounds: default_outbounds(),
        rules,
        dns: Default::default(),
    })
}

/// Render Clash CSV rule lines for UI (from internal config).
pub fn config_to_clash_rules(cfg: &Config) -> Vec<String> {
    let mut out = Vec::new();
    for r in &cfg.rules {
        let line = match r {
            RuleSpec::Domain { domain, outbound } => {
                format!("DOMAIN-SUFFIX,{},{}", domain, policy_for_ui(outbound))
            }
            RuleSpec::DomainRegex { pattern, outbound } => {
                // Best-effort reverse of DOMAIN-KEYWORD wrapping
                let kw = pattern
                    .strip_prefix(".*")
                    .and_then(|s| s.strip_suffix(".*"))
                    .unwrap_or(pattern);
                let kw = kw.replace("\\.", ".");
                format!("DOMAIN-KEYWORD,{},{}", kw, policy_for_ui(outbound))
            }
            RuleSpec::IpCidr { cidr, outbound } => {
                format!("IP-CIDR,{},{}", cidr, policy_for_ui(outbound))
            }
            RuleSpec::GeoIp { geoip, outbound } => {
                format!("GEOIP,{},{}", geoip, policy_for_ui(outbound))
            }
        };
        out.push(line);
    }
    if let Some(ref def) = cfg.default_outbound {
        out.push(format!("MATCH,{}", policy_for_ui(def)));
    }
    out
}

fn policy_for_ui(outbound: &str) -> &'static str {
    match outbound.to_ascii_uppercase().as_str() {
        "DIRECT" => "Direct",
        "REJECT" => "Reject",
        _ => "Proxy",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rule::{MatchInput, RuleEngine};

    #[test]
    fn clash_domain_suffix_maps_and_matches() {
        let yaml = r#"
mode: rule
rules:
  - DOMAIN-SUFFIX,google.com,Proxy
  - DOMAIN-KEYWORD,ads,Reject
  - IP-CIDR,10.0.0.0/8,Direct
  - GEOIP,CN,Direct
  - MATCH,Proxy
"#;
        let cfg = parse_config_yaml(yaml).unwrap();
        assert_eq!(cfg.mode, Mode::Rule);
        assert_eq!(cfg.default_outbound.as_deref(), Some("PROXY"));
        assert_eq!(cfg.rules.len(), 4);
        let eng = RuleEngine::from_config(&cfg).unwrap();
        assert_eq!(
            eng.match_route(&MatchInput {
                ip: None,
                domain: Some("www.google.com"),
                country: None,
            })
            .outbound,
            "PROXY"
        );
        assert_eq!(
            eng.match_route(&MatchInput {
                ip: None,
                domain: Some("foo.ads.bar"),
                country: None,
            })
            .outbound,
            "REJECT"
        );
    }

    #[test]
    fn native_yaml_still_parses() {
        let yaml = r#"
mode: rule
default_outbound: DIRECT
outbounds:
  - name: DIRECT
    type: direct
  - name: TUNNEL
    type: tunnel
rules:
  - domain: example.com
    outbound: TUNNEL
"#;
        let cfg = parse_config_yaml(yaml).unwrap();
        assert_eq!(cfg.rules.len(), 1);
    }

    #[test]
    fn roundtrip_clash_lines() {
        let yaml = r#"
rules:
  - DOMAIN-SUFFIX,example.com,Proxy
  - MATCH,Direct
"#;
        let cfg = parse_config_yaml(yaml).unwrap();
        let lines = config_to_clash_rules(&cfg);
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("DOMAIN-SUFFIX,example.com,"))
        );
        assert!(lines.iter().any(|l| l == "MATCH,Direct"));
    }

    #[test]
    fn domain_keyword_escapes_regex_metacharacters() {
        let yaml = r#"
mode: rule
rules:
  - DOMAIN-KEYWORD,ads.example|evil.com,Reject
  - MATCH,Direct
"#;
        let cfg = parse_config_yaml(yaml).unwrap();
        let eng = RuleEngine::from_config(&cfg).unwrap();
        assert_eq!(
            eng.match_route(&MatchInput {
                ip: None,
                domain: Some("evil.com"),
                country: None,
            })
            .outbound,
            "DIRECT"
        );
        assert_eq!(
            eng.match_route(&MatchInput {
                ip: None,
                domain: Some("sub.ads.example|evil.com.test"),
                country: None,
            })
            .outbound,
            "REJECT"
        );
    }
}
