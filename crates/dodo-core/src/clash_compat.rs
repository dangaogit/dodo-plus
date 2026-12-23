//! Thin Clash-like rule-list ↔ internal [`Config`] adapter.
//!
//! Supports the UI/editor dialect (`DOMAIN-SUFFIX,host,Proxy`) without adopting
//! full Clash proxies / proxy-groups.

use crate::config::{Config, ConfigError, Mode, Outbound, OutboundKind};
use crate::rule::RuleSpec;

/// Parse either native structured rules YAML or Clash-style `rules:` CSV lines.
pub fn parse_config_yaml(s: &str) -> Result<Config, ConfigError> {
    let doc: serde_yaml::Value = serde_yaml::from_str(s)?;
    if doc
        .get("rules")
        .and_then(|r| r.as_sequence())
        .is_some_and(|rows| rows.iter().any(|row| row.is_string()))
    {
        from_clash_document(doc)
    } else {
        Ok(serde_yaml::from_value(doc)?)
    }
}

#[derive(serde::Deserialize)]
struct SyncSetting {
    #[serde(
        default = "crate::config::default_sync_cloud",
        rename = "sync-cloud",
        alias = "sync_cloud"
    )]
    enabled: bool,
}

/// Read only the shared top-level setting, even for an unfinished editor draft.
pub fn parse_sync_cloud_yaml(s: &str) -> Result<bool, ConfigError> {
    Ok(serde_yaml::from_str::<Option<SyncSetting>>(s)?.is_none_or(|setting| setting.enabled))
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
    from_clash_document(serde_yaml::from_str(s)?)
}

fn from_clash_document(doc: serde_yaml::Value) -> Result<Config, ConfigError> {
    #[derive(serde::Deserialize)]
    struct Clash {
        #[serde(default)]
        mode: String,
        #[serde(flatten)]
        sync: SyncSetting,
        rules: Option<Vec<String>>,
    }
    let clash: Clash = serde_yaml::from_value(doc)?;
    let mode = match clash.mode.trim().to_ascii_lowercase().as_str() {
        "global" => Mode::Global,
        "off" | "direct" => Mode::Off,
        _ => Mode::Rule,
    };
    let mut default_outbound = Some("DIRECT".into());
    let mut rules: Vec<RuleSpec> = Vec::new();
    for body in clash.rules.unwrap_or_default() {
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
                let domain = parts[1].to_string();
                let outbound = map_policy(policy_token(parts[2]));
                rules.push(if kind == "DOMAIN" {
                    RuleSpec::DomainExact { domain, outbound }
                } else {
                    RuleSpec::Domain { domain, outbound }
                });
            }
            "DOMAIN-KEYWORD" => {
                if parts.len() < 3 {
                    continue;
                }
                let kw = regex::escape(&parts[1].to_ascii_lowercase());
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
        sync_cloud: clash.sync.enabled,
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
            RuleSpec::DomainExact { domain, outbound } => {
                format!("DOMAIN,{},{}", domain, policy_for_ui(outbound))
            }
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

pub fn config_to_clash_yaml(cfg: &Config) -> String {
    let mode = match cfg.mode {
        Mode::Rule => "rule",
        Mode::Global => "global",
        Mode::Off => "off",
    };
    let mut yaml = format!("mode: {mode}\nsync-cloud: {}\nrules:", cfg.sync_cloud);
    let lines = config_to_clash_rules(cfg);
    if lines.is_empty() {
        yaml.push_str(" []");
    }
    for line in lines {
        yaml.push_str("\n  - ");
        yaml.push_str(&line);
    }
    yaml.push('\n');
    yaml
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
