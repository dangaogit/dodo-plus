//! Visual and YAML routing rule parsing, serialization, and draft presets.

use dodo_core::Mode;
use serde::{Deserialize, Serialize};

/// Rule directive kinds supported by the Dodo Plus rule engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleKind {
    DomainSuffix,
    DomainKeyword,
    Domain,
    IpCidr,
    GeoIp,
    Match,
}

impl RuleKind {
    pub const ALL: [Self; 6] = [
        Self::DomainSuffix,
        Self::DomainKeyword,
        Self::Domain,
        Self::IpCidr,
        Self::GeoIp,
        Self::Match,
    ];

    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::DomainSuffix => "DOMAIN-SUFFIX",
            Self::DomainKeyword => "DOMAIN-KEYWORD",
            Self::Domain => "DOMAIN",
            Self::IpCidr => "IP-CIDR",
            Self::GeoIp => "GEOIP",
            Self::Match => "MATCH",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "DOMAIN-SUFFIX" => Some(Self::DomainSuffix),
            "DOMAIN-KEYWORD" => Some(Self::DomainKeyword),
            "DOMAIN" => Some(Self::Domain),
            "IP-CIDR" => Some(Self::IpCidr),
            "GEOIP" => Some(Self::GeoIp),
            "MATCH" => Some(Self::Match),
            _ => None,
        }
    }
}

/// Outbound policy action for a rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RulePolicy {
    Proxy,
    Direct,
    Reject,
}

impl RulePolicy {
    pub const fn as_clash(self) -> &'static str {
        match self {
            Self::Proxy => "Proxy",
            Self::Direct => "Direct",
            Self::Reject => "Reject",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "direct" => Self::Direct,
            "reject" => Self::Reject,
            _ => Self::Proxy,
        }
    }
}

/// One visual rule row synchronized with `get_config_yaml` / `put_config_yaml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiRule {
    pub id: String,
    pub kind: RuleKind,
    pub payload: String,
    pub policy: RulePolicy,
}

pub fn sync_cloud_from_config_yaml(yaml: &str) -> bool {
    validate_sync_cloud_yaml(yaml).unwrap_or(true)
}

pub fn validate_sync_cloud_yaml(yaml: &str) -> Result<bool, String> {
    dodo_core::clash_compat::parse_sync_cloud_yaml(yaml)
        .map_err(|e| format!("sync-cloud must be true or false: {e}"))
}

/// Parses either Clash CSV rule lines or native engine structured YAML rules.
pub fn rules_from_config_yaml(yaml: &str) -> Vec<UiRule> {
    let mut rules = Vec::new();
    let mut in_rules = false;
    let mut pending: Option<(RuleKind, String)> = None;

    let flush =
        |pending: &mut Option<(RuleKind, String)>, policy: RulePolicy, out: &mut Vec<UiRule>| {
            if let Some((kind, payload)) = pending.take() {
                let idx = out.len() + 1;
                out.push(UiRule {
                    id: format!("rule-{idx}"),
                    kind,
                    payload,
                    policy,
                });
            }
        };

    for raw_line in yaml.lines() {
        let trimmed = raw_line.trim();
        if trimmed == "rules:" {
            in_rules = true;
            continue;
        }
        if in_rules
            && !raw_line.starts_with(char::is_whitespace)
            && !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && !trimmed.starts_with('-')
        {
            pending = None;
            in_rules = false;
        }
        if !in_rules || trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if let Some(after_dash) = trimmed.strip_prefix('-').map(str::trim) {
            if let Some((head, rest)) = after_dash.split_once(',')
                && let Some(kind) = RuleKind::parse(head)
            {
                pending = None;
                let bits: Vec<&str> = rest.split(',').map(str::trim).collect();
                let (payload, policy) = if kind == RuleKind::Match {
                    let pol = bits.get(1).or(bits.first()).copied().unwrap_or("Proxy");
                    ("*".to_string(), RulePolicy::parse(pol))
                } else {
                    let payload = bits.first().copied().unwrap_or("").to_string();
                    let pol = bits.get(1).copied().unwrap_or("Proxy");
                    (payload, RulePolicy::parse(pol))
                };
                let idx = rules.len() + 1;
                rules.push(UiRule {
                    id: format!("rule-{idx}"),
                    kind,
                    payload,
                    policy,
                });
                continue;
            }
            if let Some(val) = strip_yaml_field(after_dash, "domain-exact:") {
                pending = Some((RuleKind::Domain, val));
                continue;
            }
            if let Some(val) = strip_yaml_field(after_dash, "domain:") {
                pending = Some((RuleKind::DomainSuffix, val));
                continue;
            }
            if let Some(val) = strip_yaml_field(after_dash, "ip-cidr:") {
                pending = Some((RuleKind::IpCidr, val));
                continue;
            }
            if let Some(val) = strip_yaml_field(after_dash, "domain-regex:") {
                let mut kw = val;
                if let Some(inner) = kw.strip_prefix(".*").and_then(|s| s.strip_suffix(".*")) {
                    kw = inner.replace("\\.", ".");
                }
                pending = Some((RuleKind::DomainKeyword, kw));
                continue;
            }
            if let Some(val) = strip_yaml_field(after_dash, "geoip:") {
                pending = Some((RuleKind::GeoIp, val.to_ascii_uppercase()));
                continue;
            }
        }

        if let Some(val) = strip_yaml_field(trimmed, "outbound:") {
            flush(&mut pending, RulePolicy::parse(&val), &mut rules);
        }
    }

    if !rules.iter().any(|r| r.kind == RuleKind::Match) {
        for raw_line in yaml.lines() {
            if let Some(val) = strip_yaml_field(raw_line.trim(), "default_outbound:") {
                let idx = rules.len() + 1;
                rules.push(UiRule {
                    id: format!("rule-{idx}"),
                    kind: RuleKind::Match,
                    payload: "*".into(),
                    policy: RulePolicy::parse(&val),
                });
                break;
            }
        }
    }

    rules
}

/// Serializes visual rules into Clash-style YAML accepted by `put_config_yaml`.
pub fn rules_to_clash_yaml(rules: &[UiRule], mode: Mode) -> String {
    render_rules(rules, mode, None)
}

pub fn rules_to_clash_yaml_with_sync(rules: &[UiRule], mode: Mode, sync_cloud: bool) -> String {
    render_rules(rules, mode, Some(sync_cloud))
}

fn render_rules(rules: &[UiRule], mode: Mode, sync_cloud: Option<bool>) -> String {
    let mode_str = match mode {
        Mode::Off => "off",
        Mode::Rule => "rule",
        Mode::Global => "global",
    };
    let mut lines = vec![format!("mode: {mode_str}")];
    if let Some(enabled) = sync_cloud {
        lines.push(format!("sync-cloud: {enabled}"));
    }
    lines.push("rules:".to_string());
    for rule in rules {
        if rule.kind == RuleKind::Match {
            lines.push(format!("  - MATCH,{}", rule.policy.as_clash()));
        } else {
            lines.push(format!(
                "  - {},{},{}",
                rule.kind.as_tag(),
                rule.payload,
                rule.policy.as_clash()
            ));
        }
    }
    if !rules.iter().any(|r| r.kind == RuleKind::Match) {
        lines.push("  - MATCH,Direct".into());
    }
    format!("{}\n", lines.join("\n"))
}

/// Draft preset: bypass domestic (CN direct, proxy default).
pub fn draft_bypass_domestic() -> Vec<UiRule> {
    vec![
        UiRule {
            id: "draft-1".into(),
            kind: RuleKind::DomainSuffix,
            payload: "bing.com".into(),
            policy: RulePolicy::Proxy,
        },
        UiRule {
            id: "draft-2".into(),
            kind: RuleKind::DomainSuffix,
            payload: "github.com".into(),
            policy: RulePolicy::Proxy,
        },
        UiRule {
            id: "draft-3".into(),
            kind: RuleKind::GeoIp,
            payload: "CN".into(),
            policy: RulePolicy::Direct,
        },
        UiRule {
            id: "draft-4".into(),
            kind: RuleKind::Match,
            payload: "*".into(),
            policy: RulePolicy::Proxy,
        },
    ]
}

/// Draft preset: global proxy.
pub fn draft_global_proxy() -> Vec<UiRule> {
    vec![
        UiRule {
            id: "draft-g1".into(),
            kind: RuleKind::DomainSuffix,
            payload: "netflix.com".into(),
            policy: RulePolicy::Proxy,
        },
        UiRule {
            id: "draft-g2".into(),
            kind: RuleKind::DomainSuffix,
            payload: "youtube.com".into(),
            policy: RulePolicy::Proxy,
        },
        UiRule {
            id: "draft-g3".into(),
            kind: RuleKind::DomainSuffix,
            payload: "google.com".into(),
            policy: RulePolicy::Proxy,
        },
        UiRule {
            id: "draft-g4".into(),
            kind: RuleKind::Match,
            payload: "*".into(),
            policy: RulePolicy::Proxy,
        },
    ]
}

/// Extracts `remote:` host:port from a client profile YAML.
pub fn remote_from_profile_yaml(yaml: &str) -> Option<String> {
    for line in yaml.lines() {
        if let Some(val) = strip_yaml_field(line.trim(), "remote:")
            && !val.is_empty()
            && val != "null"
        {
            return Some(val);
        }
    }
    None
}

/// Extracts `username:` from a client profile YAML.
pub fn username_from_profile_yaml(yaml: &str) -> Option<String> {
    for line in yaml.lines() {
        if let Some(val) = strip_yaml_field(line.trim(), "username:")
            && !val.is_empty()
            && val != "null"
        {
            return Some(val);
        }
    }
    None
}

fn strip_yaml_field(line: &str, key: &str) -> Option<String> {
    let rest = line.strip_prefix(key)?;
    let trimmed = rest.trim().trim_matches('"').trim_matches('\'');
    Some(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_setting_and_domain_kinds_roundtrip() {
        let yaml = "mode: rule\nsync-cloud: false\nrules:\n  - DOMAIN,foo.com,Direct\n  - DOMAIN-SUFFIX,bar.com,Proxy\n  - MATCH,Direct\n";
        let rules = rules_from_config_yaml(yaml);
        assert_eq!(rules[0].kind, RuleKind::Domain);
        assert_eq!(rules[1].kind, RuleKind::DomainSuffix);
        assert_eq!(
            rules_to_clash_yaml_with_sync(&rules, Mode::Rule, false),
            yaml
        );
        assert!(!sync_cloud_from_config_yaml(yaml));
        assert!(!validate_sync_cloud_yaml("sync_cloud: false # disabled").unwrap());
        assert!(validate_sync_cloud_yaml("rules: []").unwrap());
        assert!(validate_sync_cloud_yaml("").unwrap());
        for bad in [
            "sync-cloud: invalid",
            "sync_cloud: 1",
            "sync-cloud:",
            "sync-cloud: 'false'",
        ] {
            assert!(validate_sync_cloud_yaml(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn presets_roundtrip_as_serialized_rule_rows() {
        for rules in [draft_bypass_domestic(), draft_global_proxy()] {
            let json = serde_json::to_string(&rules).unwrap();
            assert_eq!(serde_json::from_str::<Vec<UiRule>>(&json).unwrap(), rules);
        }
    }

    #[test]
    fn parses_clash_and_engine_yaml_roundtrip() {
        let clash = "mode: rule\nrules:\n  - DOMAIN-SUFFIX,cursor.sh,Proxy\n  - GEOIP,CN,Direct\n  - MATCH,Proxy\n";
        let parsed = rules_from_config_yaml(clash);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].kind, RuleKind::DomainSuffix);
        assert_eq!(parsed[0].payload, "cursor.sh");
        assert_eq!(parsed[0].policy, RulePolicy::Proxy);
        assert_eq!(parsed[1].kind, RuleKind::GeoIp);
        assert_eq!(parsed[1].policy, RulePolicy::Direct);
        assert_eq!(parsed[2].kind, RuleKind::Match);

        let serialized = rules_to_clash_yaml(&parsed, Mode::Rule);
        assert_eq!(serialized, clash);
    }

    #[test]
    fn parses_engine_structured_yaml() {
        let engine = "mode: rule\ndefault_outbound: direct\nrules:\n  - domain: github.com\n    outbound: tunnel\n  - ip-cidr: 192.168.0.0/16\n    outbound: direct\n";
        let parsed = rules_from_config_yaml(engine);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].payload, "github.com");
        assert_eq!(parsed[0].policy, RulePolicy::Proxy);
        assert_eq!(parsed[1].kind, RuleKind::IpCidr);
        assert_eq!(parsed[2].kind, RuleKind::Match);
        assert_eq!(parsed[2].policy, RulePolicy::Direct);
    }
}
