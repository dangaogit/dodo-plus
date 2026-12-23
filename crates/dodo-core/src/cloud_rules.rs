//! Validated, ordered domain and IP-CIDR rules shared by a server and its clients.
use std::{
    fmt::Write,
    net::{IpAddr, Ipv4Addr},
    path::Path,
};

use anyhow::ensure;
use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const MAX_CLOUD_RULES: usize = 4096;
pub const MAX_CLOUD_WIRE_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RuleSource {
    Custom,
    Cloud,
    #[default]
    Default,
}

impl RuleSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Custom => "custom",
            Self::Cloud => "cloud",
            Self::Default => "default",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CloudRuleKind {
    #[serde(rename = "DOMAIN")]
    Domain,
    #[serde(rename = "DOMAIN-SUFFIX")]
    DomainSuffix,
    #[serde(rename = "DOMAIN-KEYWORD")]
    DomainKeyword,
    #[serde(rename = "IP-CIDR")]
    IpCidr,
}

impl CloudRuleKind {
    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::Domain => "DOMAIN",
            Self::DomainSuffix => "DOMAIN-SUFFIX",
            Self::DomainKeyword => "DOMAIN-KEYWORD",
            Self::IpCidr => "IP-CIDR",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        [
            Self::Domain,
            Self::DomainSuffix,
            Self::DomainKeyword,
            Self::IpCidr,
        ]
        .into_iter()
        .find(|kind| kind.as_tag().eq_ignore_ascii_case(raw.trim()))
    }
}

#[derive(Debug, Error)]
pub enum CloudRulesError {
    #[error("cloud rules I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("cloud rules YAML: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("too many cloud rules: {0} (maximum {MAX_CLOUD_RULES})")]
    TooMany(usize),
    #[error("invalid cloud rule: {0}")]
    Invalid(String),
    #[error("cloud rule #{index}: {reason}")]
    AtRule { index: usize, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudDomainRule {
    pub kind: CloudRuleKind,
    pub payload: String,
    pub policy: String,
}

impl CloudDomainRule {
    pub fn new(
        kind: CloudRuleKind,
        payload: impl Into<String>,
        policy: &str,
    ) -> Result<Self, CloudRulesError> {
        let policy = match policy.trim().to_ascii_lowercase().as_str() {
            "direct" => "Direct",
            "proxy" | "tunnel" | "vpn" => "Proxy",
            "reject" | "block" => "Reject",
            _ => {
                return Err(CloudRulesError::Invalid(format!(
                    "unknown policy {policy:?}"
                )));
            }
        };
        if kind == CloudRuleKind::IpCidr {
            let raw = payload.into();
            let net = raw
                .trim()
                .parse::<IpNet>()
                .map_err(|_| {
                    CloudRulesError::Invalid(format!("invalid IP-CIDR payload {raw:?}"))
                })?
                .trunc();
            validate_cloud_cidr(net, policy)?;
            return Ok(Self {
                kind,
                payload: net.to_string(),
                policy: policy.into(),
            });
        }
        let payload = payload
            .into()
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if payload.is_empty()
            || payload
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | ':'))
            || (kind != CloudRuleKind::DomainKeyword && !valid_host(&payload))
        {
            return Err(CloudRulesError::Invalid(format!(
                "invalid {} payload {payload:?}",
                kind.as_tag()
            )));
        }
        Ok(Self {
            kind,
            payload,
            policy: policy.into(),
        })
    }

    pub fn engine_outbound(&self) -> &'static str {
        match self.policy.as_str() {
            "Direct" => "DIRECT",
            "Proxy" => "PROXY",
            _ => "REJECT",
        }
    }

    pub fn display_rule(&self) -> String {
        format!("{},{}", self.kind.as_tag(), self.payload)
    }

    fn from_yaml_row(row: serde_yaml::Value) -> Result<Self, CloudRulesError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            kind: Option<String>,
            payload: Option<String>,
            domain: Option<String>,
            #[serde(rename = "ip-cidr", alias = "cidr")]
            ip_cidr: Option<String>,
            #[serde(alias = "outbound")]
            policy: String,
        }

        let (kind, payload, policy) = if let serde_yaml::Value::String(csv) = row {
            let mut parts = csv.split(',');
            let (Some(kind), Some(payload), Some(policy), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return Err(CloudRulesError::Invalid(format!(
                    "expected kind,payload,policy, got {csv:?}"
                )));
            };
            (kind.to_string(), payload.to_string(), policy.to_string())
        } else if row.is_mapping() {
            let fields: Fields = serde_yaml::from_value(row)?;
            match (fields.payload, fields.domain, fields.ip_cidr) {
                (Some(payload), None, None) => (
                    fields
                        .kind
                        .unwrap_or_else(|| CloudRuleKind::DomainSuffix.as_tag().into()),
                    payload,
                    fields.policy,
                ),
                (None, Some(domain), None) => (
                    // Native `domain:` has always included subdomains.
                    fields
                        .kind
                        .unwrap_or_else(|| CloudRuleKind::DomainSuffix.as_tag().into()),
                    domain,
                    fields.policy,
                ),
                (None, None, Some(cidr)) => {
                    let kind = fields
                        .kind
                        .unwrap_or_else(|| CloudRuleKind::IpCidr.as_tag().into());
                    if !kind.trim().eq_ignore_ascii_case(CloudRuleKind::IpCidr.as_tag()) {
                        return Err(CloudRulesError::Invalid(format!(
                            "ip-cidr field conflicts with directive {kind:?}"
                        )));
                    }
                    (kind, cidr, fields.policy)
                }
                _ => {
                    return Err(CloudRulesError::Invalid(
                        "expected exactly one of payload, domain, or ip-cidr".into(),
                    ));
                }
            }
        } else {
            return Err(CloudRulesError::Invalid(
                "expected a CSV string or rule object".into(),
            ));
        };
        let kind = CloudRuleKind::parse(&kind)
            .ok_or_else(|| CloudRulesError::Invalid(format!("unknown directive {kind:?}")))?;
        Self::new(kind, payload, &policy)
    }
}

fn ipv4_overlaps(a: Ipv4Net, b: Ipv4Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

fn validate_cloud_cidr(net: IpNet, policy: &str) -> Result<(), CloudRulesError> {
    match net {
        IpNet::V4(v4) => {
            if !(8..=32).contains(&v4.prefix_len())
                || v4.network().is_unspecified()
                || v4.network().is_multicast()
                || v4.network().octets()[0] >= 240
            {
                return Err(CloudRulesError::Invalid(format!(
                    "unsafe IP-CIDR {v4} (default, unspecified, multicast, or reserved range)"
                )));
            }
            let fake_ip = Ipv4Net::new_assert(Ipv4Addr::new(198, 18, 0, 0), 15);
            if ipv4_overlaps(v4, fake_ip) {
                return Err(CloudRulesError::Invalid(format!(
                    "IP-CIDR {v4} overlaps Fake-IP pool 198.18.0.0/15"
                )));
            }
            if policy == "Direct" && v4.prefix_len() >= 16 {
                let tun_candidates = [
                    Ipv4Net::new_assert(Ipv4Addr::new(10, 8, 0, 0), 30),
                    Ipv4Net::new_assert(Ipv4Addr::new(172, 31, 255, 0), 30),
                    Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 255, 0), 30),
                ];
                if tun_candidates.into_iter().any(|tun| ipv4_overlaps(v4, tun)) {
                    return Err(CloudRulesError::Invalid(format!(
                        "Direct IP-CIDR {v4} overlaps TUN virtual subnet"
                    )));
                }
            }
        }
        IpNet::V6(v6) => {
            if !(7..=128).contains(&v6.prefix_len())
                || v6.network().is_unspecified()
                || v6.network().is_multicast()
            {
                return Err(CloudRulesError::Invalid(format!(
                    "unsafe IPv6 IP-CIDR {v6} (default, unspecified, or multicast range)"
                )));
            }
        }
    }
    Ok(())
}

fn valid_host(host: &str) -> bool {
    host.len() <= 253
        && host.parse::<IpAddr>().is_err()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_alphanumeric() || c == '-')
        })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CloudRulesFile {
    pub rules: Vec<CloudDomainRule>,
}

impl CloudRulesFile {
    pub fn from_yaml_str(yaml: &str) -> Result<Self, CloudRulesError> {
        if yaml
            .lines()
            .all(|line| line.trim().is_empty() || line.trim_start().starts_with('#'))
        {
            return Ok(Self::default());
        }
        let doc = match serde_yaml::from_str(yaml)? {
            serde_yaml::Value::Mapping(mut fields)
                if fields.len() == 1 && fields.contains_key("rules") =>
            {
                fields.remove("rules").unwrap()
            }
            doc => doc,
        };
        let serde_yaml::Value::Sequence(rows) = doc else {
            return Err(CloudRulesError::Invalid(
                "expected a sequence or a single rules: sequence".into(),
            ));
        };
        if rows.len() > MAX_CLOUD_RULES {
            return Err(CloudRulesError::TooMany(rows.len()));
        }
        let rules = rows
            .into_iter()
            .enumerate()
            .map(|(i, row)| {
                CloudDomainRule::from_yaml_row(row).map_err(|e| CloudRulesError::AtRule {
                    index: i + 1,
                    reason: e.to_string(),
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { rules })
    }

    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, CloudRulesError> {
        Self::from_yaml_str(&std::fs::read_to_string(path)?)
    }

    /// Hash the canonical ordered JSON list, independent of revision and YAML spelling.
    pub fn sha256_hex(&self) -> String {
        let json = serde_json::to_vec(&self.rules).expect("domain rules serialize as JSON");
        let mut hex = String::with_capacity(64);
        for byte in crate::auth::sha256(&json) {
            write!(hex, "{byte:02x}").unwrap();
        }
        hex
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CloudRulesWireSnapshot {
    pub revision: u64,
    pub sha256: String,
    pub rules: Vec<CloudDomainRule>,
}

impl CloudRulesWireSnapshot {
    pub fn empty() -> Self {
        Self::from_file(0, &CloudRulesFile::default())
    }

    pub fn from_file(revision: u64, file: &CloudRulesFile) -> Self {
        Self {
            revision,
            sha256: file.sha256_hex(),
            rules: file.rules.clone(),
        }
    }

    pub fn encode_frame(&self) -> anyhow::Result<Vec<u8>> {
        ensure!(self.rules.len() <= MAX_CLOUD_RULES, "too many cloud rules");
        let mut frame = vec![0; 4];
        serde_json::to_writer(&mut frame, self)?;
        let len = frame.len() - 4;
        ensure!(len <= MAX_CLOUD_WIRE_BYTES, "cloud rules frame too large");
        frame[..4].copy_from_slice(&(len as u32).to_be_bytes());
        Ok(frame)
    }

    pub fn decode_frame_body(body: &[u8]) -> anyhow::Result<Self> {
        ensure!(
            body.len() <= MAX_CLOUD_WIRE_BYTES,
            "cloud rules frame too large"
        );
        let mut snapshot: Self = serde_json::from_slice(body)?;
        ensure!(
            snapshot.rules.len() <= MAX_CLOUD_RULES,
            "too many cloud rules"
        );
        for rule in &mut snapshot.rules {
            *rule =
                CloudDomainRule::new(rule.kind, std::mem::take(&mut rule.payload), &rule.policy)?;
        }
        Ok(snapshot)
    }
}
