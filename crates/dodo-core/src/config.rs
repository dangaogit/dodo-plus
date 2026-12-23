use std::fs;
use std::path::Path;

use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Proxy operating mode (legacy dodo compatible names).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Off,
    Rule,
    Global,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutboundKind {
    Direct,
    Tunnel,
    Reject,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Outbound {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: OutboundKind,
    /// Optional bind interface hint (legacy dodo `interface`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Outbound-bound upstream DNS (`ip` or `host:port`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_server: Option<String>,
    /// Prefer DHCP/system DNS for this outbound (legacy `use_system_dns`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub use_system_dns: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DnsUpstream {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// Fallback outbound name when using this upstream (DIRECT / PROXY / …).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub use_system: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DnsConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default)]
    pub default: DnsUpstream,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(
        default = "default_sync_cloud",
        rename = "sync-cloud",
        alias = "sync_cloud"
    )]
    pub sync_cloud: bool,
    pub mode: Mode,
    #[serde(default)]
    pub default_outbound: Option<String>,
    #[serde(default)]
    pub outbounds: Vec<Outbound>,
    #[serde(default)]
    pub rules: Vec<crate::rule::RuleSpec>,
    #[serde(default)]
    pub dns: DnsConfig,
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("yaml: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

pub(crate) fn default_sync_cloud() -> bool {
    true
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mode: Mode::default(),
            sync_cloud: default_sync_cloud(),
            default_outbound: None,
            outbounds: Vec::new(),
            rules: Vec::new(),
            dns: DnsConfig::default(),
        }
    }
}

impl Config {
    pub fn example() -> Self {
        Self {
            mode: Mode::Rule,
            sync_cloud: true,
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
                Outbound {
                    name: "REJECT".into(),
                    kind: OutboundKind::Reject,
                    interface: None,
                    dns_server: None,
                    use_system_dns: false,
                },
            ],
            rules: vec![
                crate::rule::RuleSpec::IpCidr {
                    cidr: "10.0.0.0/8".into(),
                    outbound: "DIRECT".into(),
                },
                crate::rule::RuleSpec::IpCidr {
                    cidr: "172.16.0.0/12".into(),
                    outbound: "DIRECT".into(),
                },
                crate::rule::RuleSpec::IpCidr {
                    cidr: "192.168.0.0/16".into(),
                    outbound: "DIRECT".into(),
                },
                crate::rule::RuleSpec::IpCidr {
                    cidr: "169.254.0.0/16".into(),
                    outbound: "DIRECT".into(),
                },
                crate::rule::RuleSpec::Domain {
                    domain: "example.com".into(),
                    outbound: "TUNNEL".into(),
                },
                crate::rule::RuleSpec::DomainRegex {
                    pattern: r"^ads\..+\.bad$".into(),
                    outbound: "REJECT".into(),
                },
                crate::rule::RuleSpec::GeoIp {
                    geoip: "CN".into(),
                    outbound: "DIRECT".into(),
                },
            ],
            dns: DnsConfig {
                listen: Some("127.0.0.1:53".into()),
                default: DnsUpstream {
                    server: Some("114.114.114.114".into()),
                    via: Some("DIRECT".into()),
                    use_system: true,
                },
            },
        }
    }

    pub fn from_yaml_str(s: &str) -> Result<Self, ConfigError> {
        Ok(serde_yaml::from_str(s)?)
    }

    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let text = fs::read_to_string(path)?;
        Self::from_yaml_str(&text)
    }

    /// IPv4 `ip-cidr` rules whose outbound is DIRECT — kernel bypass candidates.
    ///
    /// Only these CIDRs are installed off-utun. GeoIP / domain stay on Capture.
    /// Prefix must be `/8`..=`/32`; split-default (`/1`), `0.0.0.0/0`, loopback,
    /// multicast/reserved, Fake-IP `198.18.0.0/15`, and the `10.8.0.0/30` TUN p2p
    /// subnet are skipped so bypass routes can never break the tunnel itself.
    pub fn capture_direct_cidrs(&self) -> Vec<String> {
        self.capture_direct_cidrs_with_cloud(&[])
    }

    pub fn capture_direct_cidrs_with_cloud(
        &self,
        cloud: &[crate::cloud_rules::CloudDomainRule],
    ) -> Vec<String> {
        let mut out = Vec::new();
        for (net, kind) in self.effective_ip_cidr_rules(cloud) {
            if kind == OutboundKind::Direct
                && let Some(cidr) = format_safe_direct_v4(net)
                && !out.contains(&cidr)
            {
                out.push(cidr);
            }
        }
        out
    }

    /// TUNNEL / REJECT IPv4 CIDRs that overlap a DIRECT bypass and must stay on utun.
    pub fn capture_exception_cidrs(&self) -> Vec<String> {
        self.capture_exception_cidrs_with_cloud(&[])
    }

    pub fn capture_exception_cidrs_with_cloud(
        &self,
        cloud: &[crate::cloud_rules::CloudDomainRule],
    ) -> Vec<String> {
        let all = self.effective_ip_cidr_rules(cloud);
        let directs: Vec<Ipv4Net> = all
            .iter()
            .filter(|(_, kind)| *kind == OutboundKind::Direct)
            .filter_map(|(net, _)| as_safe_direct_v4(*net))
            .collect();
        let mut out = Vec::new();
        for (net, kind) in all {
            if matches!(kind, OutboundKind::Tunnel | OutboundKind::Reject)
                && let Some(tun) = as_safe_v4(net)
                && directs.iter().any(|d| ipv4_nests(*d, tun))
            {
                let s = tun.to_string();
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        }
        out
    }

    fn effective_ip_cidr_rules(
        &self,
        cloud: &[crate::cloud_rules::CloudDomainRule],
    ) -> Vec<(IpNet, OutboundKind)> {
        let mut rules = self.ip_cidr_rules();
        if self.sync_cloud {
            for r in cloud {
                if r.kind == crate::cloud_rules::CloudRuleKind::IpCidr
                    && let Ok(net) = r.payload.parse::<IpNet>()
                {
                    rules.push((net.trunc(), self.outbound_kind(r.engine_outbound())));
                }
            }
        }
        rules
    }

    fn ip_cidr_rules(&self) -> Vec<(IpNet, OutboundKind)> {
        self.rules
            .iter()
            .filter_map(|r| match r {
                crate::rule::RuleSpec::IpCidr { cidr, outbound } => {
                    let net: IpNet = cidr.parse().ok()?;
                    Some((net, self.outbound_kind(outbound)))
                }
                _ => None,
            })
            .collect()
    }

    fn outbound_kind(&self, name: &str) -> OutboundKind {
        if let Some(ob) = self
            .outbounds
            .iter()
            .find(|o| o.name.eq_ignore_ascii_case(name))
        {
            return ob.kind;
        }
        match name.to_ascii_uppercase().as_str() {
            "DIRECT" => OutboundKind::Direct,
            "REJECT" | "BLOCK" => OutboundKind::Reject,
            _ => OutboundKind::Tunnel,
        }
    }
}

fn as_safe_v4(net: IpNet) -> Option<Ipv4Net> {
    let IpNet::V4(n) = net else {
        return None;
    };
    let p = n.prefix_len();
    if !(8..=32).contains(&p) {
        return None;
    }
    let ip = n.network();
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.octets()[0] >= 240 {
        return None;
    }
    Ipv4Net::new(ip, p).ok()
}

fn as_safe_direct_v4(net: IpNet) -> Option<Ipv4Net> {
    let n = as_safe_v4(net)?;
    let fake_ip = Ipv4Net::new_assert(std::net::Ipv4Addr::new(198, 18, 0, 0), 15);
    let tun_p2p = Ipv4Net::new_assert(std::net::Ipv4Addr::new(10, 8, 0, 0), 30);
    // Never install an off-TUN kernel route that lies inside Fake-IP or directly overrides utun p2p.
    if fake_ip.contains(&n) || (n.prefix_len() >= 16 && ipv4_nests(n, tun_p2p)) {
        return None;
    }
    Some(n)
}

fn format_safe_direct_v4(net: IpNet) -> Option<String> {
    as_safe_direct_v4(net).map(|n| n.to_string())
}

fn ipv4_nests(a: Ipv4Net, b: Ipv4Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_roundtrips_yaml() {
        let yaml = serde_yaml::to_string(&Config::example()).unwrap();
        let back = Config::from_yaml_str(&yaml).unwrap();
        assert_eq!(back.mode, Mode::Rule);
        assert_eq!(back.default_outbound.as_deref(), Some("TUNNEL"));
        assert_eq!(back.rules.len(), 7);
    }

    #[test]
    fn loads_cidr_key_as_ip_cidr_alias() {
        // Hand-written rules.yaml used `cidr:`; the engine only accepted `ip-cidr:`.
        let yaml = r#"
mode: rule
default_outbound: TUNNEL
outbounds:
  - name: DIRECT
    type: direct
  - name: TUNNEL
    type: tunnel
rules:
  - cidr: 10.0.0.0/8
    outbound: DIRECT
  - cidr: 172.16.0.0/12
    outbound: DIRECT
  - geoip: CN
    outbound: DIRECT
"#;
        let cfg = Config::from_yaml_str(yaml).expect("cidr: alias must parse");
        assert_eq!(cfg.rules.len(), 3);
        assert_eq!(cfg.default_outbound.as_deref(), Some("TUNNEL"));
    }

    #[test]
    fn parses_use_system_dns() {
        let yaml = r#"
mode: rule
outbounds:
  - name: DIRECT
    type: direct
    use_system_dns: true
  - name: TUNNEL
    type: tunnel
    dns_server: 8.8.8.8
dns:
  default:
    use_system: true
"#;
        let cfg = Config::from_yaml_str(yaml).unwrap();
        assert!(cfg.outbounds[0].use_system_dns);
        assert!(cfg.dns.default.use_system);
        assert!(cfg.outbounds[0].dns_server.is_none());
    }

    #[test]
    fn capture_direct_cidrs_from_example() {
        let cidrs = Config::example().capture_direct_cidrs();
        assert!(cidrs.contains(&"10.0.0.0/8".into()));
        assert!(cidrs.contains(&"172.16.0.0/12".into()));
        assert!(cidrs.contains(&"192.168.0.0/16".into()));
        assert!(cidrs.contains(&"169.254.0.0/16".into()));
        assert!(Config::example().capture_exception_cidrs().is_empty());
    }

    #[test]
    fn capture_exception_cidrs_overlap_direct_bypass() {
        let yaml = r#"
mode: rule
outbounds:
  - name: DIRECT
    type: direct
  - name: TUNNEL
    type: tunnel
  - name: REJECT
    type: reject
rules:
  - ip-cidr: 192.168.0.0/16
    outbound: DIRECT
  - ip-cidr: 192.168.0.104/32
    outbound: TUNNEL
  - ip-cidr: 10.0.0.0/8
    outbound: TUNNEL
  - ip-cidr: 8.8.8.8/32
    outbound: TUNNEL
"#;
        let cfg = Config::from_yaml_str(yaml).unwrap();
        assert_eq!(
            cfg.capture_direct_cidrs(),
            vec!["192.168.0.0/16".to_string()]
        );
        assert_eq!(
            cfg.capture_exception_cidrs(),
            vec!["192.168.0.104/32".to_string()]
        );
    }

    #[test]
    fn capture_skips_split_default_and_unspecified() {
        let yaml = r#"
mode: rule
outbounds:
  - name: DIRECT
    type: direct
rules:
  - ip-cidr: 0.0.0.0/1
    outbound: DIRECT
  - ip-cidr: 0.0.0.0/0
    outbound: DIRECT
  - ip-cidr: 0.0.0.0/8
    outbound: DIRECT
"#;
        let cfg = Config::from_yaml_str(yaml).unwrap();
        assert!(cfg.capture_direct_cidrs().is_empty());
    }

    #[test]
    fn loads_custom_domain_rule() {
        let yaml = r#"
mode: rule
default_outbound: DIRECT
outbounds:
  - name: DIRECT
    type: direct
  - name: TUNNEL
    type: tunnel
rules:
  - domain: tunnel.fixture.test
    outbound: TUNNEL
"#;
        let cfg = Config::from_yaml_str(yaml).unwrap();
        assert_eq!(cfg.rules.len(), 1);
    }
}
