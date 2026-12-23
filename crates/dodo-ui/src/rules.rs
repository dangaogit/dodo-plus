pub use dodo_bridge::rules::*;

use crate::i18n::Locale;
use dodo_bridge::control::{CloudRuleInfo, DnsLogEntry};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RuleSourceFilter {
    #[default]
    All,
    Custom,
    Cloud,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DnsOutboundFilter {
    #[default]
    All,
    Tunnel,
    Direct,
}

impl DnsOutboundFilter {
    pub fn matches(self, entry: &DnsLogEntry) -> bool {
        let out = &entry.outbound;
        match self {
            Self::All => true,
            Self::Direct => out.eq_ignore_ascii_case("DIRECT"),
            Self::Tunnel => {
                out.eq_ignore_ascii_case("TUNNEL")
                    || out.eq_ignore_ascii_case("PROXY")
                    || (entry.via_tunnel
                        && !out.eq_ignore_ascii_case("DIRECT")
                        && !out.eq_ignore_ascii_case("REJECT"))
            }
        }
    }
}

pub(crate) fn filter_dns(
    entries: Vec<DnsLogEntry>,
    filter: DnsOutboundFilter,
    query: &str,
) -> Vec<DnsLogEntry> {
    let q = query.trim().to_ascii_lowercase();
    entries
        .into_iter()
        .filter(|e| {
            filter.matches(e)
                && (q.is_empty()
                    || [
                        e.name.as_str(),
                        &e.suffix,
                        &e.ip,
                        &e.outbound,
                        e.country.as_deref().unwrap_or_default(),
                    ]
                    .iter()
                    .any(|s| s.to_ascii_lowercase().contains(&q)))
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RuleSource {
    Cloud,
    Custom,
    Default,
}

impl RuleSource {
    pub fn from_rpc(source: Option<&str>, pinned: bool) -> Self {
        match source {
            Some("cloud") => Self::Cloud,
            Some("custom") => Self::Custom,
            _ if pinned => Self::Custom,
            _ => Self::Default,
        }
    }

    pub fn label(self, locale: Locale) -> &'static str {
        match self {
            Self::Cloud => locale.pick("云端", "Cloud"),
            Self::Custom => locale.pick("自定义", "Custom"),
            Self::Default => locale.pick("默认", "Default"),
        }
    }
}

// Only local rows carry a deletion key. Cloud rows never enter the writable YAML model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RuleRow {
    pub local_id: Option<String>,
    pub kind: String,
    pub payload: String,
    pub policy: RulePolicy,
}

impl RuleRow {
    pub fn source(&self) -> RuleSource {
        if self.local_id.is_some() {
            RuleSource::Custom
        } else {
            RuleSource::Cloud
        }
    }
}

impl From<UiRule> for RuleRow {
    fn from(r: UiRule) -> Self {
        Self {
            local_id: Some(r.id),
            kind: r.kind.as_tag().into(),
            payload: r.payload,
            policy: r.policy,
        }
    }
}

pub(crate) fn visible_rules(
    custom: Vec<UiRule>,
    cloud: Vec<CloudRuleInfo>,
    sync_cloud: bool,
    filter: RuleSourceFilter,
    query: &str,
) -> Vec<(usize, RuleRow)> {
    let q = query.trim().to_ascii_lowercase();
    let (specific, fallback): (Vec<_>, Vec<_>) = custom
        .into_iter()
        .partition(|r| !matches!(r.kind, RuleKind::GeoIp | RuleKind::Match));
    let shared = sync_cloud
        .then_some(cloud)
        .into_iter()
        .flatten()
        .map(|r| RuleRow {
            local_id: None,
            kind: r.kind,
            payload: r.payload,
            policy: RulePolicy::parse(&r.policy),
        });
    specific
        .into_iter()
        .map(RuleRow::from)
        .chain(shared)
        .chain(fallback.into_iter().map(RuleRow::from))
        .enumerate()
        .filter(|(_, r)| {
            let source = r.source();
            let selected = match filter {
                RuleSourceFilter::All => true,
                RuleSourceFilter::Custom => source == RuleSource::Custom,
                RuleSourceFilter::Cloud => source == RuleSource::Cloud,
            };
            selected
                && (q.is_empty()
                    || [
                        r.payload.as_str(),
                        &r.kind,
                        r.policy.as_clash(),
                        match r.policy {
                            RulePolicy::Proxy => "代理 tunnel",
                            RulePolicy::Direct => "直连",
                            RulePolicy::Reject => "拒绝",
                        },
                        source.label(Locale::Zh),
                        source.label(Locale::En),
                    ]
                    .iter()
                    .any(|s| s.to_ascii_lowercase().contains(&q)))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_outbound_and_keyword_are_intersected() {
        use DnsOutboundFilter::*;
        let entries: Vec<DnsLogEntry> = [
            ("www.baidu.com", "direct", true),
            ("api2.cursor.sh", "Tunnel", false),
            ("api.example", "pRoXy", false),
            ("blocked.example", "REJECT", true),
            ("other.example", "unknown", true),
        ]
        .into_iter()
        .map(|(name, outbound, via_tunnel)| {
            serde_json::from_value(serde_json::json!({
                "name": name, "suffix": "example", "ip": "192.0.2.1", "country": "CN",
                "outbound": outbound, "via_tunnel": via_tunnel, "upstream": "", "via": "",
                "hits": 1, "last_unix": 0,
            }))
            .unwrap()
        })
        .collect();
        let names = |filter, query| {
            filter_dns(entries.clone(), filter, query)
                .into_iter()
                .map(|e| e.name)
                .collect::<Vec<_>>()
        };
        assert_eq!(names(All, "").len(), 5);
        assert_eq!(names(All, "reject"), ["blocked.example"]);
        assert_eq!(
            names(Tunnel, ""),
            ["api2.cursor.sh", "api.example", "other.example"]
        );
        assert_eq!(names(Tunnel, " API "), ["api2.cursor.sh", "api.example"]);
        assert_eq!(names(Direct, "cn"), ["www.baidu.com"]);
        assert!(names(Direct, "cursor").is_empty());
        assert!(names(Tunnel, "baidu").is_empty());
    }

    #[test]
    fn explicit_cloud_source_precedes_pin_fallback() {
        assert_eq!(RuleSource::from_rpc(Some("cloud"), true), RuleSource::Cloud);
        assert_eq!(RuleSource::from_rpc(None, true), RuleSource::Custom);
        assert_eq!(RuleSource::from_rpc(Some("custom"), false), RuleSource::Custom);
        assert_eq!(RuleSource::from_rpc(Some("default"), false), RuleSource::Default);
        assert_eq!(RuleSource::from_rpc(None, false), RuleSource::Default);
    }
}
