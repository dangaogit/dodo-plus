//! Discover the DHCP-assigned resolver (not the hijacked 127.0.0.1 stub).

#[cfg(all(unix, not(target_os = "android")))]
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use dodo_core::normalize_dns_server;
use tracing::info;

const CACHE_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemResolvers {
    pub primary: String,
    pub fallbacks: Vec<String>,
}

impl SystemResolvers {
    fn from_list(ips: Vec<String>) -> Option<Self> {
        let mut iter = ips.into_iter();
        let primary = iter.next()?;
        Some(Self {
            primary,
            fallbacks: iter.collect(),
        })
    }
}

enum Source {
    Probe(Instant),
    Platform,
}

struct Cache {
    source: Source,
    value: Option<SystemResolvers>,
}

fn cache() -> &'static Mutex<Option<Cache>> {
    static CACHE: Mutex<Option<Cache>> = Mutex::new(None);
    &CACHE
}

fn domestic_resolvers() -> SystemResolvers {
    SystemResolvers {
        primary: "223.5.5.5:53".into(),
        fallbacks: vec!["119.29.29.29:53".into()],
    }
}

/// Replace the physical network's IPv4 resolvers until the next update or clear.
/// An explicitly empty list suppresses host probes even when fallback is disabled.
pub fn set_platform_resolvers(ips: Vec<String>, fallback_domestic_on_empty: bool) {
    let value = SystemResolvers::from_list(collect_resolvers(ips))
        .or_else(|| fallback_domestic_on_empty.then(domestic_resolvers));
    *cache().lock().unwrap_or_else(|e| e.into_inner()) = Some(Cache {
        source: Source::Platform,
        value,
    });
}

pub fn clear_platform_resolvers() {
    let mut g = cache().lock().unwrap_or_else(|e| e.into_inner());
    if g.as_ref()
        .is_some_and(|c| matches!(c.source, Source::Platform))
    {
        *g = None;
    }
}

/// Cached DHCP/system resolver `host:port`. Override: `DODO_SYSTEM_DNS`.
pub fn discover() -> Option<String> {
    discover_resolvers().map(|r| r.primary)
}

fn resolver_override() -> Option<Vec<String>> {
    let raw = std::env::var("DODO_SYSTEM_DNS").ok()?;
    let text = raw.trim();
    (!text.is_empty()).then(|| parse_dhcp_nameserver_list(text))
}

/// Primary plus extra DHCP nameservers (e.g. router + `223.5.5.5`).
pub fn discover_resolvers() -> Option<SystemResolvers> {
    if let Some(servers) = resolver_override() {
        return SystemResolvers::from_list(servers);
    }
    // Hold the lock across probe so a connect-time burst runs `ipconfig` once.
    let mut g = cache().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(c) = g.as_ref() {
        match c.source {
            Source::Probe(at) if at.elapsed() >= CACHE_TTL => {}
            _ => return c.value.clone(),
        }
    }
    let value = probe_resolvers();
    let changed = g.as_ref().map(|c| c.value != value).unwrap_or(true);
    *g = Some(Cache {
        source: Source::Probe(Instant::now()),
        value: value.clone(),
    });
    drop(g);
    if changed {
        if let Some(ref r) = value {
            if r.fallbacks.is_empty() {
                info!(server = %r.primary, "system/DHCP DNS discovered");
            } else {
                info!(
                    server = %r.primary,
                    fallbacks = ?r.fallbacks,
                    "system/DHCP DNS discovered"
                );
            }
        }
    }
    value
}

/// Respect explicit DNS overrides for hedged queries too, without probing.
pub fn cached_fallbacks() -> Vec<String> {
    if let Some(servers) = resolver_override() {
        return servers.into_iter().skip(1).collect();
    }
    cache()
        .lock()
        .ok()
        .and_then(|g| {
            g.as_ref()
                .and_then(|c| c.value.as_ref().map(|r| r.fallbacks.clone()))
        })
        .unwrap_or_default()
}

pub fn invalidate() {
    let mut g = cache().lock().unwrap_or_else(|e| e.into_inner());
    if g.as_ref()
        .is_some_and(|c| matches!(c.source, Source::Probe(_)))
    {
        *g = None;
    }
}

#[cfg(any(windows, target_os = "android"))]
fn probe_resolvers() -> Option<SystemResolvers> {
    Some(domestic_resolvers())
}

#[cfg(all(unix, not(target_os = "android")))]
fn probe_resolvers() -> Option<SystemResolvers> {
    let iface = default_iface()?;
    let mut ips = Vec::new();
    if let Some(out) = run_capture("ipconfig", &["getoption", &iface, "domain_name_server"]) {
        merge_nameservers(&mut ips, parse_dhcp_nameserver_list(&out));
    }
    if let Some(out) = run_capture("ipconfig", &["getpacket", &iface]) {
        merge_nameservers(&mut ips, parse_dhcp_nameserver_list(&out));
    }
    SystemResolvers::from_list(ips)
}

#[cfg(any(all(unix, not(target_os = "android")), test))]
fn merge_nameservers(dst: &mut Vec<String>, extra: Vec<String>) {
    for s in extra {
        if !dst.contains(&s) {
            dst.push(s);
        }
    }
}

#[cfg(all(unix, not(target_os = "android")))]
fn default_iface() -> Option<String> {
    if let Ok(name) = std::env::var("DODO_BIND_IFACE") {
        if !name.trim().is_empty() {
            return Some(name.trim().to_string());
        }
    }
    let out = run_capture("/sbin/route", &["-n", "get", "default"])
        .or_else(|| run_capture("route", &["-n", "get", "default"]))?;
    crate::direct_bind::parse_default_iface(&out).map(str::to_string)
}

#[cfg(all(unix, not(target_os = "android")))]
fn run_capture(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// First usable nameserver from `ipconfig getoption` / `getpacket` output.
pub fn parse_dhcp_nameservers(text: &str) -> Option<String> {
    parse_dhcp_nameserver_list(text).into_iter().next()
}

/// All usable nameservers, in the order DHCP listed them.
pub fn parse_dhcp_nameserver_list(text: &str) -> Vec<String> {
    // `ipconfig getpacket` dumps yiaddr / router / subnet_mask too. Those are
    // not resolvers — hedge would query this Mac (`yiaddr`) on :53.
    if let Some(from_field) = ipv4s_on_named_line(text, "domain_name_server") {
        return collect_resolvers(from_field);
    }
    collect_resolvers(ipv4_tokens(text))
}

fn collect_resolvers(tokens: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for token in tokens {
        let token = token.trim();
        if !is_usable_resolver(token) {
            continue;
        }
        let n = normalize_dns_server(token);
        if !out.contains(&n) {
            out.push(n);
        }
    }
    out
}

/// IPv4 tokens on lines whose first field is `key` (e.g. `domain_name_server`).
fn ipv4s_on_named_line(text: &str, key: &str) -> Option<Vec<String>> {
    let mut ips = Vec::new();
    let mut found = false;
    for line in text.lines() {
        let t = line.trim_start();
        if !t.starts_with(key) {
            continue;
        }
        let rest = &t[key.len()..];
        let ok_boundary = rest.is_empty()
            || rest.starts_with(|c: char| c == ' ' || c == '\t' || c == ':' || c == '(');
        if !ok_boundary {
            continue;
        }
        found = true;
        for tok in ipv4_tokens(t) {
            if !ips.contains(&tok) {
                ips.push(tok);
            }
        }
    }
    found.then_some(ips)
}

fn ipv4_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_ascii_digit() || ch == '.' {
            cur.push(ch);
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn is_usable_resolver(ip: &str) -> bool {
    let Ok(addr) = ip.parse::<std::net::Ipv4Addr>() else {
        return false;
    };
    !addr.is_unspecified() && !addr.is_loopback() && !addr.is_multicast() && !addr.is_broadcast()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_updates_replace_cached_dns_until_cleared() {
        let before = discover_resolvers();
        set_platform_resolvers(
            vec![
                "192.168.1.1".into(),
                "10.0.0.2".into(),
                "192.168.1.1".into(),
                "224.0.0.1".into(),
                "255.255.255.255".into(),
            ],
            true,
        );
        invalidate();
        if let Some(servers) = resolver_override() {
            // Hosts with an explicit override must never mix in platform fallbacks.
            let expected = SystemResolvers::from_list(servers);
            assert_eq!(discover_resolvers(), expected);
            assert_eq!(
                cached_fallbacks(),
                expected.map(|r| r.fallbacks).unwrap_or_default()
            );
            clear_platform_resolvers();
            return;
        }
        assert_eq!(discover().as_deref(), Some("192.168.1.1:53"));
        assert_eq!(cached_fallbacks(), ["10.0.0.2:53"]);

        set_platform_resolvers(vec!["127.0.0.1".into(), "0.0.0.0".into()], true);
        assert_eq!(discover().as_deref(), Some("223.5.5.5:53"));
        assert_eq!(cached_fallbacks(), ["119.29.29.29:53"]);

        set_platform_resolvers(vec![], false);
        assert_eq!(discover_resolvers(), None);
        assert!(cached_fallbacks().is_empty());
        clear_platform_resolvers();
        assert_eq!(discover_resolvers(), before);
    }

    #[test]
    fn parses_ipconfig_getoption_single() {
        assert_eq!(
            parse_dhcp_nameservers("192.168.0.101\n"),
            Some("192.168.0.101:53".into())
        );
    }

    #[test]
    fn parses_ipconfig_getpacket_mult() {
        let pkt = "domain_name_server (ip_mult): {192.168.0.101, 223.5.5.5}\n";
        assert_eq!(parse_dhcp_nameservers(pkt), Some("192.168.0.101:53".into()));
        assert_eq!(
            parse_dhcp_nameserver_list(pkt),
            vec!["192.168.0.101:53".to_string(), "223.5.5.5:53".to_string()]
        );
    }

    #[test]
    fn getpacket_dump_ignores_yiaddr_router_and_mask() {
        // macOS `ipconfig getpacket` sample: yiaddr is the host IP, not a DNS resolver.
        let pkt = "\
op = BOOTREPLY
yiaddr = 192.168.1.165
siaddr = 0.0.0.0
subnet_mask (ip): 255.255.255.0
router (ip_mult): {192.168.1.1}
domain_name_server (ip_mult): {192.168.0.101, 223.5.5.5}
server_identifier (ip): 192.168.1.1
";
        assert_eq!(
            parse_dhcp_nameserver_list(pkt),
            vec!["192.168.0.101:53".to_string(), "223.5.5.5:53".to_string()]
        );
    }

    #[test]
    fn skips_loopback_hijack() {
        assert_eq!(parse_dhcp_nameservers("127.0.0.1\n"), None);
        assert_eq!(
            parse_dhcp_nameservers("127.0.0.1 192.168.1.1\n"),
            Some("192.168.1.1:53".into())
        );
        assert_eq!(
            parse_dhcp_nameserver_list("127.0.0.1 192.168.1.1, 223.5.5.5"),
            vec!["192.168.1.1:53".to_string(), "223.5.5.5:53".to_string()]
        );
    }

    #[test]
    fn from_list_splits_primary_and_fallbacks() {
        let r = SystemResolvers::from_list(vec!["192.168.0.101:53".into(), "223.5.5.5:53".into()])
            .unwrap();
        assert_eq!(r.primary, "192.168.0.101:53");
        assert_eq!(r.fallbacks, vec!["223.5.5.5:53".to_string()]);
    }

    #[test]
    fn merge_keeps_first_seen_order() {
        let mut ips = Vec::new();
        merge_nameservers(&mut ips, vec!["192.168.0.101:53".into()]);
        merge_nameservers(
            &mut ips,
            vec!["192.168.0.101:53".into(), "223.5.5.5:53".into()],
        );
        assert_eq!(
            ips,
            vec!["192.168.0.101:53".to_string(), "223.5.5.5:53".to_string()]
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_ipconfig_probe_does_not_panic() {
        let _ = discover();
    }
}
