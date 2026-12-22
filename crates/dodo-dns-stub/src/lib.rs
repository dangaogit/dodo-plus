//! In-process DNS wire codec, static records and Fake-IP assignments.
//! Callers own forwarding and decide when to filter AAAA or return SERVFAIL.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::Mutex;

use anyhow::{Context, Result, bail};
use tracing::debug;

pub fn parse_record(s: &str) -> Result<(String, Ipv4Addr)> {
    let (name, ip) = s
        .split_once('=')
        .with_context(|| format!("record must be name=ip, got {s}"))?;
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() {
        bail!("empty name in record {s}");
    }
    let ip = Ipv4Addr::from_str(ip.trim()).with_context(|| format!("bad ip in {s}"))?;
    Ok((name, ip))
}

#[derive(Clone, Debug)]
pub enum Rdata {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Txt(String),
}

#[derive(Default)]
struct FakeAssignments {
    next: u32,
    by_name: HashMap<String, Ipv4Addr>,
    by_ip: Option<HashMap<Ipv4Addr, String>>,
}

/// Static answers take precedence over synthetic A records. Use lowercase
/// names without a trailing dot, as returned by the record and query handlers.
#[derive(Default)]
pub struct Zone {
    static_map: HashMap<String, Vec<Rdata>>,
    fake_base: Option<Ipv4Addr>,
    fake: Mutex<FakeAssignments>,
}

impl Zone {
    pub fn new() -> Self {
        Self::default()
    }

    /// Enable bidirectional assignments for embedded DNS and routing.
    pub fn with_fake_ip_base(base: Ipv4Addr) -> Self {
        Self {
            fake_base: Some(base),
            fake: Mutex::new(FakeAssignments {
                by_ip: Some(HashMap::new()),
                ..Default::default()
            }),
            ..Self::new()
        }
    }

    /// Preserve the standalone daemon's forward-only mapping across pool wraps.
    /// Called after loading static records, before serving queries.
    pub fn enable_forward_only_fake_ip(&mut self, base: Ipv4Addr) {
        self.fake_base = Some(base);
        self.fake = Mutex::default();
    }

    pub fn static_name_count(&self) -> usize {
        self.static_map.len()
    }

    pub fn reverse_lookup_fake_ip(&self, ip: Ipv4Addr) -> Option<String> {
        self.fake
            .lock()
            .expect("fake map")
            .by_ip
            .as_ref()?
            .get(&ip)
            .cloned()
    }

    pub fn insert(&mut self, name: String, rr: Rdata) {
        self.static_map.entry(name).or_default().push(rr);
    }

    pub fn lookup_a(&self, name: &str) -> Option<Ipv4Addr> {
        if let Some(list) = self.static_map.get(name) {
            for rr in list {
                if let Rdata::A(ip) = rr {
                    return Some(*ip);
                }
            }
        }
        let base = self.fake_base?;
        let mut fake = self.fake.lock().expect("fake map");
        if let Some(ip) = fake.by_name.get(name) {
            return Some(*ip);
        }
        // Preserve the daemon's address sequence. Recycle both indexes
        // together on wrap so a reused address has exactly one owner.
        let host = fake.next + 1;
        fake.next = host % 65_000;
        let o1 = base.octets()[0];
        let o2 = base.octets()[1];
        let o3 = ((host / 254) % 256) as u8;
        let o4 = ((host % 254) + 1) as u8;
        let ip = Ipv4Addr::new(o1, o2, o3, o4);
        if let Some(reverse) = &mut fake.by_ip
            && let Some(old) = reverse.insert(ip, name.to_owned())
        {
            fake.by_name.remove(&old);
        }
        fake.by_name.insert(name.to_owned(), ip);
        Some(ip)
    }

    pub fn lookup_aaaa(&self, name: &str) -> Option<Ipv6Addr> {
        self.static_map.get(name).and_then(|list| {
            list.iter().find_map(|rr| match rr {
                Rdata::Aaaa(ip) => Some(*ip),
                _ => None,
            })
        })
    }

    pub fn lookup_txt(&self, name: &str) -> Option<String> {
        self.static_map.get(name).and_then(|list| {
            list.iter().find_map(|rr| match rr {
                Rdata::Txt(s) => Some(s.clone()),
                _ => None,
            })
        })
    }
}

pub fn load_records_file(path: &std::path::Path, zone: &mut Zone) -> Result<()> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("read records-file {}", path.display()))?;
    for (lineno, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some((name, ip)) = line
            .split_once('=')
            .filter(|(n, _)| !n.trim().contains(char::is_whitespace))
        {
            // legacy name=ip
            let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
            let ip = Ipv4Addr::from_str(ip.trim())
                .with_context(|| format!("{}:{}: bad A {}", path.display(), lineno + 1, line))?;
            zone.insert(name, Rdata::A(ip));
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            bail!(
                "{}:{}: expected `name TYPE value`, got {line}",
                path.display(),
                lineno + 1
            );
        }
        let name = parts[0].trim_end_matches('.').to_ascii_lowercase();
        let ty = parts[1].to_ascii_uppercase();
        let value = parts[2..].join(" ");
        match ty.as_str() {
            "A" => {
                let ip = Ipv4Addr::from_str(&value)
                    .with_context(|| format!("{}:{}: bad A", path.display(), lineno + 1))?;
                zone.insert(name, Rdata::A(ip));
            }
            "AAAA" => {
                let ip = Ipv6Addr::from_str(&value)
                    .with_context(|| format!("{}:{}: bad AAAA", path.display(), lineno + 1))?;
                zone.insert(name, Rdata::Aaaa(ip));
            }
            "TXT" => {
                let txt = value.trim_matches('"').to_string();
                zone.insert(name, Rdata::Txt(txt));
            }
            other => bail!(
                "{}:{}: unsupported type {other} (A/AAAA/TXT)",
                path.display(),
                lineno + 1
            ),
        }
    }
    Ok(())
}

/// Negative answer with a synthetic root SOA and bounded negative TTL (RFC 2308).
pub fn build_nodata_response(query: &[u8]) -> Vec<u8> {
    let mut out = nxdomain_or_empty(query, 0);
    if out.len() < 12 {
        return out;
    }
    out[8..10].copy_from_slice(&1u16.to_be_bytes());
    out.push(0); // root owner
    out.extend_from_slice(&6u16.to_be_bytes()); // SOA
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    out.extend_from_slice(&60u32.to_be_bytes());
    out.extend_from_slice(&22u16.to_be_bytes());
    out.extend_from_slice(&[0, 0]); // root MNAME and RNAME
    for value in [1u32, 60, 60, 60, 60] {
        out.extend_from_slice(&value.to_be_bytes());
    }
    out
}

pub fn build_a_response(query: &[u8], ips: &[Ipv4Addr]) -> Vec<u8> {
    if query.len() < 12 {
        return nxdomain_or_empty(query, 2);
    }
    let Ok((_, _, _, qend)) = parse_question(query, 12) else {
        return nxdomain_or_empty(query, 2);
    };
    let mut out = Vec::with_capacity(query.len() + 16 * ips.len());
    out.extend_from_slice(&query[0..2]);
    let rd = query[2] & 0x01;
    out.push(0x84 | rd);
    out.push(0);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(ips.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&query[12..qend]);
    for ip in ips {
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&60u32.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ip.octets());
    }
    out
}

/// Collect A RDATA from a DNS response (handles name compression pointers).
pub fn extract_a_ips(pkt: &[u8]) -> Vec<Ipv4Addr> {
    if pkt.len() < 12 {
        return Vec::new();
    }
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    if ancount == 0 {
        return Vec::new();
    }
    let Ok((_, _, _, mut off)) = parse_question(pkt, 12) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for _ in 0..ancount {
        if let Some((next, ip)) = parse_a_rr(pkt, off) {
            if let Some(ip) = ip {
                out.push(ip);
            }
            off = next;
        } else {
            break;
        }
    }
    out
}

fn parse_a_rr(pkt: &[u8], mut off: usize) -> Option<(usize, Option<Ipv4Addr>)> {
    off = skip_name(pkt, off)?;
    if off + 10 > pkt.len() {
        return None;
    }
    let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
    let rdlen = u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]) as usize;
    off += 10;
    if off + rdlen > pkt.len() {
        return None;
    }
    let ip = if rtype == 1 && rdlen == 4 {
        Some(Ipv4Addr::new(
            pkt[off],
            pkt[off + 1],
            pkt[off + 2],
            pkt[off + 3],
        ))
    } else {
        None
    };
    Some((off + rdlen, ip))
}

fn skip_name(pkt: &[u8], mut off: usize) -> Option<usize> {
    loop {
        if off >= pkt.len() {
            return None;
        }
        let len = pkt[off] as usize;
        if len == 0 {
            return Some(off + 1);
        }
        if len >= 0xc0 {
            // compression pointer
            return if off + 1 < pkt.len() {
                Some(off + 2)
            } else {
                None
            };
        }
        off += 1 + len;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissAction {
    Noise,
    Junk,
    AaaaNodata,
    QueryClient,
    Forward,
}

fn is_plausible_qname(name: &str) -> bool {
    let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if n.is_empty() || n.len() > 253 {
        return false;
    }
    if n.contains("://") || n.contains('/') || n.contains(' ') || n.contains(':') {
        return false;
    }
    n.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// Classify normalized misses. AAAA filtering is an explicit caller policy.
/// For SVCB and HTTPS, use `build_nodata_response` for a cacheable negative answer.
pub fn miss_action(qname: &str, qtype: u16) -> MissAction {
    if is_local_noise(qname, qtype) {
        return MissAction::Noise;
    }
    if !is_plausible_qname(qname) {
        return MissAction::Junk;
    }
    // SVCB / HTTPS: NODATA so the browser uses outbound-aware A
    // instead of records forwarded to 1.1.1.1 via the TUN default route
    // (Safari HTTPS RRs otherwise steer CN sites onto foreign CNAMEs).
    if qtype == 64 || qtype == 65 {
        return MissAction::AaaaNodata;
    }
    if qtype == 1 {
        return MissAction::QueryClient;
    }
    MissAction::Forward
}

/// PTR / discovery queries that should not occupy TUN upstream slots.
fn is_local_noise(qname: &str, qtype: u16) -> bool {
    if qname.contains("._dns-sd.") || qname.ends_with(".local") {
        return true;
    }
    // PTR reverse for RFC1918 / link-local / CGNAT.
    if qtype == 12 && qname.ends_with(".in-addr.arpa") {
        return qname.contains(".168.192.")
            || qname.contains(".10.in-addr.arpa")
            || qname.contains(".254.169.")
            || qname.contains(".16.172.")
            || qname.contains(".17.172.")
            || qname.contains(".18.172.")
            || qname.contains(".19.172.")
            || qname.contains(".0.0.10.");
    }
    false
}

#[derive(Debug)]
pub enum LocalAnswer {
    Packet(Vec<u8>),
    Miss { qname: String, qtype: u16 },
}

/// Minimal response with given rcode (copies question from query).
pub fn nxdomain_or_empty(pkt: &[u8], rcode: u8) -> Vec<u8> {
    if pkt.len() < 12 {
        return vec![0, 0, 0x84, rcode, 0, 0, 0, 0, 0, 0, 0, 0];
    }
    let mut out = Vec::with_capacity(pkt.len());
    out.extend_from_slice(&pkt[0..2]);
    let rd = pkt[2] & 0x01;
    out.push(0x84 | rd);
    out.push(rcode);
    out.extend_from_slice(&pkt[4..6]); // qdcount
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // an/ns/ar = 0
    // Best-effort: copy rest of query as question section.
    if let Ok((_, _, _, qend)) = parse_question(pkt, 12) {
        out.extend_from_slice(&pkt[12..qend]);
    }
    out
}

pub fn handle_query(pkt: &[u8], zone: &Zone) -> Result<LocalAnswer> {
    if pkt.len() < 12 {
        bail!("truncated header");
    }
    let id = &pkt[0..2];
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        bail!("no questions");
    }

    let (qname, qtype, qclass, qend) = parse_question(pkt, 12)?;
    let name_key = qname.trim_end_matches('.').to_ascii_lowercase();

    let answer = if qclass == 1 {
        match qtype {
            1 => zone.lookup_a(&name_key).map(Rdata::A),
            28 => zone.lookup_aaaa(&name_key).map(Rdata::Aaaa),
            16 => zone.lookup_txt(&name_key).map(Rdata::Txt),
            _ => None,
        }
    } else {
        None
    };

    let Some(answer) = answer else {
        return Ok(LocalAnswer::Miss {
            qname: name_key,
            qtype,
        });
    };

    let mut out = Vec::with_capacity(pkt.len() + 64);
    out.extend_from_slice(id);
    let rd = pkt[2] & 0x01;
    out.push(0x84 | rd);
    out.push(0); // NOERROR
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&pkt[12..qend]);

    match answer {
        Rdata::A(ip) => {
            out.extend_from_slice(&[0xc0, 0x0c]);
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&60u32.to_be_bytes());
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&ip.octets());
            debug!(qname = %name_key, %ip, "A answer");
        }
        Rdata::Aaaa(ip) => {
            out.extend_from_slice(&[0xc0, 0x0c]);
            out.extend_from_slice(&28u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&60u32.to_be_bytes());
            out.extend_from_slice(&16u16.to_be_bytes());
            out.extend_from_slice(&ip.octets());
            debug!(qname = %name_key, %ip, "AAAA answer");
        }
        Rdata::Txt(txt) => {
            let bytes = txt.as_bytes();
            if bytes.len() > 255 {
                bail!("TXT too long");
            }
            out.extend_from_slice(&[0xc0, 0x0c]);
            out.extend_from_slice(&16u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&60u32.to_be_bytes());
            let rdlen = (1 + bytes.len()) as u16;
            out.extend_from_slice(&rdlen.to_be_bytes());
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
            debug!(qname = %name_key, txt = %txt, "TXT answer");
        }
    }

    Ok(LocalAnswer::Packet(out))
}

/// Decode the question at `off` (normally 12), returning the absolute name
/// with trailing dot, type, class and first offset after the question.
pub fn parse_question(pkt: &[u8], mut off: usize) -> Result<(String, u16, u16, usize)> {
    let mut labels = Vec::new();
    loop {
        if off >= pkt.len() {
            bail!("truncated name");
        }
        let len = pkt[off] as usize;
        off += 1;
        if len == 0 {
            break;
        }
        if len & 0xc0 == 0xc0 {
            bail!("compressed qname unsupported in stub request");
        }
        if off + len > pkt.len() {
            bail!("truncated label");
        }
        labels.push(
            std::str::from_utf8(&pkt[off..off + len])
                .context("label utf8")?
                .to_string(),
        );
        off += len;
    }
    if off + 4 > pkt.len() {
        bail!("truncated type/class");
    }
    let qtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
    let qclass = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
    off += 4;
    let qname = if labels.is_empty() {
        ".".into()
    } else {
        format!("{}.", labels.join("."))
    };
    Ok((qname, qtype, qclass, off))
}

#[cfg(test)]
mod test_query;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_query::encode_query;
    use std::path::PathBuf;

    #[test]
    fn fake_ip_reverse_lookup_only_tracks_synthetic_answers() {
        let mut zone = Zone::with_fake_ip_base(Ipv4Addr::new(198, 18, 0, 0));
        zone.insert("static.test".into(), Rdata::A(Ipv4Addr::LOCALHOST));
        assert_eq!(zone.lookup_a("static.test"), Some(Ipv4Addr::LOCALHOST));
        assert_eq!(zone.reverse_lookup_fake_ip(Ipv4Addr::LOCALHOST), None);
        let query = encode_query("Mixed.Example", 1);
        let reply = packet(handle_query(&query, &zone).unwrap());
        let ip = zone.lookup_a("mixed.example").unwrap();
        assert_eq!(extract_a_ips(&reply), [ip]);
        assert_eq!(ip, Ipv4Addr::new(198, 18, 0, 2));
        assert_ne!(zone.lookup_a("other.example"), Some(ip));
        assert_eq!(
            zone.reverse_lookup_fake_ip(ip).as_deref(),
            Some("mixed.example")
        );

        zone.fake.lock().unwrap().next = 0;
        assert_eq!(zone.lookup_a("new.example"), Some(ip));
        assert_eq!(
            zone.reverse_lookup_fake_ip(ip).as_deref(),
            Some("new.example")
        );
        assert_ne!(zone.lookup_a("mixed.example"), Some(ip));
    }

    #[test]
    fn standalone_fake_ip_keeps_original_answers_after_wrap() {
        let mut zone = Zone::new();
        zone.enable_forward_only_fake_ip(Ipv4Addr::new(198, 18, 0, 0));
        let first = zone.lookup_a("first.test").unwrap();
        zone.fake.lock().unwrap().next = 64_999;
        zone.lookup_a("last.test").unwrap();
        assert_eq!(zone.lookup_a("wrapped.test"), Some(first));
        assert_eq!(zone.lookup_a("first.test"), Some(first));
        assert_eq!(zone.reverse_lookup_fake_ip(first), None);
    }

    #[test]
    fn filtered_aaaa_https_and_svcb_have_negative_soa() {
        for qtype in [28, 65, 64] {
            let query = encode_query("filtered.example", qtype);
            let answer = build_nodata_response(&query);
            assert_eq!(
                &answer[..12],
                &[0x12, 0x34, 0x85, 0, 0, 1, 0, 0, 0, 1, 0, 0]
            );
            assert_eq!(&answer[12..query.len()], &query[12..]);
            let soa = &answer[query.len()..];
            assert_eq!(soa.len(), 33);
            assert_eq!(&soa[..13], &[0, 0, 6, 0, 1, 0, 0, 0, 60, 0, 22, 0, 0]);
            assert_eq!(&soa[29..], &60u32.to_be_bytes());
        }
    }

    #[test]
    fn holding_servfail_preserves_id_and_question_without_answers() {
        let query = encode_query("holding.example", 1);
        let reply = nxdomain_or_empty(&query, 2);
        assert_eq!(&reply[..12], &[0x12, 0x34, 0x85, 2, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&reply[12..], &query[12..]);
        assert!(extract_a_ips(&reply).is_empty());
    }

    fn packet(ans: LocalAnswer) -> Vec<u8> {
        match ans {
            LocalAnswer::Packet(p) => p,
            LocalAnswer::Miss { qname, qtype } => {
                panic!("expected packet, got Miss {qname} qtype={qtype}")
            }
        }
    }

    #[test]
    fn answers_known_a() {
        let mut zone = Zone::new();
        zone.insert(
            "example.com".into(),
            Rdata::A(Ipv4Addr::new(93, 184, 216, 34)),
        );
        let q = encode_query("example.com", 1);
        let resp = packet(handle_query(&q, &zone).unwrap());
        assert_eq!(resp[3] & 0x0f, 0);
        assert_eq!(&resp[resp.len() - 4..], &[93, 184, 216, 34]);
    }

    #[test]
    fn fake_ip_assigns() {
        let zone = Zone::with_fake_ip_base(Ipv4Addr::new(198, 18, 0, 0));
        let q = encode_query("unknown.fake.test", 1);
        let resp = packet(handle_query(&q, &zone).unwrap());
        assert_eq!(resp[3] & 0x0f, 0);
        assert_eq!(resp[resp.len() - 4], 198);
        assert_eq!(resp[resp.len() - 3], 18);
        let resp2 = packet(handle_query(&q, &zone).unwrap());
        assert_eq!(&resp[resp.len() - 4..], &resp2[resp2.len() - 4..]);
    }

    #[test]
    fn extract_a_from_local_answer() {
        let mut zone = Zone::new();
        zone.insert("pave.test".into(), Rdata::A(Ipv4Addr::new(9, 9, 9, 9)));
        let resp = packet(handle_query(&encode_query("pave.test", 1), &zone).unwrap());
        assert_eq!(extract_a_ips(&resp), vec![Ipv4Addr::new(9, 9, 9, 9)]);
    }

    #[test]
    fn unknown_is_miss_for_forward() {
        let zone = Zone::new();
        let q = encode_query("www.google.com", 1);
        match handle_query(&q, &zone).unwrap() {
            LocalAnswer::Miss { qname, qtype } => {
                assert_eq!(qname, "www.google.com");
                assert_eq!(qtype, 1);
            }
            LocalAnswer::Packet(_) => panic!("expected Miss"),
        }
    }

    #[test]
    fn local_noise_skips_bonjour_and_rfc1918_ptr() {
        assert!(is_local_noise(
            "lb._dns-sd._udp.0.12.168.192.in-addr.arpa",
            12
        ));
        assert!(is_local_noise("165.12.168.192.in-addr.arpa", 12));
        assert!(is_local_noise("1.0.8.10.in-addr.arpa", 12));
        assert!(!is_local_noise("baidu.com", 1));
        assert!(!is_local_noise("8.8.8.8.in-addr.arpa", 12));
    }

    #[test]
    fn miss_action_drops_junk_and_aaaa() {
        assert_eq!(
            miss_action("https://us.l.qq.com/exapp", 1),
            MissAction::Junk
        );
        assert_eq!(miss_action("www.google.com", 28), MissAction::Forward);
        assert_eq!(
            miss_action("aflow.dingtalk.com", 65),
            MissAction::AaaaNodata
        );
        assert_eq!(
            miss_action("aflow.dingtalk.com", 64),
            MissAction::AaaaNodata
        );
        assert_eq!(miss_action("www.google.com", 1), MissAction::QueryClient);
        assert_eq!(miss_action("lb._dns-sd._udp.local", 12), MissAction::Noise);
    }

    #[test]
    fn answers_aaaa_and_txt() {
        let mut zone = Zone::new();
        zone.insert(
            "v6.test".into(),
            Rdata::Aaaa(Ipv6Addr::from_str("2001:db8::1").unwrap()),
        );
        zone.insert("t.test".into(), Rdata::Txt("hi".into()));
        let resp = packet(handle_query(&encode_query("v6.test", 28), &zone).unwrap());
        assert_eq!(resp[3] & 0x0f, 0);
        assert_eq!(
            &resp[resp.len() - 16..],
            &Ipv6Addr::from_str("2001:db8::1").unwrap().octets()
        );
        let resp = packet(handle_query(&encode_query("t.test", 16), &zone).unwrap());
        assert_eq!(resp[3] & 0x0f, 0);
        assert_eq!(resp[resp.len() - 3], 2);
        assert_eq!(&resp[resp.len() - 2..], b"hi");
    }

    #[test]
    fn records_file_parses() {
        let dir = tempfile_dir();
        let path = dir.join("recs.txt");
        std::fs::write(
            &path,
            "foo.test A 10.0.0.1\nbar.test AAAA 2001:db8::2\nbaz.test TXT hello\nlegacy=1.2.3.4\n",
        )
        .unwrap();
        let mut zone = Zone::new();
        load_records_file(&path, &mut zone).unwrap();
        assert_eq!(zone.lookup_a("foo.test"), Some(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(zone.lookup_a("legacy"), Some(Ipv4Addr::new(1, 2, 3, 4)));
        assert!(zone.lookup_aaaa("bar.test").is_some());
        assert_eq!(zone.lookup_txt("baz.test").as_deref(), Some("hello"));
    }

    fn tempfile_dir() -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("dodo-dns-stub-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }
}
