//! Minimal UDP DNS A lookup (local stub or public resolver via the default route / TUN).

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::net::UdpSocket;
use tokio::time::timeout;

pub async fn lookup_a(stub: SocketAddr, name: &str) -> Result<Ipv4Addr> {
    lookup_a_at(stub, name, Duration::from_secs(2)).await
}

/// UDP A query to `resolver` (e.g. `1.1.1.1:53`). Under global mode this rides the TUN.
pub async fn lookup_a_at(resolver: SocketAddr, name: &str, wait: Duration) -> Result<Ipv4Addr> {
    Ok(lookup_protected(resolver, name, wait, None).await?.ip)
}
async fn lookup_protected(
    resolver: SocketAddr,
    name: &str,
    wait: Duration,
    protector: Option<&dyn dodo_core::SocketProtector>,
) -> Result<DnsAResolution> {
    let name = normalize_qname(name)?;
    let id = fresh_dns_id();
    let q = build_a_query_with_id(&name, id)?;

    // Loopback resolver → bind loopback; else any (so global/TUN path works).
    let bind = if resolver.ip().is_loopback() {
        "127.0.0.1:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(crate::direct_bind::udp_source(bind, protector.is_some()).as_ref())
        .await
        .with_context(|| format!("bind dns client ({bind})"))?;
    if let Some(p) = protector {
        use dodo_core::AsNativeSocket;
        p.protect(sock.as_native_socket())?;
    }
    sock.send_to(&q, resolver)
        .await
        .with_context(|| format!("send DNS query to {resolver}"))?;

    let deadline = tokio::time::Instant::now() + wait;
    let retransmit_after = wait / 2;
    let mut retransmitted = false;
    let mut buf = [0u8; 1500];
    loop {
        let now = tokio::time::Instant::now();
        let remain = deadline.saturating_duration_since(now);
        if remain.is_zero() {
            bail!("DNS recv timeout ({resolver})");
        }
        let slice = if !retransmitted {
            remain.min(retransmit_after)
        } else {
            remain
        };
        match timeout(slice, sock.recv_from(&mut buf)).await {
            Err(_) => {
                let still_time = !deadline
                    .saturating_duration_since(tokio::time::Instant::now())
                    .is_zero();
                if !retransmitted && still_time {
                    sock.send_to(&q, resolver)
                        .await
                        .with_context(|| format!("retransmit DNS query to {resolver}"))?;
                    retransmitted = true;
                    continue;
                }
                bail!("DNS recv timeout ({resolver})");
            }
            Ok(Err(e)) => return Err(e).context("DNS recv"),
            Ok(Ok((n, src))) => {
                if src != resolver {
                    continue;
                }
                match match_a_resolution(&buf[..n], id, &name) {
                    Ok(DnsAResolutionMatch::Answer(res)) => return Ok(res),
                    Ok(DnsAResolutionMatch::Finished(why)) => bail!("{why}"),
                    Err(_) => continue,
                }
            }
        }
    }
}

/// Race up to two same-policy fallback resolvers at staggered intervals.
///
/// Fallback must stay on the same DHCP set (router + AliDNS). Do not hedge onto
/// `8.8.8.8` for DIRECT — that pollutes classify with foreign answers.
pub async fn lookup_a_hedged(
    primary: SocketAddr,
    fallbacks: &[SocketAddr],
    name: &str,
    wait: Duration,
    hedge: Duration,
) -> Result<(Ipv4Addr, SocketAddr)> {
    lookup_a_hedged_protected(primary, fallbacks, name, wait, hedge, None).await
}
pub async fn lookup_a_hedged_protected(
    primary: SocketAddr,
    fallbacks: &[SocketAddr],
    name: &str,
    wait: Duration,
    hedge: Duration,
    protector: Option<&dyn dodo_core::SocketProtector>,
) -> Result<(Ipv4Addr, SocketAddr)> {
    lookup_a_hedged_resolution(primary, fallbacks, name, wait, hedge, protector)
        .await
        .map(|(res, used)| (res.ip, used))
}
pub async fn lookup_a_hedged_resolution(
    primary: SocketAddr,
    fallbacks: &[SocketAddr],
    name: &str,
    wait: Duration,
    hedge: Duration,
    protector: Option<&dyn dodo_core::SocketProtector>,
) -> Result<(DnsAResolution, SocketAddr)> {
    let query = |addr| async move {
        lookup_protected(addr, name, wait, protector)
            .await
            .map(|answer| (answer, addr))
    };
    if fallbacks.is_empty() || hedge.is_zero() {
        return query(primary).await;
    }
    let backups = async {
        if let Some(second) = fallbacks.get(1) {
            race_dns(query(fallbacks[0]), query(*second), hedge).await
        } else {
            query(fallbacks[0]).await
        }
    };
    race_dns(query(primary), backups, hedge).await
}

type DnsReply = Result<(DnsAResolution, SocketAddr)>;

async fn race_dns(
    primary: impl std::future::Future<Output = DnsReply>,
    backup: impl std::future::Future<Output = DnsReply>,
    hedge: Duration,
) -> DnsReply {
    tokio::pin!(primary, backup);
    tokio::select! {
        result = &mut primary => return match result {
            Err(e) if !is_finished_dns_err(&e) => backup.await,
            answer => answer,
        },
        _ = tokio::time::sleep(hedge) => {}
    }
    tokio::select! {
        result = &mut primary => match result {
            Err(e) if !is_finished_dns_err(&e) => backup.await,
            answer => answer,
        },
        result = &mut backup => match result {
            Ok(answer) => Ok(answer),
            Err(e) if is_finished_dns_err(&e) => primary.await.or(Err(e)),
            Err(_) => primary.await,
        },
    }
}

/// One public-DNS hedge target so capture timeouts can race 8.8.8.8 vs 1.1.1.1.
pub fn public_dns_hedge(primary: SocketAddr) -> Vec<SocketAddr> {
    const ALTS: &[&str] = &["1.1.1.1:53", "8.8.8.8:53", "8.8.4.4:53"];
    if primary.port() != 53 {
        return Vec::new();
    }
    ALTS.iter()
        .filter_map(|s| s.parse().ok())
        .filter(|sa| *sa != primary)
        .take(1)
        .collect()
}

/// True when the resolver answered this QNAME (NXDOMAIN / rcode / NODATA).
pub fn is_finished_dns_err(err: &anyhow::Error) -> bool {
    matches!(err.to_string().as_str(), "NXDOMAIN" | "no A" | "rcode")
}

/// Build a standard DNS A query payload (no IP/UDP headers) with a fresh ID.
pub fn build_a_query(name: &str) -> Result<Vec<u8>> {
    build_a_query_with_id(name, fresh_dns_id())
}

pub fn build_a_query_with_id(name: &str, id: u16) -> Result<Vec<u8>> {
    let name = normalize_qname(name)?;
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]); // RD
    q.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    q.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    append_qname(&mut q, &name)?;
    q.extend_from_slice(&1u16.to_be_bytes()); // A
    q.extend_from_slice(&1u16.to_be_bytes()); // IN
    Ok(q)
}

pub fn fresh_dns_id() -> u16 {
    use rand_core::{OsRng, RngCore};
    loop {
        let id = OsRng.next_u32() as u16;
        if id != 0 {
            return id;
        }
    }
}

/// Parse A RDATA from a DNS response payload (no ID / QNAME check).
pub fn parse_a_answer(resp: &[u8]) -> Result<Ipv4Addr> {
    if resp.len() < 12 {
        bail!("DNS response truncated");
    }
    let rcode = resp[3] & 0x0f;
    if rcode == 3 {
        bail!("NXDOMAIN");
    }
    if rcode != 0 {
        bail!("DNS rcode {rcode}");
    }
    if let Some(ip) = find_a_rdata(resp) {
        return Ok(ip);
    }
    bail!("no A in DNS answer");
}

/// Resolved IPv4 address plus any CNAME targets traversed in the Answer section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAResolution {
    pub ip: Ipv4Addr,
    pub cnames: Vec<String>,
}

/// Outcome of a DNS reply that belongs to our query (ID + QNAME matched).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsAMatch {
    Answer(Ipv4Addr),
    /// Matched query, but no usable A (NXDOMAIN / rcode / NODATA). Stop waiting.
    Finished(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsAResolutionMatch {
    Answer(DnsAResolution),
    Finished(&'static str),
}

/// Classify a DNS payload: not-ours → Err; ours with A / negative → Ok.
pub fn match_a_answer(resp: &[u8], id: u16, name: &str) -> Result<DnsAMatch> {
    match match_a_resolution(resp, id, name)? {
        DnsAResolutionMatch::Answer(res) => Ok(DnsAMatch::Answer(res.ip)),
        DnsAResolutionMatch::Finished(why) => Ok(DnsAMatch::Finished(why)),
    }
}

pub fn match_a_resolution(resp: &[u8], id: u16, name: &str) -> Result<DnsAResolutionMatch> {
    if resp.len() < 12 {
        bail!("DNS response truncated");
    }
    if (resp[2] & 0x80) == 0 {
        bail!("DNS packet is not a response (QR=0)");
    }
    let got_id = u16::from_be_bytes([resp[0], resp[1]]);
    if got_id != id {
        bail!("DNS id mismatch: expected {id:#06x} got {got_id:#06x}");
    }
    let expect = normalize_qname(name)?;
    if let Some(q) = question_name(resp) {
        if q != expect {
            bail!("DNS name mismatch: expected {expect} got {q}");
        }
    }
    let rcode = resp[3] & 0x0f;
    if rcode == 3 {
        return Ok(DnsAResolutionMatch::Finished("NXDOMAIN"));
    }
    if rcode != 0 {
        return Ok(DnsAResolutionMatch::Finished("rcode"));
    }
    if let Some(res) = find_a_and_cnames(resp) {
        return Ok(DnsAResolutionMatch::Answer(res));
    }
    Ok(DnsAResolutionMatch::Finished("no A"))
}

/// Accept an A answer only when transaction ID and QNAME match the query.
pub fn parse_a_answer_for(resp: &[u8], id: u16, name: &str) -> Result<Ipv4Addr> {
    Ok(parse_a_resolution_for(resp, id, name)?.ip)
}

pub fn parse_a_resolution_for(resp: &[u8], id: u16, name: &str) -> Result<DnsAResolution> {
    match match_a_resolution(resp, id, name)? {
        DnsAResolutionMatch::Answer(res) => Ok(res),
        DnsAResolutionMatch::Finished(why) => bail!("{why}"),
    }
}

/// Hostnames only — reject URLs / paths that would pin the probe stream for a timeout.
pub fn is_plausible_qname(name: &str) -> bool {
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

pub fn question_name(pkt: &[u8]) -> Option<String> {
    if pkt.len() < 13 {
        return None;
    }
    read_name(pkt, 12).map(|(n, _)| n)
}

fn normalize_qname(name: &str) -> Result<String> {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() {
        bail!("empty DNS name");
    }
    Ok(name)
}

fn append_qname(q: &mut Vec<u8>, name: &str) -> Result<()> {
    for label in name.split('.') {
        let bytes = label.as_bytes();
        anyhow::ensure!(bytes.len() <= 63, "label too long");
        q.push(bytes.len() as u8);
        q.extend_from_slice(bytes);
    }
    q.push(0);
    Ok(())
}

fn read_name(pkt: &[u8], mut i: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut hops = 0u8;
    loop {
        if i >= pkt.len() || hops > 8 {
            return None;
        }
        let len = pkt[i] as usize;
        if len == 0 {
            break;
        }
        if len & 0xc0 == 0xc0 {
            if i + 1 >= pkt.len() {
                return None;
            }
            hops += 1;
            i = ((len & 0x3f) << 8) | pkt[i + 1] as usize;
            continue;
        }
        i += 1;
        if i + len > pkt.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&pkt[i..i + len]).into_owned());
        i += len;
    }
    let name = labels
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(".");
    Some((name, i))
}

fn skip_dns_name(pkt: &[u8], mut i: usize) -> Option<usize> {
    let mut labels = 0usize;
    loop {
        if i >= pkt.len() || labels > 128 {
            return None;
        }
        let len = pkt[i] as usize;
        if len == 0 {
            return Some(i + 1);
        }
        if len & 0xc0 == 0xc0 {
            if i + 1 >= pkt.len() {
                return None;
            }
            return Some(i + 2);
        }
        if len & 0xc0 != 0 || i + 1 + len > pkt.len() {
            return None;
        }
        i += 1 + len;
        labels += 1;
    }
}

fn find_a_rdata(pkt: &[u8]) -> Option<Ipv4Addr> {
    find_a_and_cnames(pkt).map(|res| res.ip)
}

fn find_a_and_cnames(pkt: &[u8]) -> Option<DnsAResolution> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    if ancount == 0 {
        return None;
    }
    let mut i = 12;
    for _ in 0..qdcount {
        i = skip_dns_name(pkt, i)?;
        if i + 4 > pkt.len() {
            return None;
        }
        i += 4; // qtype + qclass
    }

    let mut first_a = None;
    let mut cnames = Vec::new();
    for _ in 0..ancount {
        i = skip_dns_name(pkt, i)?;
        if i + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[i], pkt[i + 1]]);
        let rdlen = u16::from_be_bytes([pkt[i + 8], pkt[i + 9]]) as usize;
        i += 10;
        if i + rdlen > pkt.len() {
            break;
        }
        if rtype == 1 && rdlen == 4 && first_a.is_none() {
            first_a = Some(Ipv4Addr::new(pkt[i], pkt[i + 1], pkt[i + 2], pkt[i + 3]));
        } else if rtype == 5
            && let Some((cname, _)) = read_name(pkt, i)
            && !cname.is_empty()
        {
            cnames.push(cname);
        }
        i += rdlen;
    }
    first_a.map(|ip| DnsAResolution { ip, cnames })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_name(name: &str) -> Vec<u8> {
        let mut o = Vec::new();
        append_qname(&mut o, name).unwrap();
        o
    }

    fn a_response(id: u16, qname: &str, ip: Ipv4Addr) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&id.to_be_bytes());
        p.extend_from_slice(&[0x81, 0x80]); // response + RD + RA
        p.extend_from_slice(&1u16.to_be_bytes()); // QD
        p.extend_from_slice(&1u16.to_be_bytes()); // AN
        p.extend_from_slice(&[0, 0, 0, 0]);
        p.extend(encode_name(qname));
        p.extend_from_slice(&1u16.to_be_bytes()); // A
        p.extend_from_slice(&1u16.to_be_bytes()); // IN
        p.extend_from_slice(&[0xc0, 0x0c]); // pointer to QNAME
        p.extend_from_slice(&1u16.to_be_bytes()); // A
        p.extend_from_slice(&1u16.to_be_bytes()); // IN
        p.extend_from_slice(&60u32.to_be_bytes());
        p.extend_from_slice(&4u16.to_be_bytes());
        p.extend_from_slice(&ip.octets());
        p
    }

    fn nxdomain(id: u16, qname: &str) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&id.to_be_bytes());
        p.extend_from_slice(&[0x81, 0x83]); // response + NXDOMAIN
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        p.extend(encode_name(qname));
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        p
    }

    #[test]
    fn rejects_answer_for_a_different_name() {
        let google = a_response(0x1111, "www.google.com", Ipv4Addr::new(142, 251, 32, 163));
        let err = parse_a_answer_for(&google, 0x1111, "www.baidu.com").unwrap_err();
        assert!(err.to_string().contains("name mismatch"), "got {err:#}");
    }

    #[test]
    fn rejects_answer_with_wrong_id() {
        let pkt = a_response(0x2222, "www.baidu.com", Ipv4Addr::new(180, 101, 50, 188));
        let err = parse_a_answer_for(&pkt, 0x1111, "www.baidu.com").unwrap_err();
        assert!(err.to_string().contains("id mismatch"), "got {err:#}");
    }

    #[test]
    fn accepts_matching_id_and_name() {
        let ip = Ipv4Addr::new(180, 101, 50, 188);
        let pkt = a_response(0xbeef, "www.baidu.com", ip);
        assert_eq!(
            parse_a_answer_for(&pkt, 0xbeef, "www.baidu.com").unwrap(),
            ip
        );
    }

    #[test]
    fn loose_parse_still_returns_first_a() {
        let ip = Ipv4Addr::new(8, 8, 8, 8);
        let pkt = a_response(0x1, "play.google.com", ip);
        assert_eq!(parse_a_answer(&pkt).unwrap(), ip);
    }

    #[test]
    fn build_a_query_ids_differ() {
        let ids: std::collections::HashSet<[u8; 2]> = (0..8)
            .map(|_| {
                let q = build_a_query("www.baidu.com").unwrap();
                [q[0], q[1]]
            })
            .collect();
        assert!(
            ids.len() > 1,
            "DNS query IDs must be randomized, got {ids:?}"
        );
        assert!(!ids.contains(&[0, 0]));
    }

    #[test]
    fn question_name_from_query() {
        let q = build_a_query_with_id("Dav.QQ.com", 9).unwrap();
        assert_eq!(question_name(&q).as_deref(), Some("dav.qq.com"));
    }

    #[test]
    fn matched_nxdomain_is_finished_not_mismatch() {
        let pkt = nxdomain(0x1111, "https://us.l.qq.com/exapp");
        assert_eq!(
            match_a_answer(&pkt, 0x1111, "https://us.l.qq.com/exapp").unwrap(),
            DnsAMatch::Finished("NXDOMAIN")
        );
        let other = match_a_answer(&pkt, 0x1111, "www.google.com").unwrap_err();
        assert!(other.to_string().contains("name mismatch"), "got {other:#}");
    }

    #[test]
    fn finished_err_matches_nxdomain_not_timeout() {
        assert!(is_finished_dns_err(&anyhow::anyhow!("NXDOMAIN")));
        assert!(is_finished_dns_err(&anyhow::anyhow!("no A")));
        assert!(!is_finished_dns_err(&anyhow::anyhow!(
            "DNS recv timeout (8.8.8.8:53)"
        )));
    }

    #[test]
    fn public_dns_hedge_races_cloudflare_against_google() {
        let google: SocketAddr = "8.8.8.8:53".parse().unwrap();
        assert_eq!(
            public_dns_hedge(google),
            vec!["1.1.1.1:53".parse().unwrap()]
        );
        let cf: SocketAddr = "1.1.1.1:53".parse().unwrap();
        assert_eq!(public_dns_hedge(cf), vec!["8.8.8.8:53".parse().unwrap()]);
        let stub: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        assert!(public_dns_hedge(stub).is_empty());
    }

    #[test]
    fn plausible_qname_rejects_urls() {
        assert!(is_plausible_qname("www.google.com"));
        assert!(is_plausible_qname("stun.services.mozilla1.com"));
        assert!(!is_plausible_qname("https://us.l.qq.com/exapp"));
        assert!(!is_plausible_qname("foo bar.com"));
        assert!(!is_plausible_qname(""));
    }

    #[tokio::test]
    async fn lookup_a_at_stops_on_nxdomain_without_waiting() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
            let id = u16::from_be_bytes([buf[0], buf[1]]);
            let qname = question_name(&buf[..n]).unwrap();
            let resp = nxdomain(id, &qname);
            let _ = sock.send_to(&resp, peer).await;
        });
        let t0 = std::time::Instant::now();
        let err = lookup_a_at(addr, "stun.services.mozilla1.com", Duration::from_secs(2))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("NXDOMAIN"), "got {err:#}");
        assert!(
            t0.elapsed() < Duration::from_millis(400),
            "NXDOMAIN waited {:?}",
            t0.elapsed()
        );
    }

    #[tokio::test]
    async fn lookup_a_at_retransmits_when_first_query_is_dropped() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let mut seen = 0u8;
            loop {
                let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
                seen += 1;
                if seen < 2 {
                    continue;
                }
                let id = u16::from_be_bytes([buf[0], buf[1]]);
                let qname = question_name(&buf[..n]).unwrap();
                let resp = a_response(id, &qname, Ipv4Addr::new(1, 2, 3, 4));
                let _ = sock.send_to(&resp, peer).await;
                break;
            }
        });
        let ip = lookup_a_at(addr, "www.example.com", Duration::from_millis(800))
            .await
            .expect("second query should be answered");
        assert_eq!(ip, Ipv4Addr::new(1, 2, 3, 4));
    }

    #[tokio::test]
    async fn lookup_a_hedged_uses_fallback_when_primary_silent() {
        let primary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let paddr = primary.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let _ = primary.recv_from(&mut buf).await;
            }
        });
        let fb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let faddr = fb.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = fb.recv_from(&mut buf).await.unwrap();
            let id = u16::from_be_bytes([buf[0], buf[1]]);
            let qname = question_name(&buf[..n]).unwrap();
            let resp = a_response(id, &qname, Ipv4Addr::new(9, 9, 9, 9));
            let _ = fb.send_to(&resp, peer).await;
        });
        let t0 = std::time::Instant::now();
        let (ip, used) = lookup_a_hedged(
            paddr,
            &[faddr],
            "www.example.com",
            Duration::from_millis(800),
            Duration::from_millis(40),
        )
        .await
        .expect("fallback should answer");
        assert_eq!(ip, Ipv4Addr::new(9, 9, 9, 9));
        assert_eq!(used, faddr);
        assert!(
            t0.elapsed() < Duration::from_millis(350),
            "hedge waited {:?}",
            t0.elapsed()
        );
    }

    #[tokio::test]
    async fn second_backup_answers_when_network_and_first_backup_are_silent() {
        let primary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = second.local_addr().unwrap();
        let backups = [first.local_addr().unwrap(), addr];
        let lookup = lookup_a_hedged(
            primary.local_addr().unwrap(),
            &backups,
            "compat.test",
            Duration::from_millis(500),
            Duration::from_millis(15),
        );
        let respond = async {
            let mut buf = [0; 512];
            let (n, peer) = second.recv_from(&mut buf).await.unwrap();
            let ip = "192.0.2.12".parse().unwrap();
            second
                .send_to(&dodo_dns_stub::build_a_response(&buf[..n], &[ip]), peer)
                .await
                .unwrap();
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(lookup, respond)
        })
        .await
        .unwrap();
        assert_eq!(result.unwrap(), ("192.0.2.12".parse().unwrap(), addr));
    }

    #[tokio::test]
    async fn lookup_a_hedged_returns_fast_primary_without_waiting_hedge() {
        let primary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let paddr = primary.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = primary.recv_from(&mut buf).await.unwrap();
            let id = u16::from_be_bytes([buf[0], buf[1]]);
            let qname = question_name(&buf[..n]).unwrap();
            let resp = a_response(id, &qname, Ipv4Addr::new(1, 2, 3, 4));
            let _ = primary.send_to(&resp, peer).await;
        });
        let t0 = std::time::Instant::now();
        let (ip, used) = lookup_a_hedged(
            paddr,
            &["127.0.0.1:1".parse().unwrap()],
            "www.example.com",
            Duration::from_millis(800),
            Duration::from_millis(400),
        )
        .await
        .expect("primary should answer");
        assert_eq!(ip, Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(used, paddr);
        assert!(
            t0.elapsed() < Duration::from_millis(250),
            "fast primary waited for hedge {:?}",
            t0.elapsed()
        );
    }

    #[test]
    fn rejects_dns_query_packet_with_qr_zero() {
        let mut pkt = a_response(0x4242, "example.com", Ipv4Addr::new(93, 184, 216, 34));
        pkt[2] &= !0x80; // clear QR bit (query, not response)
        let err = parse_a_answer_for(&pkt, 0x4242, "example.com").unwrap_err();
        assert!(err.to_string().contains("QR=0"), "got {err:#}");
    }

    #[tokio::test]
    async fn lookup_a_at_ignores_spoofed_source_and_wrong_txid() {
        let resolver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver_addr = resolver.local_addr().unwrap();
        let spoofer = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = resolver.recv_from(&mut buf).await.unwrap();
            let id = u16::from_be_bytes([buf[0], buf[1]]);
            let qname = question_name(&buf[..n]).unwrap();
            // 1) Spoofed packet from a different source IP/port with matching TXID.
            let spoof_src = a_response(id, &qname, Ipv4Addr::new(6, 6, 6, 6));
            let _ = spoofer.send_to(&spoof_src, peer).await;
            // 2) Spoofed packet from resolver address with wrong TXID.
            let wrong_id = a_response(id.wrapping_add(1), &qname, Ipv4Addr::new(7, 7, 7, 7));
            let _ = resolver.send_to(&wrong_id, peer).await;
            // 3) Real valid response from resolver.
            let genuine = a_response(id, &qname, Ipv4Addr::new(1, 2, 3, 4));
            let _ = resolver.send_to(&genuine, peer).await;
        });

        let ip = lookup_a_at(resolver_addr, "example.com", Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(ip, Ipv4Addr::new(1, 2, 3, 4));
    }

    #[test]
    fn hybrid_compressed_owner_and_additional_glue_are_parsed_strictly() {
        // 1) Answer RR whose owner uses a label + compression pointer (e.g. `cdn` + ptr to `example.com`).
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&0x1234u16.to_be_bytes());
        pkt.extend_from_slice(&[0x81, 0x80]);
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
        pkt.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
        pkt.extend_from_slice(&[0, 0, 0, 0]);
        // QNAME at offset 12: `www` (4B) + `example.com` (offset 16)
        pkt.extend(encode_name("www.example.com"));
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        // Answer owner: `cdn` + pointer to offset 16 (`example.com`)
        pkt.extend_from_slice(&[3, b'c', b'd', b'n', 0xc0, 16]);
        pkt.extend_from_slice(&1u16.to_be_bytes()); // A
        pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
        pkt.extend_from_slice(&60u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[203, 0, 113, 9]);
        assert_eq!(
            parse_a_answer_for(&pkt, 0x1234, "www.example.com").unwrap(),
            Ipv4Addr::new(203, 0, 113, 9)
        );

        // 2) NODATA response (ANCOUNT = 0, ARCOUNT = 1 with nameserver glue A record)
        // must NOT treat Additional glue as an Answer A record.
        let mut nodata_glue = Vec::new();
        nodata_glue.extend_from_slice(&0x5678u16.to_be_bytes());
        nodata_glue.extend_from_slice(&[0x81, 0x80]);
        nodata_glue.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
        nodata_glue.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
        nodata_glue.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
        nodata_glue.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT = 1
        nodata_glue.extend(encode_name("nodata.example.com"));
        nodata_glue.extend_from_slice(&1u16.to_be_bytes());
        nodata_glue.extend_from_slice(&1u16.to_be_bytes());
        nodata_glue.extend(encode_name("ns1.example.com"));
        nodata_glue.extend_from_slice(&1u16.to_be_bytes()); // glue A in Additional
        nodata_glue.extend_from_slice(&1u16.to_be_bytes());
        nodata_glue.extend_from_slice(&60u32.to_be_bytes());
        nodata_glue.extend_from_slice(&4u16.to_be_bytes());
        nodata_glue.extend_from_slice(&[198, 51, 100, 53]);
        assert!(parse_a_answer_for(&nodata_glue, 0x5678, "nodata.example.com").is_err());
    }
}
