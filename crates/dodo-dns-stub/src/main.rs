//! Local UDP DNS stub: static A/AAAA/TXT + optional fake-ip pool.
//! Default listen `127.0.0.1:15353`. Does not call hijack_dns.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use clap::Parser;
use tokio::net::UdpSocket;
use tokio::time::timeout;
use tracing::{debug, info, warn};

mod version;

#[derive(Parser, Debug)]
#[command(
    name = "dodo-dns-stub",
    version = version::VERSION,
    long_version = version::LONG_VERSION,
    about = "Local DNS stub for dodo-plus acceptance"
)]
struct Args {
    /// Bind address (UDP).
    #[arg(long, default_value = "127.0.0.1:15353")]
    listen: SocketAddr,

    /// Static A record `name=ipv4` (repeatable).
    #[arg(long = "record", value_name = "NAME=IP")]
    records: Vec<String>,

    /// Records file: lines `name A ipv4`, `name AAAA ipv6`, `name TXT text`
    /// (also accepts legacy `name=ipv4`). `#` comments ok.
    #[arg(long, value_name = "PATH")]
    records_file: Option<PathBuf>,

    /// Enable Clash/OpenVPN-style fake-ip for unknown A queries.
    /// Default base is `198.18.0.0` (override with `--fake-ip-base`).
    #[arg(long, default_value_t = false)]
    fake_ip: bool,

    /// Assign sequential A records from this base for unknown names.
    /// Implies fake-ip. Example: `198.18.0.0`.
    #[arg(long)]
    fake_ip_base: Option<Ipv4Addr>,

    /// Disable upstream forwarding for unknown names (static / fake-ip only).
    #[arg(long, default_value_t = false)]
    no_forward: bool,

    /// Upstream resolvers used when the name is not in the static/fake zone
    /// (repeatable). Under global VPN these queries ride the TUN.
    #[arg(long = "upstream", value_name = "IP:PORT", default_values_t = default_upstreams())]
    upstream: Vec<SocketAddr>,

    /// Optional dodo-client control sock: after A answers, notify for rule-mode host-route pave.
    #[arg(long, value_name = "PATH")]
    control_sock: Option<PathBuf>,

    /// Enable built-in `*.fixture.test` records even without `--records-file` or `--record`.
    #[arg(long, default_value_t = false)]
    test_fixtures: bool,
}

fn default_upstreams() -> Vec<SocketAddr> {
    vec![
        "1.1.1.1:53".parse().expect("static"),
        "8.8.8.8:53".parse().expect("static"),
    ]
}

fn parse_record(s: &str) -> Result<(String, Ipv4Addr)> {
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
enum Rdata {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Txt(String),
}

struct Zone {
    /// name → answers (may mix types; lookup filters by qtype).
    static_map: HashMap<String, Vec<Rdata>>,
    fake_base: Option<Ipv4Addr>,
    fake_next: AtomicU32,
    fake_assigned: Mutex<HashMap<String, Ipv4Addr>>,
}

impl Zone {
    fn insert(&mut self, name: String, rr: Rdata) {
        self.static_map.entry(name).or_default().push(rr);
    }

    fn lookup_a(&self, name: &str) -> Option<Ipv4Addr> {
        if let Some(list) = self.static_map.get(name) {
            for rr in list {
                if let Rdata::A(ip) = rr {
                    return Some(*ip);
                }
            }
        }
        let Some(base) = self.fake_base else {
            return None;
        };
        let mut map = self.fake_assigned.lock().expect("fake map");
        if let Some(ip) = map.get(name) {
            return Some(*ip);
        }
        let n = self.fake_next.fetch_add(1, Ordering::Relaxed);
        let host = (n % 65000) + 1;
        let o1 = base.octets()[0];
        let o2 = base.octets()[1];
        let o3 = ((host / 254) % 256) as u8;
        let o4 = ((host % 254) + 1) as u8;
        let ip = Ipv4Addr::new(o1, o2, o3, o4);
        map.insert(name.to_string(), ip);
        Some(ip)
    }

    fn lookup_aaaa(&self, name: &str) -> Option<Ipv6Addr> {
        self.static_map.get(name).and_then(|list| {
            list.iter().find_map(|rr| match rr {
                Rdata::Aaaa(ip) => Some(*ip),
                _ => None,
            })
        })
    }

    fn lookup_txt(&self, name: &str) -> Option<String> {
        self.static_map.get(name).and_then(|list| {
            list.iter().find_map(|rr| match rr {
                Rdata::Txt(s) => Some(s.clone()),
                _ => None,
            })
        })
    }
}

fn load_records_file(path: &std::path::Path, zone: &mut Zone) -> Result<()> {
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

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "dodo_dns_stub=info".into()),
        )
        .init();

    let args = Args::parse();
    info!(
        version = version::VERSION,
        git_sha = version::GIT_SHA,
        git_dirty = version::GIT_DIRTY,
        "dodo-dns-stub starting"
    );
    let mut zone = Zone {
        static_map: HashMap::new(),
        fake_base: None,
        fake_next: AtomicU32::new(0),
        fake_assigned: Mutex::new(HashMap::new()),
    };

    if let Some(ref path) = args.records_file {
        load_records_file(path, &mut zone)?;
        info!(path = %path.display(), "loaded records-file");
    }
    for r in &args.records {
        let (name, ip) = parse_record(r)?;
        info!(%name, %ip, "static A");
        zone.insert(name, Rdata::A(ip));
    }

    // Health-check record for LaunchDaemon install / UI reachability (unless overridden).
    if zone.lookup_a("example.com").is_none() {
        zone.insert("example.com".into(), Rdata::A(Ipv4Addr::new(93, 184, 216, 34)));
    }

    // Built-in `*.fixture.test` demos only when explicitly requested or test records are supplied.
    let enable_fixtures =
        args.test_fixtures || args.records_file.is_some() || !args.records.is_empty();
    if enable_fixtures {
        for (n, ip) in [
            ("tunnel.fixture.test", Ipv4Addr::new(198, 51, 100, 10)),
            ("direct.fixture.test", Ipv4Addr::new(198, 51, 100, 20)),
        ] {
            if zone.lookup_a(n).is_none() {
                zone.insert(n.into(), Rdata::A(ip));
            }
        }
        if zone.lookup_aaaa("ipv6.fixture.test").is_none() {
            zone.insert(
                "ipv6.fixture.test".into(),
                Rdata::Aaaa(Ipv6Addr::from_str("2001:db8::66").unwrap()),
            );
        }
        if zone.lookup_txt("txt.fixture.test").is_none() {
            zone.insert(
                "txt.fixture.test".into(),
                Rdata::Txt("dodo-plus-dns-stub".into()),
            );
        }
    }

    let fake_base = args
        .fake_ip_base
        .or_else(|| args.fake_ip.then_some(Ipv4Addr::new(198, 18, 0, 0)));
    if let Some(base) = fake_base {
        info!(%base, "fake-ip enabled");
        zone.fake_base = Some(base);
    }

    let sock = Arc::new(
        UdpSocket::bind(args.listen)
            .await
            .with_context(|| format!("bind {}", args.listen))?,
    );
    let zone = Arc::new(zone);
    let no_forward = args.no_forward;
    let upstreams = Arc::new(args.upstream.clone());
    let control_sock = args.control_sock.map(Arc::new);
    info!(
        version = version::VERSION,
        git_sha = version::GIT_SHA,
        listen = %args.listen,
        names = zone.static_map.len(),
        fake = zone.fake_base.is_some(),
        forward = !no_forward,
        upstreams = ?upstreams.as_slice(),
        control_sock = control_sock.as_ref().map(|p| p.display().to_string()),
        "dns stub listening"
    );

    // Concurrent replies: serial forward blocked dig/browsers while Bonjour/app
    // storms filled the UDP recv queue (~180ms–2s each via TUN).
    let mut buf = [0u8; 1500];
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await.context("recv")?;
        let query = buf[..n].to_vec();
        let sock = Arc::clone(&sock);
        let zone = Arc::clone(&zone);
        let upstreams = Arc::clone(&upstreams);
        let control_sock = control_sock.clone();
        tokio::spawn(async move {
            if let Err(e) = serve_one(
                &sock,
                peer,
                &query,
                &zone,
                no_forward,
                &upstreams,
                control_sock.as_deref(),
            )
            .await
            {
                warn!(%peer, error = %e, "serve failed");
            }
        });
    }
}

async fn serve_one(
    sock: &UdpSocket,
    peer: SocketAddr,
    query: &[u8],
    zone: &Zone,
    no_forward: bool,
    upstreams: &[SocketAddr],
    control_sock: Option<&PathBuf>,
) -> Result<()> {
    let mut routed_lookup = false;
    if let Ok((_, qtype, _, _)) = parse_question(query, 12) {
        if let Some(path) = control_sock {
            match client_dns_policy(path).await {
                Ok(Some(policy)) => {
                    routed_lookup = policy.capture_active;
                    if policy.hold || (policy.filter_aaaa && qtype == 28) {
                        let resp = if policy.hold {
                            nxdomain_or_empty(query, 2)
                        } else {
                            build_nodata_response(query)
                        };
                        sock.send_to(&resp, peer)
                            .await
                            .context("send DNS policy reply")?;
                        return Ok(());
                    }
                }
                Ok(None) => {}
                Err(_) => {
                    sock.send_to(&nxdomain_or_empty(query, 2), peer).await?;
                    return Ok(());
                }
            }
        }
    }
    match handle_query(query, zone) {
        Ok(LocalAnswer::Packet(resp)) => {
            maybe_notify_pave(control_sock, query, &resp).await;
            sock.send_to(&resp, peer).await.context("send local")?;
        }
        Ok(LocalAnswer::Miss { qname, qtype }) => {
            match miss_action(&qname, qtype) {
                MissAction::Noise | MissAction::Junk => {
                    let resp = nxdomain_or_empty(query, 3);
                    let _ = sock.send_to(&resp, peer).await;
                    return Ok(());
                }
                MissAction::AaaaNodata => {
                    // IPv4-only TUN: NODATA so Happy Eyeballs / HTTPS RR uses A
                    // (client-routed) instead of waiting on a public-DNS forward
                    // that rides the TUN default route.
                    let resp = nxdomain_or_empty(query, 0);
                    let _ = sock.send_to(&resp, peer).await;
                    return Ok(());
                }
                MissAction::QueryClient | MissAction::Forward => {}
            }
            // Prefer client dns_query (outbound-aware tunnel/direct) when control sock set.
            if qtype == 1 {
                if let Some(path) = control_sock {
                    match client_dns_query(path, &qname).await {
                        Ok(ClientDnsAnswer::Hold) => {
                            sock.send_to(&nxdomain_or_empty(query, 2), peer).await?;
                            return Ok(());
                        }
                        Ok(ClientDnsAnswer::Ips(ips)) if !ips.is_empty() => {
                            let resp = build_a_response(query, &ips);
                            debug!(%qname, ?ips, "dns_query via client");
                            sock.send_to(&resp, peer).await.context("send dns_query")?;
                            return Ok(());
                        }
                        // A failed routed lookup still belongs to that connection.
                        // A lost control reply cannot authorize a cleartext retry.
                        Ok(_) | Err(_) => {
                            if routed_lookup
                                || !matches!(
                                    client_dns_policy(path).await,
                                    Ok(None)
                                        | Ok(Some(DnsPolicy {
                                            capture_active: false,
                                            hold: false,
                                            ..
                                        }))
                                )
                            {
                                sock.send_to(&nxdomain_or_empty(query, 2), peer).await?;
                                return Ok(());
                            }
                            if !CONTROL_HEALTH.lock().unwrap().degraded {
                                warn!(%qname, "unrouted DNS lookup failed; using standalone upstream");
                            }
                        }
                    }
                }
            }
            if no_forward || upstreams.is_empty() {
                let resp = nxdomain_or_empty(query, 3);
                let _ = sock.send_to(&resp, peer).await;
                debug!(%qname, qtype, "NXDOMAIN (no forward)");
                return Ok(());
            }
            match forward_query(query, upstreams).await {
                Ok(resp) => {
                    debug!(%qname, qtype, "forwarded");
                    maybe_notify_pave(control_sock, query, &resp).await;
                    if let Err(e) = sock.send_to(&resp, peer).await {
                        warn!(%peer, error = %e, "send forward reply failed");
                    }
                }
                Err(e) => {
                    warn!(%qname, qtype, error = %e, "upstream forward failed");
                    let resp = nxdomain_or_empty(query, 2); // SERVFAIL
                    let _ = sock.send_to(&resp, peer).await;
                }
            }
        }
        Err(e) => warn!(%peer, error = %e, "bad query"),
    }
    Ok(())
}

/// Before returning A answers to the OS, ask the client to pave PROXY host routes.
async fn maybe_notify_pave(control_sock: Option<&PathBuf>, query: &[u8], resp: &[u8]) {
    let Some(path) = control_sock else {
        return;
    };
    let Ok((_, qtype, _, _)) = parse_question(query, 12) else {
        return;
    };
    if qtype != 1 {
        return;
    }
    let Ok((qname, _, _, _)) = parse_question(query, 12) else {
        return;
    };
    let domain = qname.trim_end_matches('.').to_ascii_lowercase();
    let ips = extract_a_ips(resp);
    if ips.is_empty() {
        return;
    }
    let ips: Vec<String> = ips.into_iter().map(|ip| ip.to_string()).collect();
    if let Err(e) = notify_dns_answers(path, &domain, &ips).await
        && warning_due(&mut NOTIFY_WARNING.lock().unwrap())
    {
        // Client may be mid-connect / disconnected — non-fatal for DNS.
        warn!(%domain, error = %e, "notify_dns_answers failed");
    }
}

fn active_console_uid() -> Option<u32> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata("/dev/console").ok()?;
        let uid = meta.uid();
        if uid == 0 { None } else { Some(uid) }
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

fn is_allowed_control_peer(peer_uid: u32, euid: u32, console_uid: Option<u32>) -> bool {
    if peer_uid == euid {
        return true;
    }
    if cfg!(target_os = "macos") && euid == 0 {
        return peer_uid == 0 || console_uid.is_some_and(|u| peer_uid == u);
    }
    false
}

async fn connect_verified_control_sock(
    control_sock: &std::path::Path,
) -> std::io::Result<tokio::net::UnixStream> {
    let stream = tokio::net::UnixStream::connect(control_sock).await?;
    let cred = stream.peer_cred()?;
    let peer_uid = cred.uid() as u32;
    let euid = unsafe { libc::geteuid() } as u32;
    let console_uid = active_console_uid();
    if !is_allowed_control_peer(peer_uid, euid, console_uid) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "control socket {} peer uid {peer_uid} denied",
                control_sock.display()
            ),
        ));
    }
    Ok(stream)
}

async fn read_control_line_bounded(stream: tokio::net::UnixStream) -> Result<String> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
    const MAX_CONTROL_REPLY: usize = 256 * 1024;
    let mut reader = BufReader::new(stream).take((MAX_CONTROL_REPLY + 1) as u64);
    let mut buf = Vec::new();
    let n = reader
        .read_until(b'\n', &mut buf)
        .await
        .context("read control reply")?;
    if n == 0 {
        bail!("control socket closed without reply");
    }
    if buf.len() > MAX_CONTROL_REPLY {
        bail!("control reply exceeded {MAX_CONTROL_REPLY} bytes");
    }
    String::from_utf8(buf).context("control reply utf-8")
}

async fn notify_dns_answers(control_sock: &PathBuf, domain: &str, ips: &[String]) -> Result<()> {
    use tokio::io::AsyncWriteExt;

    let mut stream = connect_verified_control_sock(control_sock)
        .await
        .with_context(|| format!("connect control {}", control_sock.display()))?;
    let req = serde_json::json!({
        "op": "notify_dns_answers",
        "domain": domain,
        "ips": ips,
    });
    let line = format!("{req}\n");
    stream
        .write_all(line.as_bytes())
        .await
        .context("write notify")?;
    let resp = read_control_line_bounded(stream).await?;
    let v: serde_json::Value = serde_json::from_str(resp.trim()).context("parse notify reply")?;
    if v.get("op").and_then(|o| o.as_str()) == Some("error") {
        let code = v.get("code").and_then(|c| c.as_str()).unwrap_or("?");
        let msg = v.get("message").and_then(|m| m.as_str()).unwrap_or("");
        bail!("control error {code}: {msg}");
    }
    Ok(())
}

// Each daemon serves a single configured control socket. Query tasks share
// these clocks so a burst of simultaneous failures produces one warning.
struct ControlHealth {
    degraded: bool,
    last_warning: Option<Instant>,
}

static CONTROL_HEALTH: Mutex<ControlHealth> = Mutex::new(ControlHealth {
    degraded: false,
    last_warning: None,
});
static NOTIFY_WARNING: Mutex<Option<Instant>> = Mutex::new(None);

fn warning_due(last: &mut Option<Instant>) -> bool {
    if last.is_some_and(|t| t.elapsed() < Duration::from_secs(60)) {
        return false;
    }
    *last = Some(Instant::now());
    true
}

struct DnsPolicy {
    filter_aaaa: bool,
    hold: bool,
    capture_active: bool,
}

async fn client_dns_policy(control_sock: &PathBuf) -> Result<Option<DnsPolicy>> {
    use tokio::io::AsyncWriteExt;
    timeout(Duration::from_secs(1), async {
        let mut stream = match connect_verified_control_sock(control_sock).await {
            Ok(stream) => stream,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                let mut health = CONTROL_HEALTH.lock().unwrap();
                health.degraded = true;
                if warning_due(&mut health.last_warning) {
                    warn!(path = %control_sock.display(), "split DNS degraded: dodo-client control socket unreachable");
                }
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        };
        stream.write_all(b"{\"op\":\"get_dns_policy\"}\n").await?;
        let reply = read_control_line_bounded(stream).await?;
        let value: serde_json::Value = serde_json::from_str(&reply)?;
        anyhow::ensure!(value["op"] == "dns_policy", "unsupported DNS policy reply");
        let filter_aaaa = value["filter_aaaa"]
            .as_bool()
            .context("invalid AAAA policy")?;
        let hold = value["hold"].as_bool().context("invalid DNS hold policy")?;
        // Older policy-capable clients cannot positively authorize a standalone
        // retry. They can still return their routed DNS answers normally.
        let capture_active = match value.get("capture_active") {
            Some(active) => active.as_bool().context("invalid DNS capture policy")?,
            None => true,
        };
        if std::mem::take(&mut CONTROL_HEALTH.lock().unwrap().degraded) {
            info!(path = %control_sock.display(), "split DNS recovered");
        }
        Ok(Some(DnsPolicy {
            filter_aaaa,
            hold,
            capture_active,
        }))
    })
    .await
    .context("DNS policy timed out")?
}

/// Negative answer with a synthetic root SOA and bounded negative TTL (RFC 2308).
fn build_nodata_response(query: &[u8]) -> Vec<u8> {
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

enum ClientDnsAnswer {
    Ips(Vec<Ipv4Addr>),
    Hold,
}

async fn client_dns_query(control_sock: &PathBuf, name: &str) -> Result<ClientDnsAnswer> {
    timeout(
        Duration::from_secs(3),
        client_dns_query_inner(control_sock, name),
    )
    .await
    .context("dns_query timed out")?
}

async fn client_dns_query_inner(control_sock: &PathBuf, name: &str) -> Result<ClientDnsAnswer> {
    use tokio::io::AsyncWriteExt;

    let mut stream = connect_verified_control_sock(control_sock)
        .await
        .with_context(|| format!("connect control {}", control_sock.display()))?;
    let req = serde_json::json!({ "op": "dns_query", "name": name });
    stream
        .write_all(format!("{req}\n").as_bytes())
        .await
        .context("write dns_query")?;
    let resp = read_control_line_bounded(stream).await?;
    let v: serde_json::Value = serde_json::from_str(resp.trim()).context("parse dns_query")?;
    if v.get("op").and_then(|o| o.as_str()) == Some("error") {
        let code = v.get("code").and_then(|c| c.as_str()).unwrap_or("?");
        if code == "hold" {
            return Ok(ClientDnsAnswer::Hold);
        }
        let msg = v.get("message").and_then(|m| m.as_str()).unwrap_or("");
        bail!("dns_query error {code}: {msg}");
    }
    let mut out = Vec::new();
    if let Some(arr) = v.get("ips").and_then(|a| a.as_array()) {
        for ip in arr {
            if let Some(s) = ip.as_str() {
                if let Ok(v4) = s.parse::<Ipv4Addr>() {
                    out.push(v4);
                }
            }
        }
    }
    Ok(ClientDnsAnswer::Ips(out))
}

fn build_a_response(query: &[u8], ips: &[Ipv4Addr]) -> Vec<u8> {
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
fn extract_a_ips(pkt: &[u8]) -> Vec<Ipv4Addr> {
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
enum MissAction {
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

fn miss_action(qname: &str, qtype: u16) -> MissAction {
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

enum LocalAnswer {
    Packet(Vec<u8>),
    Miss { qname: String, qtype: u16 },
}

fn random_upstream_txid() -> u16 {
    use rand_core::{OsRng, RngCore};
    loop {
        let id = OsRng.next_u32() as u16;
        if id != 0 {
            return id;
        }
    }
}

fn validate_upstream_reply(
    reply: &[u8],
    upstream_id: u16,
    qname: &str,
    qtype: u16,
    qclass: u16,
) -> bool {
    if reply.len() < 12 {
        return false;
    }
    if u16::from_be_bytes([reply[0], reply[1]]) != upstream_id {
        return false;
    }
    if (reply[2] & 0x80) == 0 {
        return false;
    }
    let qdcount = u16::from_be_bytes([reply[4], reply[5]]);
    if qdcount < 1 {
        return false;
    }
    let Ok((r_qname, r_qtype, r_qclass, _)) = parse_question(reply, 12) else {
        return false;
    };
    r_qname.eq_ignore_ascii_case(qname) && r_qtype == qtype && r_qclass == qclass
}

async fn forward_query(pkt: &[u8], upstreams: &[SocketAddr]) -> Result<Vec<u8>> {
    if pkt.len() < 12 {
        bail!("truncated DNS query");
    }
    let (qname, qtype, qclass, _) = parse_question(pkt, 12)?;
    let upstream_id = random_upstream_txid();
    let mut fwd = pkt.to_vec();
    fwd[0..2].copy_from_slice(&upstream_id.to_be_bytes());

    let sock = UdpSocket::bind("0.0.0.0:0")
        .await
        .context("bind upstream client")?;
    // Fire all upstreams; first validated reply wins (avoids serial 1.2s × N under loss).
    let mut last_send_err = None;
    for up in upstreams {
        if let Err(e) = sock.send_to(&fwd, *up).await {
            last_send_err = Some(anyhow::anyhow!("send {up}: {e}"));
        }
    }
    let mut buf = [0u8; 1500];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1200);
    loop {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            return Err(last_send_err
                .unwrap_or_else(|| anyhow::anyhow!("timeout waiting for {:?}", upstreams)));
        }
        match timeout(remain, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, src))) => {
                if !upstreams.contains(&src) {
                    continue;
                }
                if !validate_upstream_reply(&buf[..n], upstream_id, &qname, qtype, qclass) {
                    continue;
                }
                let mut reply = buf[..n].to_vec();
                reply[0..2].copy_from_slice(&pkt[0..2]);
                return Ok(reply);
            }
            Ok(Err(e)) => return Err(last_send_err.unwrap_or_else(|| anyhow::anyhow!("recv: {e}"))),
            Err(_) => {
                return Err(last_send_err
                    .unwrap_or_else(|| anyhow::anyhow!("timeout waiting for {:?}", upstreams)));
            }
        }
    }
}

/// Minimal response with given rcode (copies question from query).
fn nxdomain_or_empty(pkt: &[u8], rcode: u8) -> Vec<u8> {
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

fn handle_query(pkt: &[u8], zone: &Zone) -> Result<LocalAnswer> {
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

    enum Answer {
        A(Ipv4Addr),
        Aaaa(Ipv6Addr),
        Txt(String),
    }

    let answer = if qclass == 1 {
        match qtype {
            1 => zone.lookup_a(&name_key).map(Answer::A),
            28 => zone.lookup_aaaa(&name_key).map(Answer::Aaaa),
            16 => zone.lookup_txt(&name_key).map(Answer::Txt),
            _ => None,
        }
    } else {
        None
    };

    if answer.is_none() {
        // Unknown / unsupported → let main forward to upstream (or NXDOMAIN if --no-forward).
        return Ok(LocalAnswer::Miss {
            qname: name_key,
            qtype,
        });
    }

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
        Some(Answer::A(ip)) => {
            out.extend_from_slice(&[0xc0, 0x0c]);
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&60u32.to_be_bytes());
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&ip.octets());
            debug!(qname = %name_key, %ip, "A answer");
        }
        Some(Answer::Aaaa(ip)) => {
            out.extend_from_slice(&[0xc0, 0x0c]);
            out.extend_from_slice(&28u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&60u32.to_be_bytes());
            out.extend_from_slice(&16u16.to_be_bytes());
            out.extend_from_slice(&ip.octets());
            debug!(qname = %name_key, %ip, "AAAA answer");
        }
        Some(Answer::Txt(txt)) => {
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
        None => unreachable!(),
    }

    Ok(LocalAnswer::Packet(out))
}

fn parse_question(pkt: &[u8], mut off: usize) -> Result<(String, u16, u16, usize)> {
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
mod tests {
    use super::*;

    #[tokio::test]
    async fn holding_never_forwards_even_when_entered_after_policy_check() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let path = PathBuf::from("/tmp").join(format!("dodo-dns-hold-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let control = tokio::spawn(async move {
            let replies = [
                serde_json::json!({"op":"dns_policy","hold":true,"filter_aaaa":true}),
                serde_json::json!({"op":"dns_policy","hold":true,"filter_aaaa":true}),
                serde_json::json!({"op":"dns_policy","hold":false,"filter_aaaa":true}),
                serde_json::json!({"op":"error","code":"hold","message":"reconnecting"}),
                serde_json::json!({"op":"dns_policy","hold":false,"filter_aaaa":false,"capture_active":true}),
                serde_json::json!({"op":"error","code":"dns_query_failed","message":"transport closed"}),
                serde_json::json!({"op":"dns_policy","hold":false,"filter_aaaa":false,"capture_active":true}),
                serde_json::json!({"op":"dns_query_result","ips":[]}),
            ];
            for reply in replies {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = String::new();
                BufReader::new(&mut stream)
                    .read_line(&mut request)
                    .await
                    .unwrap();
                assert!(request.contains(if reply["op"] == "dns_policy" {
                    "get_dns_policy"
                } else {
                    "dns_query"
                }));
                stream
                    .write_all(format!("{reply}\n").as_bytes())
                    .await
                    .unwrap();
            }
        });
        let mut zone = empty_zone();
        zone.insert("direct.example".into(), Rdata::A(Ipv4Addr::LOCALHOST));
        zone.insert(
            "direct.example".into(),
            Rdata::Aaaa("2001:db8::1".parse().unwrap()),
        );
        for (name, qtype) in [
            ("direct.example", 1),
            ("direct.example", 28),
            ("external.example", 1),
            ("closed.example", 1),
            ("empty.example", 1),
        ] {
            let query = encode_query(name, qtype);
            timeout(
                Duration::from_secs(2),
                serve_one(
                    &server,
                    client.local_addr().unwrap(),
                    &query,
                    &zone,
                    false,
                    &[upstream.local_addr().unwrap()],
                    Some(&path),
                ),
            )
            .await
            .unwrap()
            .unwrap();
            let mut bytes = [0; 1500];
            client.recv(&mut bytes).await.unwrap();
            assert_eq!(bytes[3] & 15, 2);
            assert!(upstream.try_recv(&mut bytes).is_err());
        }
        control.await.unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn aaaa_policy_precedes_local_zone_and_disconnected_forwarding() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let path = PathBuf::from("/tmp").join(format!("dodo-dns-policy-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let policy = tokio::spawn(async move {
            for filter in [true, false, false] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = String::new();
                BufReader::new(&mut stream)
                    .read_line(&mut request)
                    .await
                    .unwrap();
                assert!(request.contains("get_dns_policy"));
                let reply =
                    serde_json::json!({"op":"dns_policy","filter_aaaa":filter,"hold":false});
                stream
                    .write_all(format!("{reply}\n").as_bytes())
                    .await
                    .unwrap();
            }
        });
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut zone = empty_zone();
        zone.insert(
            "policy.test".into(),
            Rdata::Aaaa("2001:db8::1".parse().unwrap()),
        );
        let query = encode_query("policy.test", 28);
        let mut response = [0; 1500];
        serve_one(
            &server,
            client.local_addr().unwrap(),
            &query,
            &zone,
            false,
            &[upstream.local_addr().unwrap()],
            Some(&path),
        )
        .await
        .unwrap();
        let n = client.recv(&mut response).await.unwrap();
        assert_eq!(response[3] & 15, 0);
        assert_eq!(&response[6..10], &[0, 0, 0, 1]);
        assert_eq!(&response[n - 4..n], &60u32.to_be_bytes());
        assert!(upstream.try_recv(&mut [0; 1500]).is_err());
        // Disconnected policy restores even a local AAAA answer.
        serve_one(
            &server,
            client.local_addr().unwrap(),
            &query,
            &zone,
            false,
            &[],
            Some(&path),
        )
        .await
        .unwrap();
        client.recv(&mut response).await.unwrap();
        assert_eq!(&response[6..8], &[0, 1]);
        let query = encode_query("external.test", 28);
        let forwarding = async {
            let mut bytes = [0; 1500];
            let (n, peer) = upstream.recv_from(&mut bytes).await.unwrap();
            assert_eq!(&bytes[2..n], &query[2..]);
            let reply = nxdomain_or_empty(&bytes[..n], 0);
            upstream.send_to(&reply, peer).await.unwrap();
        };
        let upstreams = [upstream.local_addr().unwrap()];
        let serving = serve_one(
            &server,
            client.local_addr().unwrap(),
            &query,
            &zone,
            false,
            &upstreams,
            Some(&path),
        );
        let (_, result) = tokio::join!(forwarding, serving);
        result.unwrap();
        client.recv(&mut response).await.unwrap();
        assert_eq!(response[3] & 15, 0);
        policy.await.unwrap();
        std::fs::remove_file(path).unwrap();
    }

    fn encode_query(name: &str, qtype: u16) -> Vec<u8> {
        let mut pkt = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for label in name.trim_end_matches('.').split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt
    }

    fn empty_zone() -> Zone {
        Zone {
            static_map: HashMap::new(),
            fake_base: None,
            fake_next: AtomicU32::new(0),
            fake_assigned: Mutex::new(HashMap::new()),
        }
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
        let mut zone = empty_zone();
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
        let mut zone = empty_zone();
        zone.fake_base = Some(Ipv4Addr::new(198, 18, 0, 0));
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
        let mut zone = empty_zone();
        zone.insert("pave.test".into(), Rdata::A(Ipv4Addr::new(9, 9, 9, 9)));
        let resp = packet(handle_query(&encode_query("pave.test", 1), &zone).unwrap());
        assert_eq!(extract_a_ips(&resp), vec![Ipv4Addr::new(9, 9, 9, 9)]);
    }

    #[test]
    fn unknown_is_miss_for_forward() {
        let zone = empty_zone();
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
        let mut zone = empty_zone();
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
        let mut zone = empty_zone();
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

    #[test]
    fn control_peer_uid_policy_rejects_unprivileged_other_uid() {
        assert!(is_allowed_control_peer(501, 501, Some(501)));
        assert!(!is_allowed_control_peer(502, 501, Some(501)));
        if cfg!(target_os = "macos") {
            assert!(is_allowed_control_peer(0, 0, None));
            assert!(is_allowed_control_peer(501, 0, Some(501)));
            assert!(!is_allowed_control_peer(502, 0, Some(501)));
            assert!(!is_allowed_control_peer(501, 0, None));
        }
    }

    #[tokio::test]
    async fn forward_query_randomizes_txid_and_rejects_spoofed_replies() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let spoofer = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let query = encode_query("real.example", 1); // TXID 0x1234
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = upstream.recv_from(&mut buf).await.unwrap();
            let fwd_id = u16::from_be_bytes([buf[0], buf[1]]);
            assert_eq!(&buf[2..n], &query[2..]);

            // 1) Wrong source port with matching upstream TXID -> ignored.
            let mut bad_src = buf[..n].to_vec();
            bad_src[2] |= 0x80;
            let _ = spoofer.send_to(&bad_src, peer).await;

            // 2) Right source, QR=0 -> ignored.
            let mut bad_qr = buf[..n].to_vec();
            bad_qr[2] &= !0x80;
            let _ = upstream.send_to(&bad_qr, peer).await;

            // 3) Right source, wrong TXID -> ignored.
            let mut bad_id = buf[..n].to_vec();
            bad_id[0..2].copy_from_slice(&fwd_id.wrapping_add(1).to_be_bytes());
            bad_id[2] |= 0x80;
            let _ = upstream.send_to(&bad_id, peer).await;

            // 4) Right source, wrong question -> ignored.
            let mut bad_q = encode_query("evil.example", 1);
            bad_q[0..2].copy_from_slice(&fwd_id.to_be_bytes());
            bad_q[2] |= 0x80;
            let _ = upstream.send_to(&bad_q, peer).await;

            // 5) Genuine upstream reply with upstream TXID -> accepted and rewritten to client TXID.
            let mut ok = build_a_response(&buf[..n], &[Ipv4Addr::new(9, 8, 7, 6)]);
            ok[0..2].copy_from_slice(&fwd_id.to_be_bytes());
            let _ = upstream.send_to(&ok, peer).await;
        });

        let reply = forward_query(&encode_query("real.example", 1), &[upstream_addr])
            .await
            .expect("genuine reply must succeed");
        task.await.unwrap();
        assert_eq!(&reply[0..2], &[0x12, 0x34]);
        assert_eq!(extract_a_ips(&reply), vec![Ipv4Addr::new(9, 8, 7, 6)]);
    }
}
