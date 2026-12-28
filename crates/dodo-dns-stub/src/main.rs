//! Local UDP DNS stub: static A/AAAA/TXT + optional fake-ip pool.
//! Default listen `127.0.0.1:15353`. Does not call hijack_dns.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use clap::Parser;
use dodo_dns_stub::{
    LocalAnswer, MissAction, Rdata, Zone, build_a_response, build_nodata_response, extract_a_ips,
    handle_query, load_records_file, miss_action, nxdomain_or_empty, parse_question, parse_record,
};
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
    let mut zone = Zone::new();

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
        zone.insert(
            "example.com".into(),
            Rdata::A(Ipv4Addr::new(93, 184, 216, 34)),
        );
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
        zone.enable_forward_only_fake_ip(base);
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
        names = zone.static_name_count(),
        fake = fake_base.is_some(),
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
    let mut initial_policy = None;
    if let Ok((_, qtype, _, _)) = parse_question(query, 12) {
        if let Some(path) = control_sock {
            match client_dns_policy(path).await {
                Ok(Some(policy)) => {
                    initial_policy = Some(policy);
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
                if let (Some(path), Some(policy)) = (control_sock, initial_policy) {
                    match client_dns_query(path, &qname, policy.dns_epoch).await {
                        Ok(ClientDnsAnswer::Hold) => {
                            sock.send_to(&nxdomain_or_empty(query, 2), peer).await?;
                            return Ok(());
                        }
                        Ok(ClientDnsAnswer::Ips(ips)) if !ips.is_empty() => {
                            // Any result may be queued in IPC across a transition.
                            // Preserve the old controller's active-session protocol.
                            if (policy.dns_epoch.is_some() || !policy.capture_active)
                                && check_forward_policy(control_sock, initial_policy)
                                    .await
                                    .is_err()
                            {
                                sock.send_to(&nxdomain_or_empty(query, 2), peer).await?;
                                return Ok(());
                            }
                            let resp = build_a_response(query, &ips);
                            debug!(%qname, ?ips, "dns_query via client");
                            sock.send_to(&resp, peer).await.context("send dns_query")?;
                            return Ok(());
                        }
                        // A failed routed lookup still belongs to that connection.
                        // A lost control reply cannot authorize a cleartext retry.
                        Ok(_) | Err(_) => {
                            if policy.capture_active {
                                sock.send_to(&nxdomain_or_empty(query, 2), peer).await?;
                                return Ok(());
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
            match forward_query(query, upstreams, control_sock, initial_policy).await {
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
/// Only active when legacy compat `DODO_DNS_PAVE=1` is set.
async fn maybe_notify_pave(control_sock: Option<&PathBuf>, query: &[u8], resp: &[u8]) {
    if std::env::var("DODO_DNS_PAVE").ok().as_deref() != Some("1") {
        return;
    }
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
        // The foreground user can change while a pooled connection stays open.
        std::fs::metadata("/dev/console")
            .ok()
            .map(|m| m.uid())
            .filter(|&uid| uid != 0)
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

fn current_control_identity() -> (u32, Option<u32>) {
    let uid = unsafe { libc::geteuid() } as u32;
    (uid, if uid == 0 { active_console_uid() } else { None })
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

struct ControlConnection {
    peer_uid: u32,
    reader: tokio::io::BufReader<tokio::net::UnixStream>,
}

async fn connect_verified_control_sock(
    control_sock: &std::path::Path,
) -> std::io::Result<ControlConnection> {
    let stream = tokio::net::UnixStream::connect(control_sock).await?;
    let peer_uid = stream.peer_cred()?.uid() as u32;
    let (euid, console_uid) = current_control_identity();
    if !is_allowed_control_peer(peer_uid, euid, console_uid) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "control socket {} peer uid {peer_uid} denied",
                control_sock.display()
            ),
        ));
    }
    Ok(ControlConnection {
        peer_uid,
        reader: tokio::io::BufReader::new(stream),
    })
}

const MAX_POOLED_CONTROL_CONNS: usize = 8;
type ControlPool = std::collections::HashMap<PathBuf, Vec<ControlConnection>>;

fn control_pool() -> &'static Mutex<ControlPool> {
    static CONTROL_POOL: std::sync::OnceLock<Mutex<ControlPool>> = std::sync::OnceLock::new();
    CONTROL_POOL.get_or_init(|| Mutex::new(ControlPool::new()))
}

fn take_pooled_control_conn(
    control_sock: &std::path::Path,
    (euid, console_uid): (u32, Option<u32>),
) -> Option<ControlConnection> {
    let mut pool = control_pool().lock().unwrap();
    let conns = pool.get_mut(control_sock)?;
    conns.retain(|conn| is_allowed_control_peer(conn.peer_uid, euid, console_uid));
    conns.pop()
}

fn return_pooled_control_conn(control_sock: &std::path::Path, conn: ControlConnection) {
    let mut pool = control_pool().lock().unwrap();
    let entry = pool.entry(control_sock.to_path_buf()).or_default();
    if entry.len() < MAX_POOLED_CONTROL_CONNS {
        entry.push(conn);
    }
}

async fn read_control_line_on(
    reader: &mut tokio::io::BufReader<tokio::net::UnixStream>,
) -> std::io::Result<Result<String>> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt};
    const MAX_CONTROL_REPLY: usize = 256 * 1024;
    let mut buf = Vec::new();
    let n = reader
        .take((MAX_CONTROL_REPLY + 1) as u64)
        .read_until(b'\n', &mut buf)
        .await?;
    if n == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "control socket closed without reply",
        ));
    }
    if buf.len() > MAX_CONTROL_REPLY {
        return Ok(Err(anyhow::anyhow!(
            "control reply exceeded {MAX_CONTROL_REPLY} bytes"
        )));
    }
    Ok(String::from_utf8(buf).context("control reply utf-8"))
}

/// Send one newline-terminated JSON request over a pooled verified UnixStream.
/// If a pooled connection was closed by the peer (e.g. client restart or
/// one-shot test listener), retries once with a fresh connection.
async fn control_rpc(
    control_sock: &std::path::Path,
    req_line: &[u8],
) -> std::io::Result<Result<String>> {
    use tokio::io::AsyncWriteExt;
    if let Some(mut conn) = take_pooled_control_conn(control_sock, current_control_identity()) {
        if conn.reader.get_mut().write_all(req_line).await.is_ok() {
            match read_control_line_on(&mut conn.reader).await {
                Ok(res) => {
                    if res.is_ok() {
                        return_pooled_control_conn(control_sock, conn);
                    }
                    return Ok(res);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::ConnectionReset
                    ) =>
                {
                    // Stale pooled connection; fall through to fresh connect.
                }
                Err(e) => return Err(e),
            }
        }
    }
    let mut conn = connect_verified_control_sock(control_sock).await?;
    conn.reader.get_mut().write_all(req_line).await?;
    let res = read_control_line_on(&mut conn.reader).await?;
    if res.is_ok() {
        return_pooled_control_conn(control_sock, conn);
    }
    Ok(res)
}

async fn notify_dns_answers(control_sock: &PathBuf, domain: &str, ips: &[String]) -> Result<()> {
    let req = serde_json::json!({
        "op": "notify_dns_answers",
        "domain": domain,
        "ips": ips,
    });
    let line = format!("{req}\n");
    let resp = control_rpc(control_sock, line.as_bytes())
        .await
        .with_context(|| format!("control rpc {}", control_sock.display()))??;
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

#[derive(Clone, Copy, PartialEq, Eq)]
struct DnsPolicy {
    filter_aaaa: bool,
    hold: bool,
    capture_active: bool,
    dns_epoch: Option<u64>,
}

async fn client_dns_policy(control_sock: &PathBuf) -> Result<Option<DnsPolicy>> {
    timeout(Duration::from_secs(1), async {
        let reply = match control_rpc(control_sock, b"{\"op\":\"get_dns_policy\"}\n").await {
            Ok(Ok(reply)) => reply,
            Ok(Err(e)) => return Err(e),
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
        let dns_epoch = value
            .get("dns_epoch")
            .map(|epoch| epoch.as_u64().context("invalid DNS epoch"))
            .transpose()?;
        if std::mem::take(&mut CONTROL_HEALTH.lock().unwrap().degraded) {
            info!(path = %control_sock.display(), "split DNS recovered");
        }
        Ok(Some(DnsPolicy {
            filter_aaaa,
            hold,
            capture_active,
            dns_epoch,
        }))
    })
    .await
    .context("DNS policy timed out")?
}

enum ClientDnsAnswer {
    Ips(Vec<Ipv4Addr>),
    Hold,
}

async fn client_dns_query(
    control_sock: &PathBuf,
    name: &str,
    epoch: Option<u64>,
) -> Result<ClientDnsAnswer> {
    timeout(
        Duration::from_secs(3),
        client_dns_query_inner(control_sock, name, epoch),
    )
    .await
    .context("dns_query timed out")?
}

async fn client_dns_query_inner(
    control_sock: &PathBuf,
    name: &str,
    epoch: Option<u64>,
) -> Result<ClientDnsAnswer> {
    let mut req = serde_json::json!({ "op": "dns_query", "name": name });
    if let Some(epoch) = epoch {
        req["dns_epoch"] = epoch.into();
    }
    let resp = control_rpc(control_sock, format!("{req}\n").as_bytes())
        .await
        .with_context(|| format!("connect control {}", control_sock.display()))??;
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

// A missing controller can authorize a standalone query only if it was also
// missing when the question arrived. Check non-A queries and offline A lookups
// both before forwarding and before exposing an answer to the OS cache.
async fn check_forward_policy(path: Option<&PathBuf>, initial: Option<DnsPolicy>) -> Result<()> {
    if let Some(path) = path {
        let current = client_dns_policy(path).await?;
        anyhow::ensure!(
            current == initial && !current.is_some_and(|policy| policy.hold),
            "DNS policy changed while forwarding"
        );
    }
    Ok(())
}

async fn forward_query(
    pkt: &[u8],
    upstreams: &[SocketAddr],
    control_sock: Option<&PathBuf>,
    initial_policy: Option<DnsPolicy>,
) -> Result<Vec<u8>> {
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
        loop {
            // A readiness wait may span a transition. Revalidate after it,
            // immediately before each nonblocking send, including retries.
            sock.writable().await?;
            check_forward_policy(control_sock, initial_policy).await?;
            match sock.try_send_to(&fwd, *up) {
                Ok(_) => break,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => {
                    last_send_err = Some(anyhow::anyhow!("send {up}: {e}"));
                    break;
                }
            }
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
                check_forward_policy(control_sock, initial_policy).await?;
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

#[cfg(test)]
mod test_query;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_query::encode_query;

    #[tokio::test]
    async fn policy_transition_blocks_forwarding_and_stale_replies() {
        use serde_json::json;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let dir = PathBuf::from(std::env::var_os("HOME").unwrap())
            .join(".tmp")
            .join(format!("dodo-dns-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("policy.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let control = async {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let idle = json!({"op":"dns_policy","filter_aaaa":false,"capture_active":false,"hold":false,"dns_epoch":7});
            let mut next = idle.clone();
            next["dns_epoch"] = json!(8);
            let mut hold = next.clone();
            hold["hold"] = json!(true);
            for reply in [
                // The A query must carry its epoch. A failed lookup must not
                // retry directly even if the new session is also idle.
                idle.clone(),
                json!({"op":"error","code":"dns_query_failed"}),
                next.clone(),
                // A direct reply queued before a generation change is stale.
                idle.clone(),
                json!({"op":"dns_query_result","ips":["192.0.2.4"]}),
                next,
                // Hold begins before the TXT question can be sent.
                idle.clone(),
                hold.clone(),
                // Hold begins while the AAAA response is in flight.
                idle.clone(),
                idle,
                hold,
            ] {
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                if reply["op"] != "dns_policy" {
                    assert_eq!(req["op"], "dns_query");
                    assert_eq!(req["dns_epoch"], 7);
                } else {
                    assert_eq!(req["op"], "get_dns_policy");
                }
                stream
                    .get_mut()
                    .write_all(format!("{reply}\n").as_bytes())
                    .await
                    .unwrap();
            }
        };
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstreams = [upstream.local_addr().unwrap()];
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let zone = Zone::new();
        let queries = async {
            for qtype in [1, 1, 16, 28] {
                let query = encode_query("transition.example", qtype);
                serve_one(
                    &server,
                    client.local_addr().unwrap(),
                    &query,
                    &zone,
                    false,
                    &upstreams,
                    Some(&path),
                )
                .await
                .unwrap();
                let mut response = [0; 512];
                client.recv(&mut response).await.unwrap();
                assert_eq!(response[3] & 15, 2);
            }
        };
        let answer = async {
            let mut packet = [0; 512];
            let (n, peer) = upstream.recv_from(&mut packet).await.unwrap();
            assert_eq!(parse_question(&packet[..n], 12).unwrap().1, 28);
            upstream
                .send_to(&nxdomain_or_empty(&packet[..n], 0), peer)
                .await
                .unwrap();
        };
        timeout(Duration::from_secs(3), async {
            tokio::join!(control, queries, answer);
        })
        .await
        .unwrap();
        control_pool().lock().unwrap().remove(&path);
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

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
        let mut zone = Zone::new();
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
        let path =
            PathBuf::from("/tmp").join(format!("dodo-dns-policy-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let policy = tokio::spawn(async move {
            // Initial policy for the three queries, plus two checks around
            // the upstream request for the final (non-local) AAAA query.
            for filter in [true, false, false, false, false] {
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
        let mut zone = Zone::new();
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

    #[tokio::test]
    async fn pooled_stream_is_discarded_when_console_user_changes() {
        let path = std::path::Path::new("mock-console-switch");
        let (stream, mut peer) = tokio::net::UnixStream::pair().unwrap();
        let conn = ControlConnection {
            peer_uid: 501,
            reader: tokio::io::BufReader::new(stream),
        };
        let before = if cfg!(target_os = "macos") {
            (0, Some(501))
        } else {
            (501, None)
        };
        let after = if cfg!(target_os = "macos") {
            (0, Some(502))
        } else {
            (502, None)
        };
        return_pooled_control_conn(path, conn);
        let reused = take_pooled_control_conn(path, before).unwrap();
        return_pooled_control_conn(path, reused);
        assert!(take_pooled_control_conn(path, after).is_none());
        assert!(take_pooled_control_conn(path, before).is_none());
        use tokio::io::AsyncReadExt;
        assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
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

        let reply = forward_query(
            &encode_query("real.example", 1),
            &[upstream_addr],
            None,
            None,
        )
        .await
        .expect("genuine reply must succeed");
        task.await.unwrap();
        assert_eq!(&reply[0..2], &[0x12, 0x34]);
        assert_eq!(extract_a_ips(&reply), vec![Ipv4Addr::new(9, 8, 7, 6)]);
    }
}
