//! Time-bounded observations of the outside path. Probes never authenticate or take over a session.
use serde_json::{Value, json};
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};
use tokio::{io::AsyncReadExt, net::TcpSocket, process::Command};

#[derive(Clone)]
pub struct Target {
    pub protector: Option<std::sync::Arc<dyn dodo_core::SocketProtector>>,
    pub peer: SocketAddr,
    pub tcp_peer: Option<SocketAddr>,
    pub tls: dodo_core::TlsSpec,
    pub sni: String,
    pub helper: Option<PathBuf>,
}

static LAST: OnceLock<Mutex<(Option<Instant>, Option<Instant>)>> = OnceLock::new();
static BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

static PLATFORM_SNAPSHOT: Mutex<Option<Value>> = Mutex::new(None);

pub fn platform_network_snapshot() -> Value {
    PLATFORM_SNAPSHOT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or(Value::Null)
}
/// Replace the last ConnectivityManager and VPN routing snapshot, or clear it on shutdown.
pub fn set_platform_network_snapshot(mut snapshot: Option<Value>) {
    // The recorder redacts strings, but a structured credential may have its
    // sensitive label in a separate JSON key. Remove it before retaining it.
    fn scrub(value: &mut Value) {
        match value {
            Value::Array(items) => items.iter_mut().for_each(scrub),
            Value::Object(fields) => {
                for (key, value) in fields {
                    let key = key.to_ascii_lowercase().replace(['_', '-'], "");
                    if [
                        "password",
                        "passwd",
                        "token",
                        "secret",
                        "privatekey",
                        "apikey",
                        "authorization",
                        "ssid",
                        "macaddress",
                    ]
                    .iter()
                    .any(|k| key.ends_with(k))
                    {
                        *value = json!("<REDACTED>");
                    } else {
                        scrub(value);
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(value) = snapshot.as_mut() {
        scrub(value);
    }
    *PLATFORM_SNAPSHOT.lock().unwrap_or_else(|e| e.into_inner()) = snapshot;
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn process_status() -> Value {
    let text = match std::fs::read_to_string("/proc/self/status") {
        Ok(text) => text,
        Err(e) => return json!({"error":e.to_string()}),
    };
    let field = |key| {
        text.lines().find_map(|line| {
            line.strip_prefix(key)?
                .split_whitespace()
                .next()?
                .parse::<u64>()
                .ok()
        })
    };
    json!({"VmRSS_kB":field("VmRSS:"), "Threads":field("Threads:")})
}

pub fn trigger(target: Target, cause: &'static str) {
    let mut times = LAST
        .get_or_init(|| Mutex::new((None, None)))
        .lock()
        .unwrap();
    let last = if ["connect_failed", "path_stalled", "transport_closed"].contains(&cause) {
        &mut times.1
    } else {
        &mut times.0
    };
    if last.is_some_and(|t| t.elapsed() < Duration::from_secs(30))
        || BUSY.swap(true, std::sync::atomic::Ordering::SeqCst)
    {
        crate::flight_recorder::record(
            "network_collection_skipped",
            json!({"cause":cause,"reason":"rate limited or previous collection running"}),
        );
        return;
    }
    *last = Some(Instant::now());
    tokio::spawn(async move {
        struct Release;
        impl Drop for Release {
            fn drop(&mut self) {
                BUSY.store(false, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let _release = Release;
        collect(target, cause).await;
    });
}

/// Kill and reap stalled commands, drain with a fixed memory budget, report partial failures.
pub async fn command(program: &str, args: &[&str]) -> Value {
    let start = Instant::now();
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env("LC_ALL", "C")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return json!({"program":program,"args":args,"error":e.to_string()}),
    };
    let mut stdout = child.stdout.take().unwrap().take(16385);
    let mut stderr = child.stderr.take().unwrap().take(4097);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let result = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::try_join!(stdout.read_to_end(&mut out), stderr.read_to_end(&mut err))?;
        child.wait().await
    })
    .await;
    let status = match result {
        Ok(Ok(s)) => json!({"exit_code":s.code()}),
        Ok(Err(e)) => {
            let _ = child.kill().await;
            json!({"error":e.to_string()})
        }
        Err(_) => {
            let _ = child.kill().await;
            json!({"timeout":true})
        }
    };
    json!({"program":program,"args":args,"elapsed_ms":start.elapsed().as_millis() as u64,"status":status,
        "truncated":out.len()>16384 || err.len()>4096,
        "stdout":String::from_utf8_lossy(&out[..out.len().min(16384)]),"stderr":String::from_utf8_lossy(&err[..err.len().min(4096)])})
}

async fn tcp_probe(peer: SocketAddr, protector: Option<&dyn dodo_core::SocketProtector>) -> Value {
    use dodo_core::AsNativeSocket;
    let start = Instant::now();
    let socket = if peer.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    };
    let socket = match socket {
        Ok(s) => s,
        Err(e) => return json!({"peer":peer,"error":e.to_string()}),
    };
    // Same peer is excluded from capture routes. Also bind to the physical iface on macOS.
    let binding = if let Some(p) = protector {
        if let Err(e) = p.protect(socket.as_native_socket()) {
            return json!({"peer":peer,"protect_error":e.to_string()});
        }
        json!({"protected":true})
    } else if cfg!(target_os = "macos") && peer.is_ipv4() && !peer.ip().is_loopback() {
        let route = command("/sbin/route", &["-n", "get", "default"]).await;
        let interface =
            crate::direct_bind::parse_default_iface(route["stdout"].as_str().unwrap_or(""))
                .unwrap_or("");
        if interface.is_empty() || interface.starts_with("utun") || interface.starts_with("tun") {
            return json!({"peer":peer,"bind_error":"physical default interface unavailable or is itself a tunnel","interface":interface});
        }
        match crate::direct_bind::ifindex_of(interface) {
            Ok(index) => match dodo_core::bind_ipv4_ifindex(socket.as_native_socket(), index) {
                Ok(()) => json!({"ifindex":index,"interface":interface}),
                Err(e) => return json!({"peer":peer,"bind_error":e.to_string()}),
            },
            _ => return json!({"peer":peer,"bind_error":"physical interface unavailable"}),
        }
    } else {
        json!({"binding":"OS route to configured server"})
    };
    match tokio::time::timeout(Duration::from_secs(3), socket.connect(peer)).await {
        Ok(Ok(s)) => {
            json!({"peer":peer,"ok":true,"local":s.local_addr().ok(),"binding":binding,"elapsed_ms":start.elapsed().as_millis() as u64})
        }
        Ok(Err(e)) => {
            json!({"peer":peer,"ok":false,"error":e.to_string(),"os_error":e.raw_os_error(),"binding":binding,"elapsed_ms":start.elapsed().as_millis() as u64})
        }
        Err(_) => {
            json!({"peer":peer,"ok":false,"timeout":true,"binding":binding,"elapsed_ms":start.elapsed().as_millis() as u64})
        }
    }
}

async fn h2_probe(target: &Target) -> Value {
    let Some(peer) = target.tcp_peer else {
        return json!({"skipped":"no configured TCP endpoint; no port guessed"});
    };
    if let Err(e) = crate::quic::ensure_safe_client_tls(peer, &target.tls) {
        return json!({"peer":peer,"ok":false,"error":e.to_string(),"elapsed_ms":0});
    }
    let start = Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let limits = dodo_transport::Limits {
            max_streams: 2,
            stream_window: 64 * 1024,
            connection_window: 64 * 1024,
            data_frame_budget: dodo_transport::Limits::MIN_DATA_FRAME_BUDGET,
        };
        let conn = dodo_transport::dial_h2_with_protector(
            peer,
            &target.sni,
            dodo_transport::client_tls(&target.tls)?,
            limits,
            target.protector.as_deref(),
        )
        .await?;
        let result = crate::quic::ping_capacity(&conn).await;
        conn.close(0u32.into(), b"diagnostic ping complete");
        result.map(|_| ())
    })
    .await;
    match result {
        Ok(Ok(())) => {
            json!({"peer":peer,"ok":true,"elapsed_ms":start.elapsed().as_millis() as u64,"authenticated":false})
        }
        Ok(Err(e)) => {
            json!({"peer":peer,"ok":false,"error":crate::flight_recorder::redact(&format!("{e:#}")),"elapsed_ms":start.elapsed().as_millis() as u64})
        }
        Err(_) => {
            json!({"peer":peer,"ok":false,"timeout":true,"elapsed_ms":start.elapsed().as_millis() as u64})
        }
    }
}

pub async fn collect(target: Target, cause: &'static str) {
    let id = uuid::Uuid::new_v4().to_string();
    crate::flight_recorder::record(
        "network_collection_begin",
        json!({"id":id,"cause":cause,"peer":target.peer,"tcp_peer":target.tcp_peer}),
    );
    #[cfg(windows)]
    if target.protector.is_some() {
        crate::win::evidence::refresh();
    }
    let snapshot = PLATFORM_SNAPSHOT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let platform = target.protector.is_some()
        || snapshot.is_some()
        || cfg!(any(windows, target_os = "android"));
    if platform {
        crate::flight_recorder::record(
            "platform_network_snapshot",
            json!({"collection_id":id, "snapshot":snapshot}),
        );
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    crate::flight_recorder::record(
        "process_status",
        json!({"collection_id":id, "source":"/proc/self/status", "result":process_status()}),
    );
    #[cfg(any(windows, target_os = "android"))]
    let os = async { Value::Null };
    #[cfg(all(unix, not(target_os = "android")))]
    let ip = target.peer.ip().to_string();
    #[cfg(all(unix, not(target_os = "android")))]
    let os = async {
        if platform {
            return Value::Null;
        }
        let pid = std::process::id().to_string();
        let process_args = ["-p", &pid, "-o", "pid=,ppid=,etime=,%cpu=,rss="];
        #[cfg(target_os = "macos")]
        let peer_args = ["-n", "get", &ip];
        #[cfg(not(target_os = "macos"))]
        let peer_args = ["route", "get", &ip];
        #[cfg(target_os = "macos")]
        let results = tokio::join!(
            command("/sbin/route", &peer_args),
            command("/sbin/route", &["-n", "get", "default"]),
            command("/sbin/ifconfig", &["-a"]),
            command("/usr/sbin/netstat", &["-ibn"]),
            command("/usr/sbin/netstat", &["-s", "-p", "udp"]),
            command("/usr/sbin/scutil", &["--dns"]),
            command("/usr/sbin/scutil", &["--nwi"]),
            command("/bin/ps", &process_args),
            command("/usr/sbin/arp", &["-an"])
        );
        #[cfg(not(target_os = "macos"))]
        let results = tokio::join!(
            command("ip", &peer_args),
            command("ip", &["route", "show", "default"]),
            command("ip", &["-s", "addr"]),
            command("ip", &["neigh"]),
            command("cat", &["/proc/net/snmp"]),
            command("cat", &["/etc/resolv.conf"]),
            command("cat", &["/proc/net/route"]),
            command("ps", &process_args)
        );
        serde_json::to_value(results).unwrap_or(Value::Null)
    };
    let tcp = async {
        match target.tcp_peer {
            Some(peer) => tcp_probe(peer, target.protector.as_deref()).await,
            None => json!({"skipped":"no TCP endpoint configured"}),
        }
    };
    let (os, tcp, h2) = tokio::join!(os, tcp, h2_probe(&target));
    if let Some(commands) = os.as_array() {
        for command in commands {
            crate::flight_recorder::record(
                "os_network",
                json!({"collection_id":id,"result":command}),
            );
        }
    }
    crate::flight_recorder::record(
        "network_collection_end",
        json!({"id":id,"cause":cause,"peer":target.peer,"direct_tcp":tcp,"tls_h2_ping":h2}),
    );
    #[cfg(target_os = "macos")]
    if let Some(default) = os.get(1).and_then(|v| v["stdout"].as_str()) {
        let gateway = default
            .lines()
            .find_map(|l| l.trim().strip_prefix("gateway:"))
            .and_then(|s| s.trim().parse::<std::net::Ipv4Addr>().ok());
        if let Some(gateway) = gateway {
            let gateway = gateway.to_string();
            let gw_args = ["-n", "-c", "1", "-W", "1000", &gateway];
            let peer_args = ["-n", "-c", "1", "-W", "1000", &ip];
            let (local, remote) = tokio::join!(
                command("/sbin/ping", &gw_args),
                command("/sbin/ping", &peer_args)
            );
            crate::flight_recorder::record(
                "icmp_echo_comparison",
                json!({"collection_id":id,"gateway":local,"server":remote,"note":"ICMP echo is not a UDP reachability test"}),
            );
        }
    }
}

/// Renew a short helper capture lease. It expires even if the client crashes.
#[cfg(windows)]
pub async fn observe_icmp(target: Target) {
    let _ = tokio::task::spawn_blocking(move || crate::win::evidence::echo(target.peer.ip())).await;
}
#[cfg(unix)]
pub async fn observe_icmp(target: Target) {
    let Some(helper) = target.helper else {
        crate::flight_recorder::record(
            "icmp_observer",
            if cfg!(any(windows, target_os = "android")) {
                json!({"mode":"ip_recverr","peer":target.peer,"source":"QUIC UDP socket","privileged":false})
            } else {
                json!({"available":false,"reason":"helper disabled"})
            },
        );
        return;
    };
    if !target.peer.is_ipv4() {
        crate::flight_recorder::record(
            "icmp_observer",
            json!({"available":false,"reason":"IPv6 ICMP capture not supported"}),
        );
        return;
    }
    let peer = target.peer;
    #[cfg(target_os = "macos")]
    let interface = {
        let route = command("/sbin/route", &["-n", "get", "default"]).await;
        crate::direct_bind::parse_default_iface(route["stdout"].as_str().unwrap_or(""))
            .unwrap_or("")
            .to_string()
    };
    #[cfg(not(target_os = "macos"))]
    let interface = "any".to_string();
    let result = tokio::time::timeout(Duration::from_secs(3), async {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let stream = tokio::net::UnixStream::connect(helper).await?;
        let cred = stream.peer_cred()?;
        let euid = unsafe { libc::geteuid() } as u32;
        if !dodo_bridge::control::is_allowed_peer_uid(cred.uid() as u32, euid, true) {
            anyhow::bail!("helper peer uid {} denied", cred.uid());
        }
        let (reader, mut writer) = stream.into_split();
        let mut request = serde_json::to_vec(&dodo_bridge::helper::HelperRequest::ObserveIcmp {
            peer,
            interface,
        })?;
        request.push(b'\n');
        writer.write_all(&request).await?;
        let mut line = String::new();
        BufReader::new(reader.take(256 * 1024))
            .read_line(&mut line)
            .await?;
        let response: dodo_bridge::helper::HelperResponse = serde_json::from_str(&line)?;
        Ok::<_, anyhow::Error>(response)
    })
    .await;
    let mut data = match result {
        Ok(Ok(reply)) => serde_json::to_value(reply).unwrap_or(Value::Null),
        Ok(Err(e)) => json!({"available":false,"error":format!("{e:#}")}),
        Err(_) => json!({"available":false,"error":"ICMP helper request timed out after 3s"}),
    };
    if let Some(body) = data.get_mut("data") {
        drain_icmp_events(body);
        if let Some(previous) = body.get_mut("previous_capture") {
            drain_icmp_events(previous);
        }
    }
    crate::flight_recorder::record("icmp_observer", data);
}

#[cfg(any(unix, test))]
fn drain_icmp_events(source: &mut Value) {
    static SEEN: OnceLock<Mutex<std::collections::VecDeque<(String, u64)>>> = OnceLock::new();
    let Some(id) = source["capture_id"].as_str().map(str::to_owned) else {
        return;
    };
    let events = source["events"].take();
    let mut seen = SEEN
        .get_or_init(|| Mutex::new(std::collections::VecDeque::new()))
        .lock()
        .unwrap();
    let last = seen
        .iter()
        .find(|(key, _)| key == &id)
        .map_or(0, |(_, n)| *n);
    let mut latest = last;
    let mut count = 0;
    if let Some(events) = events.as_array() {
        source["history_gap"] = json!(
            events
                .first()
                .and_then(|e| e["sequence"].as_u64())
                .unwrap_or(0)
                .saturating_sub(last.saturating_add(1))
        );
        for event in events {
            let sequence = event["sequence"].as_u64().unwrap_or(0);
            if sequence > last {
                crate::flight_recorder::record(
                    "icmp_error",
                    json!({"capture_id":id,"interface":source["interface"],"peer":source["peer"],"error":event}),
                );
                latest = latest.max(sequence);
                count += 1;
            }
        }
    }
    seen.retain(|(key, _)| key != &id);
    seen.push_back((id, latest));
    while seen.len() > 8 {
        seen.pop_front();
    }
    source["new_events_recorded"] = json!(count);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn platform_snapshot_preserves_routes_and_redacts_secrets() {
        use crate::flight_recorder;
        flight_recorder::init();
        flight_recorder::protect(["network-test-credential".into()]);
        set_platform_network_snapshot(Some(json!({
            "transport":"wifi", "privateDns":true, "droiTong":true,
            "vpn":{"excludeRoutes":["192.0.2.0/24"], "sessionToken":"hidden-token"},
            "networks":[{"ssid":"hidden-name", "description":"value network-test-credential"}],
        })));
        let target = Target {
            protector: None,
            peer: "127.0.0.1:443".parse().unwrap(),
            tcp_peer: None,
            tls: Default::default(),
            sni: "localhost".into(),
            helper: None,
        };
        collect(target, "platform_snapshot_test").await;
        set_platform_network_snapshot(None);
        let export = flight_recorder::export();
        let events = export["events"].as_array().unwrap();
        let end = events
            .iter()
            .find(|e| {
                e["kind"] == "network_collection_end"
                    && e["data"]["cause"] == "platform_snapshot_test"
            })
            .unwrap();
        let event = events
            .iter()
            .find(|e| {
                e["kind"] == "platform_network_snapshot"
                    && e["data"]["collection_id"] == end["data"]["id"]
            })
            .unwrap();
        let snapshot = &event["data"]["snapshot"];
        assert_eq!(snapshot["vpn"]["excludeRoutes"][0], "192.0.2.0/24");
        assert_eq!(snapshot["privateDns"], true);
        assert_eq!(snapshot["vpn"]["sessionToken"], "<REDACTED>");
        assert_eq!(snapshot["networks"][0]["ssid"], "<REDACTED>");
        assert_eq!(snapshot["networks"][0]["description"], "value <REDACTED>");
        assert!(
            !events
                .iter()
                .any(|e| e["kind"] == "os_network"
                    && e["data"]["collection_id"] == end["data"]["id"])
        );
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn stalled_collector_is_bounded_and_reported() {
        let start = Instant::now();
        let result = command("/bin/sleep", &["20"]).await;
        assert_eq!(result["status"]["timeout"], true);
        assert!(start.elapsed() < Duration::from_secs(4));
    }
    #[test]
    fn icmp_history_is_deduplicated_and_reports_overflow() {
        let mut first =
            json!({"capture_id":"unit-test-icmp-history","events":[{"sequence":5},{"sequence":6}]});
        drain_icmp_events(&mut first);
        assert_eq!(first["history_gap"], 4);
        assert_eq!(first["new_events_recorded"], 2);
        let mut repeat = json!({"capture_id":"unit-test-icmp-history","events":[{"sequence":5},{"sequence":6},{"sequence":7}]});
        drain_icmp_events(&mut repeat);
        assert_eq!(repeat["history_gap"], 0);
        assert_eq!(repeat["new_events_recorded"], 1);
    }
    #[tokio::test]
    async fn direct_tcp_success_and_refusal_are_distinct() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = listener.local_addr().unwrap();
        assert_eq!(tcp_probe(peer, None).await["ok"], true);
        drop(listener);
        let closed = tcp_probe(peer, None).await;
        assert_eq!(closed["ok"], false);
        assert!(closed["os_error"].is_number());
    }
}
