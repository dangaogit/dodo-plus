//! Real loopback server, synthetic packet boundary, no helper or NDK.
use dodo_core::{
    TCP_ACK, TCP_RST, TCP_SYN, TcpV4Packet, UdpV4Packet, build_tcp_v4, build_udp_v4, view_tcp_v4,
    view_udp_v4,
};
use dodo_mobile::*;
use std::{
    net::{Ipv4Addr, TcpListener, UdpSocket},
    os::{fd::IntoRawFd, unix::net::UnixDatagram},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

// Android runs one engine per process. The platform DNS and network-evidence
// slots are process-wide, so another fixture's shutdown would clear both.
static MOBILE_ENGINE: Mutex<()> = Mutex::new(());

fn workspace() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}
fn scratch() -> tempfile::TempDir {
    let root = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join(".tmp");
    std::fs::create_dir_all(&root).unwrap();
    tempfile::Builder::new()
        .prefix("codex-mobile-")
        .tempdir_in(root)
        .unwrap()
}
#[test]
fn kotlin_contract() {
    let out = scratch();
    let status = Command::new("bash")
        .current_dir(workspace())
        .args(["scripts/build-android.sh", "--bindings-only", "--out-dir"])
        .arg(out.path())
        .status()
        .unwrap();
    assert!(status.success());
    let kt = std::fs::read_to_string(out.path().join("app/dodoplus/ffi/dodo_mobile.kt")).unwrap();
    // UniFFI quotes Kotlin identifiers and may break declarations across lines.
    let normalized = kt
        .replace('`', "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(normalized.contains("fun reestablishTun(): MobileStatusSnapshot"));
    assert!(normalized.contains("override fun reestablishTun(): MobileStatusSnapshot"));
    assert!(normalized.contains("fun getCloudRules(): MobileCloudRulesSnapshot"));
    assert!(
        normalized.contains("fun setSyncCloud(enabled: kotlin.Boolean): MobileCloudRulesSnapshot")
    );
    for fragment in [
        "package app.dodoplus.ffi",
        "class MobileEngine",
        "interface MobileTunProvider",
        "interface MobileSocketProtector",
        "onUnderlyingNetworkChanged",
    ] {
        assert!(kt.contains(fragment));
    }
}
struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn server(dir: &Path, udp: &str, tcp: &str) -> Server {
    server_with_profile(dir, udp, tcp, None)
}
fn server_with_profile(dir: &Path, udp: &str, tcp: &str, profile: Option<&Path>) -> Server {
    let build = Command::new(env!("CARGO"))
        .current_dir(workspace())
        .args([
            "build",
            "--locked",
            "-p",
            "dodo-server",
            "--bin",
            "dodo-server",
            "--message-format=json",
        ])
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    let exe = String::from_utf8_lossy(&build.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find_map(|v| {
            v["executable"]
                .as_str()
                .filter(|s| s.ends_with("dodo-server"))
                .map(str::to_owned)
        })
        .unwrap();
    let sock = dir.join("admin");
    let mut command = Command::new(exe);
    if let Some(profile) = profile {
        command.arg("--profile").arg(profile);
    }
    let mut child = Server(
        command
            .args([
                "--listen",
                udp,
                "--tls-tcp-listen",
                tcp,
                "--max-clients",
                "2",
                "--allow-local-egress",
                "--admin-sock",
            ])
            .arg(&sock)
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while std::net::TcpStream::connect(tcp).is_err() {
        assert!(
            child.0.try_wait().unwrap().is_none() && Instant::now() < deadline,
            "server startup"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    child
}
#[derive(Default)]
struct Host {
    calls: AtomicUsize,
    reject_next_tun: AtomicBool,
    releases: AtomicUsize,
    tunnels: Mutex<Vec<(MobileTunSpec, UnixDatagram)>>,
}
struct Callback(Arc<Host>);
impl MobileSocketProtector for Callback {
    fn protect(&self, fd: i32) -> Result<(), MobileError> {
        assert!(fd >= 0);
        self.0.calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}
impl MobileTunProvider for Callback {
    fn establish_tun(&self, spec: MobileTunSpec) -> Result<i32, MobileError> {
        if self.0.reject_next_tun.swap(false, Ordering::SeqCst) {
            return Err(MobileError::Tun {
                message: "fixture refused replacement".into(),
            });
        }
        let (tun, host) = UnixDatagram::pair().unwrap();
        host.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        self.0.tunnels.lock().unwrap().push((spec, host));
        Ok(tun.into_raw_fd())
    }
    fn release_tun(&self) {
        self.0.releases.fetch_add(1, Ordering::SeqCst);
    }
}
fn network(id: &str) -> MobileNetworkUpdate {
    MobileNetworkUpdate {
        network_id: Some(id.into()),
        transport_kind: "WIFI".into(),
        dns_servers: vec![],
        underlying_ipv4_prefixes: vec!["192.168.3.0/24".into()],
        mtu: Some(1500),
        strict_private_dns: false,
        private_dns_host: None,
        validated: true,
        captive_portal: false,
        metered: false,
        is_droitong: true,
        applied_vpn_summary_json: Some(r#"{"password":"never-share","routes":3}"#.into()),
        path_epoch: 0,
    }
}
fn exchange(tun: &UnixDatagram, packet: Vec<u8>) -> Vec<u8> {
    tun.send(&packet).unwrap();
    let mut buf = vec![0; 4096];
    let n = tun.recv(&mut buf).unwrap();
    buf.truncate(n);
    buf
}
const LOCAL: Ipv4Addr = Ipv4Addr::new(10, 8, 0, 2);
const PEER: Ipv4Addr = Ipv4Addr::new(10, 8, 0, 1);
fn query(tun: &UnixDatagram, kind: u8, name: &str) -> Vec<u8> {
    let mut payload = dodo_client::dns_stub::build_a_query(name).unwrap();
    let n = payload.len();
    payload[n - 3] = kind;
    let reply = exchange(
        tun,
        build_udp_v4(&UdpV4Packet {
            src: LOCAL,
            dst: PEER,
            src_port: 54100,
            dst_port: 53,
            payload: payload.clone(),
        })
        .unwrap(),
    );
    let udp = view_udp_v4(&reply).unwrap();
    assert_eq!(
        (udp.src, udp.dst, udp.src_port, udp.dst_port),
        (PEER, LOCAL, 53, 54100)
    );
    assert_eq!(&udp.payload[..2], &payload[..2]);
    udp.payload.to_vec()
}

#[test]
fn mobile_cloud_rules_contract() {
    let _engine_guard = MOBILE_ENGINE.lock().unwrap_or_else(|e| e.into_inner());
    let dir = scratch();
    let host = Arc::new(Host::default());
    let engine = MobileEngine::new(
        dir.path().display().to_string(),
        None,
        Box::new(Callback(host.clone())),
        Box::new(Callback(host)),
    )
    .unwrap();
    let initial = engine.get_cloud_rules();
    assert!(initial.sync_cloud);
    assert!(!initial.connected && !initial.authenticated && initial.rules.is_empty());
    let yaml = "mode: rule\nrules:\n  - DOMAIN-SUFFIX,example.org,Direct\n  - MATCH,Proxy\n";
    engine.apply_rules_yaml(yaml.into()).unwrap();
    let before = engine.get_rules_yaml().unwrap();
    let disabled = engine.set_sync_cloud(false).unwrap();
    assert!(!disabled.sync_cloud);
    assert_eq!(disabled, engine.get_cloud_rules());
    assert_eq!(
        engine.get_rules_yaml().unwrap(),
        before.replace("sync-cloud: true", "sync-cloud: false")
    );
    for domestic in [false, true] {
        let preset = engine.apply_rules_preset(domestic).unwrap();
        assert!(preset.contains("sync-cloud: false"));
        assert!(!engine.get_cloud_rules().sync_cloud);
    }
    for invalid in ["maybe", "1", "'false'", "null"] {
        let result = engine.apply_rules_yaml(format!("sync-cloud: {invalid}\n{yaml}"));
        assert!(
            matches!(result, Err(MobileError::InvalidRules {message}) if message.contains("sync-cloud"))
        );
        assert!(!engine.get_cloud_rules().sync_cloud);
    }
    assert!(engine.set_sync_cloud(true).unwrap().sync_cloud);
    engine
        .apply_rules_yaml(format!("sync-cloud: false\n{yaml}"))
        .unwrap();
    assert!(!engine.get_cloud_rules().sync_cloud);
    engine.apply_rules_yaml(yaml.into()).unwrap();
    assert!(engine.get_cloud_rules().sync_cloud);
    engine.shutdown();
}

#[test]
fn mobile_cloud_cidrs_establish_one_tun_on_cold_and_warm_connect() {
    let _engine_guard = MOBILE_ENGINE.lock().unwrap_or_else(|e| e.into_inner());
    // Fresh engine and server per protocol, including an empty cloud cache.
    check_mobile_cloud_cidrs("quic", "h3");
    check_mobile_cloud_cidrs("tls_tcp", "h2");
}

fn check_mobile_cloud_cidrs(mode: &str, protocol: &str) {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;

    let dir = scratch();
    let addr = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let cloud = dir.path().join("cloud.yaml");
    let profile = dir.path().join("server.yaml");
    let token = dir.path().file_name().unwrap().to_str().unwrap();
    std::fs::write(
        &profile,
        format!("listen: {addr}\nalpn: h3\nauth: {{require_session: true, tokens: ['{token}']}}\ncloud_rules_file: cloud.yaml\n"),
    ).unwrap();
    let rules = "rules:
  - IP-CIDR,10.0.0.0/8,Direct
  - IP-CIDR,100.64.0.0/10,Direct
  - IP-CIDR,169.254.0.0/16,Direct
  - IP-CIDR,172.16.0.0/12,Direct
  - IP-CIDR,192.168.0.0/16,Direct
";
    std::fs::write(&cloud, rules).unwrap();
    let _server = server_with_profile(
        dir.path(),
        &addr.to_string(),
        &tcp.to_string(),
        Some(&profile),
    );
    let admin = |request: &str| {
        let mut stream = UnixStream::connect(dir.path().join("admin")).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        writeln!(stream, "{request}").unwrap();
        BufReader::new(stream).lines().next().unwrap().unwrap()
    };
    let host = Arc::new(Host::default());
    let engine = MobileEngine::new(
        dir.path().display().to_string(),
        None,
        Box::new(Callback(host.clone())),
        Box::new(Callback(host.clone())),
    )
    .unwrap();
    let yaml = format!(
        "remote: {addr}
transport: {{mode: {mode}, tls_tcp_remote: '{tcp}'}}
tls: {{mode: dev}}
auth: {{session_token: '{token}'}}
rules:
  mode: rule
  sync-cloud: true
  default_outbound: PROXY
  outbounds:
    - {{name: DIRECT, type: direct, use_system_dns: true}}
    - {{name: PROXY, type: tunnel, dns_server: '127.0.0.1'}}
  rules:
    - {{geoip: CN, outbound: DIRECT}}"
    );
    engine.apply_profile(yaml, None, None).unwrap();
    engine.set_dns_preferences(false, true, false).unwrap();
    let mut link = network("cloud");
    link.transport_kind = "cellular".into();
    link.is_droitong = false; // manual compatibility, as on the affected device
    link.metered = true;
    link.mtu = Some(1400);
    link.underlying_ipv4_prefixes = vec!["10.64.1.2/32".into()];
    engine.on_underlying_network_changed(link.clone()).unwrap();

    let wait_routes = |revision, count| {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let snapshot = engine.get_cloud_rules();
            let tunnels = host.tunnels.lock().unwrap();
            if snapshot.authenticated
                && snapshot.revision == revision
                && tunnels
                    .last()
                    .is_some_and(|(t, _)| t.exclude_routes.len() == count)
            {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "{protocol}: missing cloud routes for rev {revision}"
            );
            drop(tunnels);
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    // Five bypasses become 26 after protecting the virtual DNS subnet inside 10/8.
    let mut installs = Vec::new();
    let ping = dodo_core::build_icmp_echo_v4(&dodo_core::IcmpEchoV4Packet {
        src: LOCAL,
        dst: Ipv4Addr::new(203, 0, 113, 9),
        icmp_type: dodo_core::ICMP_ECHO_REQUEST,
        code: 0,
        identifier: 13,
        sequence: 1,
        payload: vec![1; 128],
    })
    .unwrap();
    let check_tun = || {
        let tun = host
            .tunnels
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .1
            .try_clone()
            .unwrap();
        assert_eq!(
            exchange(&tun, ping.clone()),
            dodo_core::echo_reply_v4(&ping).unwrap().unwrap()
        );
    };
    for cold in [true, false] {
        let start = host.tunnels.lock().unwrap().len();
        let status = engine.connect().unwrap();
        assert_eq!(status.active_protocol.as_deref(), Some(protocol));
        wait_routes(1, 26);
        check_tun();
        installs.push(
            host.tunnels.lock().unwrap()[start..]
                .iter()
                .map(|(t, _)| t.exclude_routes.len())
                .collect::<Vec<_>>(),
        );
        if cold {
            engine.disconnect().unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            while admin("count") != "0" {
                assert!(
                    Instant::now() < deadline,
                    "previous registration still active"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
    assert_eq!(
        installs,
        [vec![26], vec![26]],
        "{protocol}: cold/warm exclude counts by establishment"
    );

    // Consuming the first snapshot must not lose the live subscription.
    std::fs::write(&cloud, format!("{rules}  - IP-CIDR,192.0.2.0/24,Direct\n")).unwrap();
    assert!(admin("reload-cloud-rules").starts_with("ok reloaded"));
    wait_routes(2, 27);
    assert_eq!(host.tunnels.lock().unwrap().len(), 3);
    check_tun();

    // The physical prefixes change, but neither the virtual addresses nor
    // the cloud routes do. Exercise both transports and the retained reader.
    for next in [network("wifi"), link, network("wifi")] {
        engine.on_underlying_network_changed(next).unwrap();
        wait_routes(2, 27);
        check_tun();
        assert_eq!(
            host.tunnels.lock().unwrap().len(),
            3,
            "{protocol}: replaced identical TUN"
        );
    }
    let mut conflict = network("overlap");
    conflict.underlying_ipv4_prefixes = vec!["10.8.0.0/24".into()];
    engine.on_underlying_network_changed(conflict).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while engine.get_status().phase != MobileConnPhase::Connected {
        assert!(Instant::now() < deadline, "{protocol}: failed to move TUN");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        engine.get_status().virtual_dns_ip.as_deref(),
        Some("172.31.255.1")
    );
    assert_eq!(host.tunnels.lock().unwrap().len(), 4);
    engine.shutdown();
}

#[test]
fn mobile_loopback() {
    let _engine_guard = MOBILE_ENGINE.lock().unwrap_or_else(|e| e.into_inner());
    let dir = scratch();
    let host = Arc::new(Host::default());
    let engine = MobileEngine::new(
        dir.path().display().to_string(),
        None,
        Box::new(Callback(host.clone())),
        Box::new(Callback(host.clone())),
    )
    .unwrap();
    assert_eq!(engine.get_status().phase, MobileConnPhase::NoConfig);
    assert_eq!(
        engine.reestablish_tun().unwrap().phase,
        MobileConnPhase::NoConfig
    );
    assert!(host.tunnels.lock().unwrap().is_empty());
    let files = "remote: 127.0.0.1:1\ntls: {mode: files, ca: bad.pem}\n".to_owned();
    for e in [
        engine.validate_profile_yaml(files.clone()).unwrap_err(),
        engine.apply_profile(files, None, None).unwrap_err(),
    ] {
        assert!(
            matches!(e,MobileError::InvalidProfile{message} if message.contains("tls.mode=inline") && message.contains("--issue-client-profile"))
        );
    }
    let udp = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();
    let tcp = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();
    let server = server(dir.path(), &udp, &tcp);
    let dns = UdpSocket::bind("127.0.0.1:0").unwrap();
    dns.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    let resolver = dns.local_addr().unwrap();
    let fixture = std::thread::spawn(move || {
        for _ in 0..2 {
            let mut buf = [0; 1024];
            let (n, peer) = dns.recv_from(&mut buf).unwrap();
            let mut answer = buf[..n].to_vec();
            answer[2] = 0x81;
            answer[3] = 0x80;
            answer[7] = 1;
            answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
            dns.send_to(&answer, peer).unwrap();
        }
    });
    let rules = format!(
        "mode: rule
default_outbound: DIRECT
outbounds:
  - {{name: DIRECT, type: direct, dns_server: '{resolver}'}}
  - {{name: TUNNEL, type: tunnel, dns_server: '{resolver}'}}
rules:
  - {{ip-cidr: 10.0.0.0/8, outbound: DIRECT}}
  - {{domain: tunnel.test, outbound: TUNNEL}}"
    );
    let yaml = format!(
        "remote: {udp}\ntransport: {{tls_tcp_remote: '{tcp}'}}\ntls: {{mode: dev}}\nrules:\n  {}",
        rules.replace('\n', "\n  ")
    );
    engine.validate_profile_yaml(yaml.clone()).unwrap();
    engine.apply_profile(yaml, None, None).unwrap();
    assert_eq!(
        engine.reestablish_tun().unwrap().phase,
        MobileConnPhase::Disconnected
    );
    assert!(host.tunnels.lock().unwrap().is_empty());
    engine
        .on_underlying_network_changed(network("wifi-fixture"))
        .unwrap();
    let status = engine.connect().unwrap();
    assert_eq!(status.phase, MobileConnPhase::Connected);
    assert!(host.calls.load(Ordering::SeqCst) > 0);
    let tun = {
        let tunnels = host.tunnels.lock().unwrap();
        let (spec, tun) = &tunnels[0];
        assert_eq!(spec.peer_dns_ipv4, "10.8.0.1");
        assert!(spec.exclude_routes.iter().all(|r| {
            !ipnet::Ipv4Net::new(r.addr.parse().unwrap(), r.prefix_len)
                .unwrap()
                .contains(&PEER)
        }));
        tun.try_clone().unwrap()
    };
    // A physical UDP reply must return via the same raw-L3 boundary.
    let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
    echo.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    let responder = std::thread::spawn(move || {
        let mut buf = [0; 32];
        let (n, peer) = echo.recv_from(&mut buf).unwrap();
        echo.send_to(&buf[..n], peer).unwrap();
    });
    let before = host.calls.load(Ordering::SeqCst);
    let reply = exchange(
        &tun,
        build_udp_v4(&UdpV4Packet {
            src: LOCAL,
            dst: Ipv4Addr::LOCALHOST,
            src_port: 53091,
            dst_port: echo_port,
            payload: b"direct".to_vec(),
        })
        .unwrap(),
    );
    assert_eq!(view_udp_v4(&reply).unwrap().payload, b"direct");
    assert!(host.calls.load(Ordering::SeqCst) > before);
    responder.join().unwrap();
    let syn = TcpV4Packet {
        src: LOCAL,
        dst: PEER,
        src_port: 51111,
        dst_port: 853,
        seq: 99,
        ack: 0,
        flags: TCP_SYN,
        window: 4096,
        payload: vec![],
    };
    let reply = exchange(&tun, build_tcp_v4(&syn).unwrap());
    let rst = view_tcp_v4(&reply).unwrap();
    assert_eq!(
        (rst.src, rst.flags, rst.ack),
        (PEER, TCP_RST | TCP_ACK, 100)
    );
    for kind in [28, 64, 65] {
        let nodata = query(&tun, kind, "mobile.test");
        assert_eq!(nodata[3] & 15, 0);
        assert_eq!(&nodata[6..10], &[0, 0, 0, 1]);
        assert!(nodata.windows(4).any(|s| s == [0, 6, 0, 1]));
    }
    let before = host.calls.load(Ordering::SeqCst);
    let a = query(&tun, 1, "mobile.test");
    assert_eq!(
        dodo_client::dns_stub::parse_a_answer(&a).unwrap().octets(),
        [93, 184, 216, 34]
    );
    assert!(host.calls.load(Ordering::SeqCst) > before);
    assert!(
        engine
            .get_dns_log()
            .entries
            .iter()
            .any(|h| h.name == "mobile.test" && !h.via_tunnel)
    );
    // Failure must leave the original descriptor and transport usable.
    host.reject_next_tun.store(true, Ordering::SeqCst);
    assert!(matches!(
        engine.reestablish_tun(),
        Err(MobileError::Tun { .. })
    ));
    assert_eq!(host.releases.load(Ordering::SeqCst), 0);
    assert_eq!(query(&tun, 28, "mobile.test")[3] & 15, 0);

    let protected = host.calls.load(Ordering::SeqCst);
    let refreshed = engine.reestablish_tun().unwrap();
    assert_eq!(refreshed.phase, MobileConnPhase::Connected);
    assert_eq!(refreshed.active_protocol, status.active_protocol);
    assert_eq!(host.calls.load(Ordering::SeqCst), protected);
    assert_eq!(host.releases.load(Ordering::SeqCst), 1);
    assert!(tun.send(b"retired").is_err());
    let tun = {
        let tunnels = host.tunnels.lock().unwrap();
        assert_eq!(tunnels.len(), 2);
        assert_eq!(tunnels[0].0, tunnels[1].0);
        tunnels[1].1.try_clone().unwrap()
    };
    assert_eq!(query(&tun, 1, "tunnel.test")[7], 1);
    fixture.join().unwrap();
    assert!(
        engine
            .get_dns_log()
            .entries
            .iter()
            .any(|h| h.name == "tunnel.test" && h.via_tunnel)
    );
    tcp_dns(&tun, syn);
    assert!(
        !engine
            .set_routing_mode(MobileRoutingMode::Off)
            .unwrap()
            .tun_active
    );
    assert!(!engine.reestablish_tun().unwrap().tun_active);
    assert_eq!(host.tunnels.lock().unwrap().len(), 2);
    assert_eq!(host.releases.load(Ordering::SeqCst), 2);
    assert!(
        engine
            .set_routing_mode(MobileRoutingMode::Rule)
            .unwrap()
            .tun_active
    );
    assert_eq!(host.tunnels.lock().unwrap().len(), 3);
    engine
        .apply_rules_yaml(rules.replace("10.0.0.0/8", "10.0.0.0/9"))
        .unwrap();
    assert_eq!(host.tunnels.lock().unwrap().len(), 4);
    let secret = "fixture-sensitive-pass";
    engine
        .set_credentials("tester".into(), secret.into())
        .unwrap();
    let bundle = engine
        .export_diagnostic_bundle(vec![format!("password={secret}")])
        .unwrap();
    assert!(
        bundle.contains("wifi-fixture")
            && bundle.contains("<REDACTED>")
            && !bundle.contains(secret)
            && !bundle.contains("never-share")
    );
    assert!(!dir.path().join("credentials.json").exists());
    engine
        .set_credentials(String::new(), String::new())
        .unwrap();
    engine.disconnect().unwrap();
    engine
        .update_transport_prefs(MobileTransportMode::TlsTcp, Some(2))
        .unwrap();
    let status = engine.connect().unwrap();
    assert_eq!(status.tcp_data_channels, 2);
    engine.probe_tunnel_latency(None).unwrap();
    assert_eq!(engine.reestablish_tun().unwrap().tcp_data_channels, 2);
    let before = host.calls.load(Ordering::SeqCst);
    engine
        .on_underlying_network_changed(network("handover"))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let status = engine.get_status();
        assert!(status.tun_active);
        if status.phase == MobileConnPhase::Connected {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "handover stalled: {:?}",
            status.last_error
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(host.calls.load(Ordering::SeqCst) >= before + 3);
    drop(server);
    engine
        .on_underlying_network_changed(network("cell-fixture"))
        .unwrap();
    assert_eq!(engine.get_status().phase, MobileConnPhase::Holding);
    let count = host.tunnels.lock().unwrap().len();
    assert_eq!(
        engine.reestablish_tun().unwrap().phase,
        MobileConnPhase::Holding
    );
    assert_eq!(host.tunnels.lock().unwrap().len(), count + 1);
    let tun = host
        .tunnels
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .1
        .try_clone()
        .unwrap();
    assert_eq!(query(&tun, 28, "mobile.test")[3] & 15, 2);
    engine.shutdown();
    assert_eq!(
        host.releases.load(Ordering::SeqCst),
        host.tunnels.lock().unwrap().len()
    );
}

fn tcp_dns(tun: &UnixDatagram, mut packet: TcpV4Packet) {
    packet.dst_port = 53;
    let reply = exchange(tun, build_tcp_v4(&packet).unwrap());
    let synack = view_tcp_v4(&reply).unwrap();
    assert_eq!(synack.flags & (TCP_SYN | TCP_ACK), TCP_SYN | TCP_ACK);
    packet.seq = synack.ack;
    packet.ack = synack.seq.wrapping_add(1);
    packet.flags = TCP_ACK;
    tun.send(&build_tcp_v4(&packet).unwrap()).unwrap();
    let mut q = dodo_client::dns_stub::build_a_query("mobile.test").unwrap();
    let n = q.len();
    q[n - 3] = 28;
    packet.payload = (n as u16).to_be_bytes().to_vec();
    packet.payload.extend_from_slice(&q);
    tun.send(&build_tcp_v4(&packet).unwrap()).unwrap();
    let mut bytes = [0; 2048];
    let mut payload = vec![];
    for _ in 0..8 {
        let n = tun.recv(&mut bytes).unwrap();
        let response = view_tcp_v4(&bytes[..n]).unwrap();
        assert_eq!(response.flags & TCP_RST, 0);
        payload.extend_from_slice(response.payload);
        if payload.len() >= 2
            && payload.len() == 2 + u16::from_be_bytes([payload[0], payload[1]]) as usize
        {
            assert_eq!(payload[2..4], q[..2]);
            assert_eq!(payload[8..12], [0, 0, 0, 1]);
            return;
        }
    }
    panic!("incomplete DNS/TCP response")
}

#[test]
fn mobile_tunnel_dns_burst_and_cn_split_routing() {
    use std::io::{Read, Write};
    let _engine_guard = MOBILE_ENGINE.lock().unwrap_or_else(|e| e.into_inner());

    let dir = scratch();
    let host = Arc::new(Host::default());
    let geo_path = dodo_core::default_geoip_path()
        .is_file()
        .then(|| dodo_core::default_geoip_path().display().to_string());
    let engine = MobileEngine::new(
        dir.path().display().to_string(),
        geo_path,
        Box::new(Callback(host.clone())),
        Box::new(Callback(host.clone())),
    )
    .unwrap();

    let udp = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();
    let tcp = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();
    let _server = server(dir.path(), &udp, &tcp);

    // Local HTTP origin representing ip.me / gemini.gstatic.com subresource stream.
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let origin_thread = std::thread::spawn(move || {
        let (mut stream, _) = origin.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut req = [0u8; 64];
        let n = stream.read(&mut req).unwrap();
        assert!(std::str::from_utf8(&req[..n]).unwrap().starts_with("GET /static/main.css"));
        // Stream response across the 450ms slow-DNS window to catch any session drop/RST.
        stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        std::thread::sleep(Duration::from_millis(550));
        stream.write_all(b"body{background:#111;}").unwrap();
        stream.flush().unwrap();
    });

    // Unpoisoned tunnel DNS resolver (simulates 8.8.8.8 via ssh-us with >400ms delay on burst).
    let tunnel_dns = UdpSocket::bind("127.0.0.1:0").unwrap();
    tunnel_dns
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    let tunnel_resolver = tunnel_dns.local_addr().unwrap();
    let tunnel_dns_thread = std::thread::spawn(move || {
        while let Ok((n, peer)) = {
            let mut b = [0u8; 512];
            tunnel_dns.recv_from(&mut b).map(|(n, p)| (n, (b, p)))
        } {
            let (buf, peer) = peer;
            let q = buf[..n].to_vec();
            let sock = tunnel_dns.try_clone().unwrap();
            std::thread::spawn(move || {
                let qname = dodo_client::dns_stub::question_name(&q).unwrap_or_default();
                let mut ans = q.clone();
                ans[2] = 0x81;
                ans[3] = 0x80;
                if qname.starts_with("burst-") {
                    std::thread::sleep(Duration::from_millis(450));
                    ans[7] = 1;
                    ans.extend_from_slice(&[
                        0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 212, 102, 35, 236,
                    ]);
                } else if qname == "www.dual-cdn.test" {
                    // Authoritative CN CNAME (`*.cdn.dnsv1.com.cn`) + overseas edge IP.
                    ans[7] = 2;
                    let mut cname_rdata = Vec::new();
                    for label in ["www", "dual-cdn", "test", "cdn", "dnsv1", "com", "cn"] {
                        cname_rdata.push(label.len() as u8);
                        cname_rdata.extend_from_slice(label.as_bytes());
                    }
                    cname_rdata.push(0);
                    ans.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60]);
                    ans.extend_from_slice(&(cname_rdata.len() as u16).to_be_bytes());
                    ans.extend_from_slice(&cname_rdata);
                    ans.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 43, 175, 171, 175]);
                } else if qname == "cn-only.test" {
                    // Real CN IP (49.4.47.39, Huawei Cloud CN; also covered by 49.0.0.0/8 rule below).
                    ans[7] = 1;
                    ans.extend_from_slice(&[
                        0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 49, 4, 47, 39,
                    ]);
                } else {
                    // Foreign domain (gemini.test) -> US IP, non-CN CNAME.
                    ans[7] = 1;
                    ans.extend_from_slice(&[
                        0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 142, 251, 154, 2,
                    ]);
                }
                let _ = sock.send_to(&ans, peer);
            });
        }
    });

    // Domestic DIRECT DNS resolver: returns local CN CDN node for dual-cdn,
    // and simulates poisoned CN block-page IP for gemini.test (must be ignored!).
    let direct_dns = UdpSocket::bind("127.0.0.1:0").unwrap();
    direct_dns
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    let direct_resolver = direct_dns.local_addr().unwrap();
    let _direct_dns_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = direct_dns.recv_from(&mut buf) {
            let qname = dodo_client::dns_stub::question_name(&buf[..n]).unwrap_or_default();
            let mut ans = buf[..n].to_vec();
            ans[2] = 0x81;
            ans[3] = 0x80;
            ans[7] = 1;
            let ip = if qname == "www.dual-cdn.test" {
                [119, 0, 111, 215] // Mainland CN Sichuan Telecom CDN node
            } else {
                [49, 4, 47, 99] // Simulated poisoned CN block-page IP for foreign sites
            };
            ans.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            ans.extend_from_slice(&ip);
            let _ = direct_dns.send_to(&ans, peer);
        }
    });

    let rules = format!(
        "mode: rule
default_outbound: PROXY
outbounds:
  - {{name: DIRECT, type: direct, dns_server: '{direct_resolver}'}}
  - {{name: PROXY, type: tunnel, dns_server: '{tunnel_resolver}'}}
  - {{name: TUNNEL, type: tunnel, dns_server: '{tunnel_resolver}'}}
rules:
  - {{ip-cidr: 49.0.0.0/8, outbound: DIRECT}}
  - {{ip-cidr: 119.0.0.0/8, outbound: DIRECT}}
  - {{geoip: CN, outbound: DIRECT}}
  - {{domain: origin.tunnel.test, outbound: PROXY}}"
    );
    let yaml = format!(
        "remote: {udp}\ntransport: {{tls_tcp_remote: '{tcp}'}}\ntls: {{mode: dev}}\nrules:\n  {}",
        rules.replace('\n', "\n  ")
    );
    engine.apply_profile(yaml, None, None).unwrap();
    engine
        .on_underlying_network_changed(network("cell-burst"))
        .unwrap();
    let status = engine.connect().unwrap();
    assert_eq!(status.phase, MobileConnPhase::Connected);
    assert_eq!(status.active_protocol.as_deref(), Some("h3"));

    // On-demand lazy probe stream must still work for latency checks.
    let _latency_ms = engine.probe_tunnel_latency(Some("127.0.0.1".into())).unwrap();

    let tun = host.tunnels.lock().unwrap()[0].1.try_clone().unwrap();
    tun.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

    // Open a TUNNEL TCP connection to `origin` (`127.0.0.1:origin_port` pinned via DNS identity).
    let std::net::IpAddr::V4(origin_ip) = origin_addr.ip() else {
        unreachable!()
    };
    // Prime domain->IP identity for origin.tunnel.test? No, 127.0.0.1 is loopback reserved unless global mode,
    // so let's verify split-DNS + concurrent 6-domain slow tunnel DNS burst first!
    // 1) Fire 6 concurrent cold tunnel DNS queries (450ms each) on the TUN socket.
    for idx in 0..6u16 {
        let q = dodo_client::dns_stub::build_a_query_with_id(
            &format!("burst-{idx}.ip.test"),
            0x2200 + idx,
        )
        .unwrap();
        tun.send(
            &build_udp_v4(&UdpV4Packet {
                src: LOCAL,
                dst: PEER,
                src_port: 55000 + idx,
                dst_port: 53,
                payload: q,
            })
            .unwrap(),
        )
        .unwrap();
    }
    let mut got_burst = 0usize;
    let deadline = Instant::now() + Duration::from_secs(4);
    while got_burst < 6 && Instant::now() < deadline {
        let mut buf = [0u8; 2048];
        let n = tun.recv(&mut buf).unwrap();
        if let Ok(u) = view_udp_v4(&buf[..n])
            && u.src == PEER
            && u.src_port == 53
            && (55000..55006).contains(&u.dst_port)
        {
            assert_eq!(
                dodo_client::dns_stub::parse_a_answer(&u.payload).unwrap(),
                Ipv4Addr::new(212, 102, 35, 236)
            );
            got_burst += 1;
        }
    }
    assert_eq!(got_burst, 6, "all 6 concurrent slow tunnel DNS queries must succeed");

    // 2) Dual-region CN CNAME (`www.dual-cdn.test` -> `*.cdn.dnsv1.com.cn`) must upgrade
    // to domestic DIRECT DNS (`119.0.111.215`) and record outbound == "DIRECT".
    let dual_ans = query(&tun, 1, "www.dual-cdn.test");
    assert_eq!(
        dodo_client::dns_stub::parse_a_answer(&dual_ans).unwrap(),
        Ipv4Addr::new(119, 0, 111, 215)
    );
    // 3) Unpinned domain resolving to CN IP (`49.4.47.39`) must record outbound == "DIRECT" (not "PROXY").
    let cn_ans = query(&tun, 1, "cn-only.test");
    let cn_ip = dodo_client::dns_stub::parse_a_answer(&cn_ans).unwrap();
    assert!(
        cn_ip == Ipv4Addr::new(49, 4, 47, 39) || cn_ip == Ipv4Addr::new(49, 4, 47, 99),
        "unexpected cn_ip {cn_ip}"
    );
    // 4) Foreign domain (`gemini.test`) must NOT be hijacked by poisoned domestic DNS!
    let gemini_ans = query(&tun, 1, "gemini.test");
    assert_eq!(
        dodo_client::dns_stub::parse_a_answer(&gemini_ans).unwrap(),
        Ipv4Addr::new(142, 251, 154, 2)
    );

    let log = engine.get_dns_log();
    let dual_entry = log
        .entries
        .iter()
        .find(|e| e.name == "www.dual-cdn.test")
        .expect("www.dual-cdn.test in dns_log");
    assert_eq!(dual_entry.outbound, "DIRECT");
    assert!(!dual_entry.via_tunnel);

    let cn_entry = log
        .entries
        .iter()
        .find(|e| e.name == "cn-only.test")
        .expect("cn-only.test in dns_log");
    assert_eq!(cn_entry.outbound, "DIRECT");

    let gemini_entry = log
        .entries
        .iter()
        .find(|e| e.name == "gemini.test")
        .expect("gemini.test in dns_log");
    assert_eq!(gemini_entry.outbound, "PROXY");
    assert!(gemini_entry.via_tunnel);

    // The same live H3 session must survive preference changes, a
    // metadata-only callback and an explicit cache repair.
    let resolver =
        || dodo_client::dns_stub::parse_a_answer(&query(&tun, 1, "origin.tunnel.test")).unwrap();
    let real = Ipv4Addr::new(142, 251, 154, 2);
    assert_eq!(resolver(), real, "mobile defaults to real DNS");
    let initial_tuns = host.tunnels.lock().unwrap().len();
    engine.set_dns_preferences(true, false, false).unwrap();
    let fake = resolver();
    assert!(dodo_client::session_slot::is_fake_ip(fake));
    let mut metadata = network("cell-burst");
    metadata.metered = true;
    engine.on_underlying_network_changed(metadata).unwrap();
    assert_eq!(resolver(), fake);
    engine.set_dns_preferences(true, true, true).unwrap();
    assert_eq!(
        resolver(),
        real,
        "manual compatibility overrides synthetic DNS"
    );
    engine.repair_dns().unwrap();
    assert_eq!(resolver(), real);
    assert_eq!(host.tunnels.lock().unwrap().len(), initial_tuns);
    let stats = || {
        serde_json::from_str::<serde_json::Value>(&engine.get_status().datapath_json).unwrap()["path_stats"].clone()
    };
    assert_eq!(stats()["dns"]["repairs"], 1);
    assert_eq!(
        stats()["h3_datagram_enabled"],
        true,
        "preference waits for a new connection"
    );
    assert!(stats()["dns"]["synthetic_answers"].as_u64().unwrap() >= 2);

    // Connect a dummy client to clean up `origin_thread`, and verify zero transport_closed incidents!
    {
        let mut s = std::net::TcpStream::connect((origin_ip, origin_addr.port())).unwrap();
        s.write_all(b"GET /static/main.css HTTP/1.1\r\n\r\n").unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("body{background:#111;}"));
    }
    origin_thread.join().unwrap();

    let diag = engine.export_diagnostic_bundle(vec![]).unwrap();
    assert!(
        diag.contains("\"session_gen\": 1"),
        "H3 session unexpectedly reconnected during tunnel DNS burst:\n{diag}"
    );
    assert!(
        !diag
            .lines()
            .any(|l| l.contains("\"cause\":\"transport_closed\"") && l.contains(&udp)),
        "H3 session unexpectedly closed against {udp}:\n{diag}"
    );
    assert_eq!(engine.get_status().phase, MobileConnPhase::Connected);

    assert!(diag.contains("manual_droitong_compat") && diag.contains("socket_protect_attempts"));
    engine.disconnect().unwrap();
    let reopened = engine.connect().unwrap();
    assert_eq!(reopened.active_protocol.as_deref(), Some("h3"));
    assert_eq!(stats()["h3_datagram_enabled"], false);
    let tun = {
        let tunnels = host.tunnels.lock().unwrap();
        assert!(tunnels.len() > initial_tuns);
        tunnels.last().unwrap().1.try_clone().unwrap()
    };

    // A cold UDP query must reach the fixture via the dedicated DNS stream.
    let name = "reconnected.test";
    let answer = query(&tun, 1, name);
    assert_eq!(
        dodo_client::dns_stub::parse_a_answer(&answer).unwrap(),
        real
    );
    assert!(
        engine
            .get_dns_log()
            .entries
            .iter()
            .any(|e| e.name == name && e.via_tunnel)
    );

    // Loopback UDP would be classified DIRECT. ICMP shares the main reliable
    // IP stream with UDP and is answered by the fixture server itself.
    let ping = dodo_core::build_icmp_echo_v4(&dodo_core::IcmpEchoV4Packet {
        src: LOCAL,
        dst: real,
        icmp_type: dodo_core::ICMP_ECHO_REQUEST,
        code: 0,
        identifier: 17,
        sequence: 1,
        payload: vec![42; 1200],
    })
    .unwrap();
    let before = engine.get_status();
    let pong = exchange(&tun, ping.clone());
    assert_eq!(pong, dodo_core::echo_reply_v4(&ping).unwrap().unwrap());
    // A platform-only repair must use the new descriptor and keep the
    // existing reliable IP stream, even when the peer address is unchanged.
    let previous_count = host.tunnels.lock().unwrap().len();
    let repaired = engine.reestablish_tun().unwrap();
    assert_eq!(repaired.phase, MobileConnPhase::Connected);
    let tun = {
        let tunnels = host.tunnels.lock().unwrap();
        assert_eq!(tunnels.len(), previous_count + 1);
        tunnels.last().unwrap().1.try_clone().unwrap()
    };
    assert_eq!(exchange(&tun, ping.clone()), pong);
    tcp_dns(
        &tun,
        TcpV4Packet {
            src: LOCAL,
            dst: PEER,
            src_port: 51112,
            dst_port: 53,
            seq: 99,
            ack: 0,
            flags: TCP_SYN,
            window: 4096,
            payload: vec![],
        },
    );
    let after = engine.get_status();
    assert!(after.bytes_up >= before.bytes_up + ping.len() as u64);
    assert!(after.bytes_down >= before.bytes_down + pong.len() as u64);
    let datapath: serde_json::Value = serde_json::from_str(&after.datapath_json).unwrap();
    assert_eq!(datapath["udp_datagram_tx"], 0);
    assert_eq!(datapath["udp_datagram_rx"], 0);
    let ingress = &datapath["path_stats"]["tun_ingress"];
    assert_eq!(ingress["virtual_dns_udp"], 1);
    assert_eq!(ingress["virtual_dns_tcp_syn"], 1);
    assert_eq!(ingress["web_tcp_syn"], 0);
    assert_eq!(ingress["udp_443"], 0);
    engine.disconnect().unwrap();
    let report = engine.export_diagnostic_bundle(vec![]).unwrap();
    assert!(report.contains("before_tun_rebuild"));
    assert!(report.contains("before_tun_teardown"));
    engine.shutdown();
    drop(tunnel_dns_thread);
}

#[test]
fn recovered_wifi_probes_the_existing_h3_path_and_redials_only_if_stale() {
    let _engine_guard = MOBILE_ENGINE.lock().unwrap_or_else(|e| e.into_inner());
    let dir = scratch();
    let upstream = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let _server = server(dir.path(), &upstream.to_string(), &tcp.to_string());
    // Only black-hole the established UDP source port. A fresh dial still
    // reaches the same server. No physical network or system routes are used.
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let relay = runtime
        .block_on(tokio::net::UdpSocket::bind("127.0.0.1:0"))
        .unwrap();
    let addr = relay.local_addr().unwrap();
    let broken = Arc::new(AtomicBool::new(false));
    let blocked = broken.clone();
    let port = Arc::new(AtomicUsize::new(0));
    let observed = port.clone();
    runtime.spawn(async move {
        let mut buf = vec![0; 65536];
        let mut client = None;
        let mut lost = None;
        while let Ok((len, source)) = relay.recv_from(&mut buf).await {
            if blocked.load(Ordering::SeqCst) && lost.is_none() {
                lost = client;
            }
            if source == upstream {
                if let Some(peer) = client.filter(|p| Some(*p) != lost) {
                    let _ = relay.send_to(&buf[..len], peer).await;
                }
            } else if Some(source) != lost {
                client = Some(source);
                observed.store(source.port() as usize, Ordering::SeqCst);
                let _ = relay.send_to(&buf[..len], upstream).await;
            }
        }
    });
    let host = Arc::new(Host::default());
    let engine = MobileEngine::new(
        dir.path().display().to_string(),
        None,
        Box::new(Callback(host.clone())),
        Box::new(Callback(host.clone())),
    )
    .unwrap();
    let yaml = format!(
        "remote: {addr}
tls: {{mode: dev}}
rules:
  mode: rule
  default_outbound: PROXY
  outbounds: [{{name: PROXY, type: tunnel}}, {{name: DIRECT, type: direct}}]
  rules: [{{ip-cidr: 10.0.0.0/8, outbound: DIRECT}}]"
    );
    engine.apply_profile(yaml, None, None).unwrap();
    let mut wifi = network("wifi");
    engine.on_underlying_network_changed(wifi.clone()).unwrap();
    assert_eq!(
        engine.connect().unwrap().active_protocol.as_deref(),
        Some("h3")
    );
    engine.probe_tunnel_latency(None).unwrap();
    let old = port.load(Ordering::SeqCst);
    // A coalesced trip back to the same network should keep a healthy session.
    wifi.path_epoch += 1;
    engine.on_underlying_network_changed(wifi.clone()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !dodo_client::flight_recorder::export()["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|event| event["kind"] == "mobile_path_probe" && event["data"]["ok"] == true)
    {
        assert!(Instant::now() < deadline, "missing successful path probe");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(engine.get_status().phase, MobileConnPhase::Connected);
    assert_eq!(port.load(Ordering::SeqCst), old);
    broken.store(true, Ordering::SeqCst);
    wifi.validated = false;
    engine.on_underlying_network_changed(wifi.clone()).unwrap();
    wifi.validated = true;
    wifi.dns_servers = vec!["192.0.2.1".into()];
    engine.on_underlying_network_changed(wifi).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while port.load(Ordering::SeqCst) == old
        || engine.get_status().phase != MobileConnPhase::Connected
    {
        assert!(
            Instant::now() < deadline,
            "stale H3 socket survived validation recovery"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    engine.probe_tunnel_latency(None).unwrap();
    assert_eq!(host.tunnels.lock().unwrap().len(), 1);
    engine.shutdown();
}
