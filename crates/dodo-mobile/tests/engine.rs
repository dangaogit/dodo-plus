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
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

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
    let mut child = Server(
        Command::new(exe)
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
fn mobile_loopback() {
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
    assert_eq!(host.releases.load(Ordering::SeqCst), 1);
    assert!(
        engine
            .set_routing_mode(MobileRoutingMode::Rule)
            .unwrap()
            .tun_active
    );
    assert_eq!(host.tunnels.lock().unwrap().len(), 2);
    engine
        .apply_rules_yaml(rules.replace("10.0.0.0/8", "10.0.0.0/9"))
        .unwrap();
    assert_eq!(host.tunnels.lock().unwrap().len(), 3);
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
