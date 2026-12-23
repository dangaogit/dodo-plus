#![cfg(unix)]
//! Exercise the real admin socket, authenticated H3 client and a second H2 subscriber.
use anyhow::{Context, Result};
use dodo_client::quic;
use dodo_core::{AuthUser, CloudRulesWireSnapshot, ServerProfile};
use dodo_transport::StreamKind;
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn launch(cmd: &mut Command, sock: &Path) -> Result<Process> {
    let mut process = Process(cmd.stdout(Stdio::null()).spawn()?);
    let deadline = Instant::now() + Duration::from_secs(10);
    while UnixStream::connect(sock).is_err() {
        anyhow::ensure!(
            process.0.try_wait()?.is_none(),
            "exited before binding {sock:?}"
        );
        anyhow::ensure!(Instant::now() < deadline, "timeout waiting for {sock:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(process)
}

fn command(sock: &Path, line: &str) -> Result<String> {
    let mut stream = UnixStream::connect(sock)?;
    stream.set_read_timeout(Some(Duration::from_secs(12)))?;
    writeln!(stream, "{line}")?;
    Ok(BufReader::new(stream)
        .lines()
        .next()
        .context("no response")??)
}

async fn frame(recv: &mut dodo_transport::RecvStream) -> Result<CloudRulesWireSnapshot> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut header = [0; 4];
        recv.read_exact(&mut header).await?;
        let mut body = vec![0; u32::from_be_bytes(header) as usize];
        recv.read_exact(&mut body).await?;
        CloudRulesWireSnapshot::decode_frame_body(&body)
    })
    .await?
}

fn server_binary() -> Result<std::path::PathBuf> {
    let client = Path::new(env!("CARGO_BIN_EXE_dodo-client"));
    // Cargo builds both binaries for the combined suite. Support client-only runs too.
    let server = client.with_file_name("dodo-server");
    if !server.exists() {
        let mut build = Command::new(env!("CARGO"));
        build.args(["build", "--locked", "-p", "dodo-server"]);
        if !cfg!(debug_assertions) {
            build.arg("--release");
        }
        anyhow::ensure!(build.status()?.success(), "building dodo-server failed");
    }
    Ok(server)
}

#[tokio::test]
async fn empty_snapshot_and_apply_errors() -> Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let server = server_binary()?;
    let dir = tempfile::tempdir()?;
    let admin = dir.path().join("empty.sock");
    let profile = dir.path().join("server.yaml");
    let addr = std::net::UdpSocket::bind("127.0.0.1:0")?.local_addr()?;
    let mut config = ServerProfile::example();
    config.listen = addr.to_string();
    config.auth.require_session = true;
    let token = uuid::Uuid::new_v4().to_string();
    config.auth.tokens.push(token.clone());
    fs::write(&profile, serde_yaml::to_string(&config)?)?;
    let mut cmd = Command::new(server);
    cmd.arg("--profile")
        .arg(&profile)
        .arg("--admin-sock")
        .arg(&admin);
    let process = launch(&mut cmd, &admin)?;
    let (_endpoint, conn) = quic::dial(addr).await?;
    quic::ping_roundtrip(&conn).await?;
    quic::session_roundtrip(&conn, &token).await?;
    let (mut send, mut recv) = conn.open_stream(StreamKind::CloudRules).await?;
    send.finish()?;
    assert_eq!(frame(&mut recv).await?, CloudRulesWireSnapshot::empty());
    assert_eq!(
        command(&admin, "reload-cloud-rules")?,
        "err cloud_rules_file not configured"
    );
    // The CLI sees a valid file, but the running server has no path configured.
    config.cloud_rules_file = Some("rules.yaml".into());
    fs::write(dir.path().join("rules.yaml"), "rules: []")?;
    fs::write(&profile, serde_yaml::to_string(&config)?)?;
    let rejected = cmd.arg("--apply-cloud-rules").output()?;
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("err cloud_rules_file not configured")
    );
    drop(process);
    let offline = cmd.output()?;
    assert!(!offline.status.success());
    assert!(String::from_utf8_lossy(&offline.stderr).contains("connect admin_sock"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticated_cloud_rules_live_reload() -> Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let client = Path::new(env!("CARGO_BIN_EXE_dodo-client"));
    let server = server_binary()?;
    let dir = tempfile::tempdir()?;
    let admin = dir.path().join("admin.sock");
    let control = dir.path().join("control.sock");
    let cloud = dir.path().join("cloud.yaml");
    let profile = dir.path().join("server.yaml");
    let addr = std::net::UdpSocket::bind("127.0.0.1:0")?.local_addr()?;
    let tcp = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    let mut config = ServerProfile::example();
    config.listen = addr.to_string();
    config.alpn = "h3".into();
    config.tls_tcp = Some(dodo_core::profile::TlsTcpListener {
        listen: tcp.to_string(),
    });
    config.cloud_rules_file = Some("cloud.yaml".into());
    config.auth.require_session = true;
    config.auth.users.push(AuthUser {
        name: "alice".into(),
        password_hash: dodo_core::hash_password("test-password")?,
        enabled: true,
    });
    let token = uuid::Uuid::new_v4().to_string();
    config.auth.tokens.push(token.clone());
    fs::write(&profile, serde_yaml::to_string(&config)?)?;
    let first = "rules:\n  - DOMAIN-SUFFIX,baidu.com,Direct\n";
    fs::write(&cloud, first)?;
    let server_cmd = || {
        let mut cmd = Command::new(&server);
        cmd.arg("--profile")
            .arg(&profile)
            .arg("--admin-sock")
            .arg(&admin);
        cmd
    };
    let _server = launch(&mut server_cmd(), &admin)?;
    let (_endpoint, unauth) = quic::dial(addr).await?;
    assert_eq!(unauth.protocol(), "h3");
    quic::ping_roundtrip(&unauth).await?;
    let err = tokio::time::timeout(
        Duration::from_secs(3),
        unauth.open_stream(StreamKind::CloudRules),
    )
    .await?
    .unwrap_err();
    assert!(err.to_string().contains("404"), "{err}");
    unauth.close(0u32.into(), b"done");

    let h2 = dodo_transport::dial_h2(
        tcp,
        "localhost",
        dodo_transport::client_tls(&Default::default())?,
        Default::default(),
    )
    .await?;
    quic::ping_roundtrip(&h2).await?;
    quic::session_roundtrip(&h2, &token).await?;
    let (mut send, mut recv) = h2.open_stream(StreamKind::CloudRules).await?;
    send.finish()?;
    assert_eq!(frame(&mut recv).await?.revision, 1);
    let err = h2.open_stream(StreamKind::CloudRules).await.unwrap_err();
    assert!(err.to_string().contains("429"), "{err}");

    let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let upstream = dns.local_addr()?;
    tokio::spawn(async move {
        let mut buf = [0; 1024];
        while let Ok((n, peer)) = dns.recv_from(&mut buf).await {
            let response =
                dodo_dns_stub::build_a_response(&buf[..n], &["1.2.3.4".parse().unwrap()]);
            dns.send_to(&response, peer).await.unwrap();
        }
    });
    let running_client = launch(
        Command::new(client)
            .args([
                "--server",
                &addr.to_string(),
                "--no-helper",
                "--no-tun-pump",
                "--username",
                "alice",
                "--password",
                "test-password",
                "--control-sock",
            ])
            .arg(&control)
            .env("DODO_STATE_DIR", dir.path())
            .env_remove("DODO_APPLY_NETCFG"),
        &control,
    )?;
    let request = |v: Value| -> Result<Value> {
        let reply: Value = serde_json::from_str(&command(&control, &v.to_string())?)?;
        anyhow::ensure!(reply["op"] != "error", "{reply}");
        Ok(reply)
    };
    let wait_revision = |rev: u64| -> Result<Value> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let reply = request(json!({"op":"get_cloud_rules"}))?;
            if reply["authenticated"] == true && reply["revision"] == rev {
                return Ok(reply);
            }
            anyhow::ensure!(Instant::now() < deadline, "waiting for rev {rev}: {reply}");
            std::thread::sleep(Duration::from_millis(15));
        }
    };
    // Invalid tunnel upstream forces the domain-only explanation without public DNS.
    let yaml = format!(
        "mode: rule\ndefault_outbound: REJECT\noutbounds:
  - {{name: DIRECT, type: direct, dns_server: '{upstream}'}}
  - {{name: TUNNEL, type: tunnel, dns_server: 'invalid:53'}}
  - {{name: REJECT, type: reject}}"
    );
    request(json!({"op":"put_config_yaml","yaml":yaml}))?;
    request(json!({"op":"connect"}))?;
    let generation = request(json!({"op":"get_status"}))?["session_gen"]
        .as_u64()
        .unwrap();
    assert_eq!(wait_revision(1)?["rules"][0]["payload"], "baidu.com");
    let trace = |target: &str, outbound: &str, source: &str| -> Result<()> {
        let reply = request(json!({"op":"trace_path","target":target}))?;
        assert_eq!(reply["outbound"], outbound, "{reply}");
        assert_eq!(reply["rule_source"], source, "{reply}");
        assert!(reply["rule"].is_string(), "{reply}");
        Ok(())
    };
    trace("www.baidu.com", "DIRECT", "cloud")?;
    request(json!({"op":"dns_query","name":"www.baidu.com"}))?;
    let log = request(json!({"op":"get_dns_log"}))?;
    assert_eq!(log["entries"][0]["rule_source"], "cloud");
    assert!(
        log["entries"][0]["matched_rule"]
            .as_str()
            .unwrap()
            .contains("baidu.com")
    );
    trace("1.2.3.4", "DIRECT", "cloud")?;

    fs::write(&cloud, "- GEOIP,CN,Direct\n")?;
    let invalid = server_cmd().arg("--apply-cloud-rules").output()?;
    assert!(!invalid.status.success());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("unknown directive"));
    fs::write(&cloud, "- IP-CIDR,0.0.0.0/0,Direct\n")?;
    let unsafe_cidr = server_cmd().arg("--apply-cloud-rules").output()?;
    assert!(!unsafe_cidr.status.success());
    assert!(command(&admin, "reload-cloud-rules")?.starts_with("err "));
    assert!(command(&admin, "cloud-rules")?.starts_with("rev=1 count=1 "));
    fs::write(
        &cloud,
        format!("{first}  - DOMAIN-SUFFIX,qq.com,Direct\n  - IP-CIDR,100.64.0.0/10,Direct\n"),
    )?;
    assert!(
        command(&admin, "reload-cloud-rules")?
            .starts_with("ok reloaded cloud_rules rev=2 count=3 ")
    );
    assert_eq!(frame(&mut recv).await?.revision, 2);
    assert_eq!(wait_revision(2)?["rules"].as_array().unwrap().len(), 3);
    trace("www.qq.com", "DIRECT", "cloud")?;
    trace("100.64.1.2", "DIRECT", "cloud")?;
    let unchanged = server_cmd().arg("--apply-cloud-rules").output()?;
    assert!(unchanged.status.success());
    assert!(String::from_utf8_lossy(&unchanged.stdout).contains("ok: reloaded cloud_rules rev=2"));
    request(json!({"op":"pin_domain","suffix":"baidu.com","outbound":"TUNNEL"}))?;
    trace("www.baidu.com", "TUNNEL", "custom")?;
    assert_eq!(
        request(json!({"op":"get_dns_log"}))?["entries"][0]["rule_source"],
        "custom"
    );
    assert_eq!(
        request(json!({"op":"set_sync_cloud","enabled":false}))?["sync_cloud"],
        false
    );
    trace("www.qq.com", "REJECT", "default")?;
    // The prior trace populated the positive cache. A disabled cloud rule must no longer serve it.
    let query = command(
        &control,
        &json!({"op":"dns_query","name":"www.qq.com"}).to_string(),
    )?;
    assert!(query.contains("REJECT"), "{query}");
    assert!(
        request(json!({"op":"get_config_yaml"}))?["yaml"]
            .as_str()
            .unwrap()
            .contains("sync-cloud: false")
    );
    assert!(fs::read_to_string(dir.path().join("rules.yaml"))?.contains("sync-cloud: false"));
    request(json!({"op":"set_sync_cloud","enabled":true}))?;
    trace("www.qq.com", "DIRECT", "cloud")?;
    fs::write(&cloud, "rules: []\n")?;
    assert!(
        server_cmd()
            .arg("--apply-cloud-rules")
            .output()?
            .status
            .success()
    );
    assert_eq!(frame(&mut recv).await?.revision, 3);
    assert_eq!(wait_revision(3)?["rules"], json!([]));
    trace("www.qq.com", "REJECT", "default")?;
    assert_eq!(
        request(json!({"op":"get_status"}))?["session_gen"],
        generation
    );
    request(json!({"op":"disconnect"}))?;
    assert_eq!(
        request(json!({"op":"get_cloud_rules"}))?["authenticated"],
        false
    );
    request(json!({"op":"set_sync_cloud","enabled":false}))?;
    drop(running_client);
    let _restored = launch(
        Command::new(client)
            .args(["--no-helper", "--no-tun-pump", "--control-sock"])
            .arg(&control)
            .env("DODO_STATE_DIR", dir.path())
            .env_remove("DODO_APPLY_NETCFG"),
        &control,
    )?;
    let restored = request(json!({"op":"get_cloud_rules"}))?;
    assert_eq!(restored["sync_cloud"], false);
    assert_eq!(restored["revision"], 0);
    Ok(())
}
