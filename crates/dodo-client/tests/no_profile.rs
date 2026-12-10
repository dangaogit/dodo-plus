//! Real control socket regression; isolated state, no helper or host routes.
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Client {
    child: Child,
    dir: PathBuf,
}
impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
impl Client {
    fn start(saved: Option<&str>, args: &[&str]) -> Self {
        let dir = PathBuf::from("/tmp").join(format!("dodo-no-profile-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        if let Some(profile) = saved {
            std::fs::write(dir.join("client.profile.yaml"), profile).unwrap();
        }
        let child = Command::new(env!("CARGO_BIN_EXE_dodo-client"))
            .args(["--no-helper", "--no-tun-pump", "--control-sock"])
            .arg(dir.join("control.sock"))
            .args(args)
            .env("DODO_STATE_DIR", &dir)
            .env_remove("DODO_APPLY_NETCFG")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut client = Self { child, dir };
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match UnixStream::connect(client.dir.join("control.sock")) {
                Ok(_) => break,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                    ) => {}
                Err(e) => panic!("control socket readiness: {e}"),
            }
            assert!(
                client.child.try_wait().unwrap().is_none(),
                "client exited before control socket"
            );
            assert!(Instant::now() < deadline, "control socket timeout");
            std::thread::sleep(Duration::from_millis(10));
        }
        client
    }
    fn request(&self, op: &str) -> serde_json::Value {
        let mut socket = UnixStream::connect(self.dir.join("control.sock")).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        writeln!(socket, "{{\"op\":\"{op}\"}}").unwrap();
        let mut line = String::new();
        BufReader::new(socket).read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }
}

#[test]
fn connect_without_profile_returns_no_profile() {
    let client = Client::start(None, &[]);
    let status = client.request("get_status");
    assert_eq!(status["profile_loaded"], false);
    assert!(status["server"].is_null());
    let result = client.request("connect");
    assert_eq!(result["code"], "no_profile");
    assert_eq!(client.request("reconnect")["code"], "no_profile");
    let status = client.request("get_status");
    assert_eq!(status["connected"], false);
    assert_eq!(status["want_connected"], false);
}

#[test]
fn corrupt_saved_profile_keeps_import_control_available() {
    let client = Client::start(Some("remote: [unterminated"), &[]);
    assert_eq!(client.request("connect")["code"], "no_profile");
    assert_eq!(client.request("get_status")["profile_loaded"], false);
}

#[test]
fn explicit_server_wins_over_profile_and_profile_is_reported() {
    let mut profile = dodo_core::ClientProfile::example();
    profile.remote = "127.0.0.1:4444".into();
    profile.no_helper = true;
    profile.no_tun_pump = true;
    let yaml = serde_yaml::to_string(&profile).unwrap();
    let from_profile = Client::start(Some(&yaml), &[]);
    let status = from_profile.request("get_status");
    assert_eq!(status["server"], "127.0.0.1:4444");
    assert_eq!(status["profile_loaded"], true);
    let overridden = Client::start(Some(&yaml), &["--server", "127.0.0.1:5555"]);
    assert_eq!(overridden.request("get_status")["server"], "127.0.0.1:5555");
    let explicit = Client::start(None, &["--server", "127.0.0.1:5555"]);
    assert_eq!(explicit.request("get_status")["server"], "127.0.0.1:5555");
    assert_eq!(explicit.request("get_status")["profile_loaded"], false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_falls_back_to_dodo0_on_old_server_and_rechecks_expiry() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let tls = dodo_core::quic_tls::server_config(
        dodo_core::quic_tls::generate_dev_cert("localhost").unwrap(),
    )
    .unwrap();
    let config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
    ));
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let rejected = Arc::new(AtomicUsize::new(0));
    let observed = rejected.clone();
    let server = tokio::spawn(async move {
        let mut sessions = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = sessions.join_next(), if !sessions.is_empty() => {},
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else { break };
                    let observed = observed.clone();
                    sessions.spawn(async move {
                        let conn = match incoming.await {
                            Ok(c) => c,
                            Err(_) => { observed.fetch_add(1, Ordering::SeqCst); return; }
                        };
                        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                        let ping = recv.read_to_end(4096).await.unwrap();
                        let token = std::str::from_utf8(&ping).unwrap().strip_prefix("PING ").unwrap();
                        send.write_all(format!("PONG {token}").as_bytes()).await.unwrap();
                        send.finish().unwrap();
                        let Ok(_tunnel) = conn.accept_bi().await else { return };
                        conn.closed().await;
                    });
                }
            }
        }
    });
    tokio::task::spawn_blocking(move || {
        let mut profile = dodo_core::ClientProfile::example();
        profile.remote = addr.to_string();
        profile.no_helper = true;
        profile.no_tun_pump = true;
        let yaml = serde_yaml::to_string(&profile).unwrap();
        let client = Client::start(Some(&yaml), &[]);
        assert_eq!(client.request("connect")["connected"], true);
        assert_eq!(
            client.request("get_status")["transport"]["protocol"],
            "dodo/0"
        );
        assert_eq!(rejected.load(Ordering::SeqCst), 1);
        let path = client.dir.join("prefs.json");
        let mut prefs: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(prefs["quic_legacy_until"].as_object().unwrap().len(), 1);
        client.request("disconnect");
        assert_eq!(client.request("connect")["connected"], true);
        assert_eq!(
            rejected.load(Ordering::SeqCst),
            1,
            "cached peer retried H3 too early"
        );
        client.request("disconnect");
        for deadline in prefs["quic_legacy_until"]
            .as_object_mut()
            .unwrap()
            .values_mut()
        {
            *deadline = 0.into();
        }
        std::fs::write(path, serde_json::to_vec(&prefs).unwrap()).unwrap();
        assert_eq!(client.request("connect")["connected"], true);
        assert_eq!(
            rejected.load(Ordering::SeqCst),
            2,
            "expired preference did not retry H3"
        );
        client.request("disconnect");
        profile.transport.quic_protocol = dodo_core::profile::QuicProtocol::H3;
        let explicit = Client::start(Some(&serde_yaml::to_string(&profile).unwrap()), &[]);
        assert_eq!(explicit.request("connect")["op"], "error");
        assert!(
            !explicit.dir.join("prefs.json").exists(),
            "explicit H3 must not remember a downgrade"
        );
    })
    .await
    .unwrap();
    server.abort();
    let _ = server.await;
}
