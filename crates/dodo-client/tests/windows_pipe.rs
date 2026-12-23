#![cfg(windows)]
//! No driver, SCM, or elevation. Exercise the actual CLI and bridge client.
use dodo_bridge::control::{ControlRequest, ControlResponse, connect_control_endpoint};
use std::{
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Child, Command},
    time::{Duration, Instant},
};

struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn ping(path: &Path) -> anyhow::Result<()> {
    let mut client = connect_control_endpoint(path, Duration::from_secs(2))?;
    client.set_io_timeout(Some(Duration::from_secs(2)))?;
    writeln!(client, "{}", serde_json::to_string(&ControlRequest::Ping)?)?;
    let mut line = String::new();
    BufReader::new(client).read_line(&mut line)?;
    anyhow::ensure!(matches!(
        serde_json::from_str(&line)?,
        ControlResponse::Pong
    ));
    Ok(())
}
#[test]
fn concurrent_ping_and_graceful_replace() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.sock");
    let mut daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_dodo-client"))
            .env("DODO_STATE_DIR", dir.path())
            .args([
                "--console",
                "--no-helper",
                "--no-tun-pump",
                "--control-sock",
            ])
            .arg(&path)
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    while let Err(e) = ping(&path) {
        assert!(
            daemon.0.try_wait().unwrap().is_none() && Instant::now() < deadline,
            "pipe startup failed: {e}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(dodo_bridge::lifecycle::InstanceLock::try_acquire(&path).is_err());
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| ping(&path).unwrap());
        }
    });
    dodo_bridge::lifecycle::replace_existing(&path, Duration::from_secs(5)).unwrap();
    loop {
        if let Some(status) = daemon.0.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }
}
