//! Asynchronous control RPC worker talking directly to `dodo-client`.

use dodo_bridge::control::{ControlRequest, ControlResponse};
use oxiview::desktop::WindowWaker;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

pub use crate::DEFAULT_CONTROL_SOCK;

/// Tagged request submitted from the UI thread to the background socket worker.
#[derive(Debug)]
pub enum WorkerCommand {
    Request {
        tag: RequestTag,
        request: ControlRequest,
    },
    CollectBundle {
        recent_logs: Vec<String>,
    },
    Background(bool),
    Shutdown,
}

/// Identifies why a control request was issued so the UI can route its reply cleanly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestTag {
    InitialStatus,
    InitialProfile,
    InitialConfig,
    InitialPrefs,
    InitialCloudRules,
    PollCloudRules,
    SetSyncCloud { enabled: bool },
    ApplyYaml { yaml: String },
    PollStatus,
    PollDnsLog,
    Connect,
    Disconnect,
    Reconnect,
    SetMode,
    IcmpLatency,
    PutConfigYaml,
    GetConfigYaml,
    DiagPath,
    DiagPing { target: String },
    DiagPingResolve { host: String },
    DiagDns { host: String },
    ClearDnsLog,
    PinDomain { suffix: String, outbound: String },
    ImportProfile,
    RulesForProfileUpdate { id: String, name: String },
    UpdateProfile,
    DeleteProfile,
    SelectProfile,
    ListProfiles,
    GetProfile,
    SetCredentials { username: String },
    SetPrefs { kind: PrefSaveKind },
}

/// Distinguishes which settings card initiated `set_prefs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrefSaveKind {
    Transport,
    Capacity,
    FlushDns,
}

/// Reply delivered back to the UI thread from the background socket worker.
#[derive(Debug)]
pub enum WorkerEvent {
    Response {
        tag: RequestTag,
        elapsed_ms: u64,
        result: Result<Box<ControlResponse>, String>,
    },
    BundleReady(Result<String, String>),
}

/// Handle owned by the UI thread to dispatch control RPCs without blocking frames.
#[derive(Clone)]
pub struct ClientBridge {
    tx: mpsc::Sender<WorkerCommand>,
    rx: Arc<Mutex<mpsc::Receiver<WorkerEvent>>>,
    waker: Arc<Mutex<Option<WindowWaker>>>,
    sock_path: PathBuf,
    enabled: bool,
    poll_due: Arc<AtomicBool>,
    shutting_down: Arc<AtomicBool>,
    worker_done: Arc<Mutex<mpsc::Receiver<()>>>,
    #[cfg(unix)]
    owned_child: crate::daemon::OwnedChild,
}

impl ClientBridge {
    /// Spawns a live background worker speaking to `dodo-client` at `sock_path`.
    pub fn spawn(sock_path: PathBuf) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCommand>();
        let (evt_tx, evt_rx) = mpsc::channel::<WorkerEvent>();
        let waker: Arc<Mutex<Option<WindowWaker>>> = Arc::new(Mutex::new(None));
        let worker_waker = waker.clone();
        let worker_sock = sock_path.clone();

        let poll_due = Arc::new(AtomicBool::new(false));
        let worker_due = poll_due.clone();
        let shutting_down = Arc::new(AtomicBool::new(false));
        let stopping = shutting_down.clone();
        let (done_tx, done_rx) = mpsc::channel();
        let mut supervisor = crate::daemon::ClientSupervisor::new(worker_sock.clone());
        #[cfg(unix)]
        let owned_child = supervisor.owned_child.clone();
        let _ = thread::Builder::new()
            .name("dodo-ui-control".into())
            .spawn(move || {
                #[cfg(windows)]
                let mut credentials = crate::credentials_win::Session::default();
                let wake = || {
                    if let Ok(guard) = worker_waker.lock()
                        && let Some(w) = guard.as_ref()
                    {
                        let _ = w.wake();
                    }
                };
                // Only a live host arms the timer. Foreground frame polls normally
                // reset it before it fires, except when AppKit suspends frames.
                let mut heartbeat: Option<Duration> = None;
                let mut last_request = Instant::now();
                loop {
                    let cmd = if let Some(interval) = heartbeat {
                        let remaining = interval.saturating_sub(last_request.elapsed());
                        match cmd_rx.recv_timeout(remaining) {
                            Ok(cmd) => cmd,
                            Err(mpsc::RecvTimeoutError::Timeout) => {
                                last_request = Instant::now();
                                worker_due.store(true, Ordering::Release);
                                wake();
                                continue;
                            }
                            Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        }
                    } else if let Ok(cmd) = cmd_rx.recv() {
                        cmd
                    } else {
                        break;
                    };
                    // Shutdown must outrank requests and bundles already in the FIFO.
                    if stopping.load(Ordering::Acquire) {
                        break;
                    }
                    match cmd {
                        WorkerCommand::Shutdown => break,
                        WorkerCommand::Background(background) => {
                            heartbeat = Some(if background {
                                Duration::from_secs(2)
                            } else {
                                Duration::from_millis(2500)
                            });
                            continue;
                        }
                        WorkerCommand::Request { tag, request } => {
                            last_request = Instant::now();
                            let for_connect = matches!(
                                request,
                                ControlRequest::Connect | ControlRequest::Reconnect
                            );
                            let ready = supervisor.ensure_ready(for_connect);
                            let started = Instant::now();
                            #[cfg(unix)]
                            let result =
                                ready.and_then(|()| send_control_request(&worker_sock, &request));
                            #[cfg(windows)]
                            let result = {
                                let result = ready.and_then(|()| {
                                    credentials.dispatch(
                                        &request,
                                        &crate::credentials_win::UserVault,
                                        |req| send_control_request(&worker_sock, req),
                                    )
                                });
                                crate::credentials_win::clear_request(request);
                                result
                            };
                            let elapsed_ms = started.elapsed().as_millis() as u64;
                            let _ = evt_tx.send(WorkerEvent::Response {
                                tag,
                                elapsed_ms,
                                result: result.map(Box::new),
                            });
                        }
                        WorkerCommand::CollectBundle { recent_logs } => {
                            let _ = supervisor.ensure_ready(false);
                            let report =
                                crate::diagnostics::collect_bundle(&worker_sock, &recent_logs);
                            let _ = evt_tx.send(WorkerEvent::BundleReady(report));
                        }
                    }
                    wake();
                }
                supervisor.shutdown();
                let _ = done_tx.send(());
            });

        Self {
            tx: cmd_tx,
            rx: Arc::new(Mutex::new(evt_rx)),
            waker,
            sock_path,
            poll_due,
            shutting_down,
            worker_done: Arc::new(Mutex::new(done_rx)),
            #[cfg(unix)]
            owned_child,
            enabled: true,
        }
    }

    /// Creates a no-op bridge for deterministic headless rendering tests.
    pub fn offline() -> Self {
        let (cmd_tx, _cmd_rx) = mpsc::channel();
        let (_evt_tx, evt_rx) = mpsc::channel();
        Self {
            tx: cmd_tx,
            rx: Arc::new(Mutex::new(evt_rx)),
            waker: Arc::new(Mutex::new(None)),
            sock_path: PathBuf::from(DEFAULT_CONTROL_SOCK),
            poll_due: Arc::default(),
            shutting_down: Arc::default(),
            worker_done: Arc::new(Mutex::new(mpsc::channel().1)),
            #[cfg(unix)]
            owned_child: Default::default(),
            enabled: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn recording() -> (Self, mpsc::Receiver<WorkerCommand>) {
        let (tx, rx) = mpsc::channel();
        (
            Self {
                tx,
                enabled: true,
                ..Self::offline()
            },
            rx,
        )
    }

    pub fn is_live(&self) -> bool {
        self.enabled
    }

    pub fn sock_path(&self) -> &PathBuf {
        &self.sock_path
    }

    pub fn set_waker(&self, waker: WindowWaker) {
        if let Ok(mut guard) = self.waker.lock() {
            *guard = Some(waker);
        }
    }

    pub(crate) fn set_background(&self, enabled: bool) {
        let _ = self.tx.send(WorkerCommand::Background(enabled));
    }

    pub(crate) fn take_poll_due(&self) -> bool {
        self.poll_due.swap(false, Ordering::AcqRel)
    }

    pub fn send(&self, tag: RequestTag, request: ControlRequest) {
        if !self.enabled || self.shutting_down.load(Ordering::Acquire) {
            return;
        }
        let _ = self.tx.send(WorkerCommand::Request { tag, request });
    }

    pub fn collect_bundle(&self, recent_logs: Vec<String>) {
        if !self.enabled || self.shutting_down.load(Ordering::Acquire) {
            return;
        }
        let _ = self.tx.send(WorkerCommand::CollectBundle { recent_logs });
    }

    pub fn shutdown(&self) {
        if !self.enabled || self.shutting_down.swap(true, Ordering::AcqRel) {
            return;
        }
        let _ = self.tx.send(WorkerCommand::Shutdown);
        // Give the supervisor time to clean up, but never block Quit on a hung RPC.
        if let Ok(done) = self.worker_done.lock()
            && done.recv_timeout(Duration::from_secs(3)).is_err()
        {
            #[cfg(unix)]
            self.owned_child.signal_if_pending();
        }
    }

    pub fn drain_events(&self) -> Vec<WorkerEvent> {
        let mut out = Vec::new();
        if let Ok(rx) = self.rx.lock() {
            while let Ok(evt) = rx.try_recv() {
                out.push(evt);
            }
        }
        out
    }
}

/// Sends one JSON-line request to `dodo-client` and decodes its `ControlResponse`.
pub fn send_control_request(
    sock_path: &Path,
    req: &ControlRequest,
) -> Result<ControlResponse, String> {
    const MAX_CONTROL_REPLY_BYTES: usize = 4 * 1024 * 1024;
    let mut stream =
        dodo_bridge::control::connect_control_endpoint(sock_path, Duration::from_secs(2))
            .map_err(|e| format!("dodo-client unavailable ({}): {e}", sock_path.display()))?;
    stream
        .set_io_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("set control write timeout: {e}"))?;

    // Reserve enough for JSON escapes so a password never moves through a
    // succession of discarded allocations before the buffer can be wiped.
    let mut payload = match req {
        #[cfg(windows)]
        ControlRequest::ImportProfile { yaml } => Vec::with_capacity(64 + 6 * yaml.len()),
        #[cfg(windows)]
        ControlRequest::SaveProfile { id, name, yaml } => Vec::with_capacity(
            128 + 6 * (yaml.len() + name.len() + id.as_ref().map_or(0, String::len)),
        ),
        ControlRequest::SetCredentials {
            username,
            password,
            #[cfg(windows)]
            session_token,
            #[cfg(windows)]
            expected_profile_target,
        } => {
            let size = username.len() + password.len();
            #[cfg(windows)]
            let size = size
                + session_token.as_ref().map_or(0, String::len)
                + expected_profile_target.as_ref().map_or(0, String::len);
            Vec::with_capacity(128 + 6 * size)
        }
        _ => Vec::new(),
    };
    serde_json::to_writer(&mut payload, req)
        .map_err(|e| format!("serialize control request: {e}"))?;
    payload.push(b'\n');
    let written = stream.write_all(&payload);
    #[cfg(windows)]
    if matches!(
        req,
        ControlRequest::SetCredentials { .. }
            | ControlRequest::ImportProfile { .. }
            | ControlRequest::SaveProfile { .. }
    ) {
        crate::credentials_win::wipe(&mut payload);
    }
    written.map_err(|e| format!("write control sock: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("flush control sock: {e}"))?;
    stream
        .set_io_timeout(Some(Duration::from_secs(12)))
        .map_err(|e| format!("set control read timeout: {e}"))?;

    let reader = BufReader::new(stream);
    let mut buf = Vec::new();
    let n = reader
        .take((MAX_CONTROL_REPLY_BYTES + 1) as u64)
        .read_until(b'\n', &mut buf)
        .map_err(|e| format!("read control sock: {e}"))?;
    if n == 0 {
        return Err("dodo-client closed control socket without reply".into());
    }
    if buf.len() > MAX_CONTROL_REPLY_BYTES {
        return Err(format!(
            "dodo-client control reply exceeded {MAX_CONTROL_REPLY_BYTES} bytes"
        ));
    }
    let line = String::from_utf8(buf).map_err(|e| format!("control reply utf-8: {e}"))?;
    let reply: ControlResponse =
        serde_json::from_str(&line).map_err(|e| format!("parse control reply: {e}"))?;
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxiview::desktop::{Error, WindowWake};

    struct Wake(mpsc::Sender<()>);
    impl WindowWake for Wake {
        fn wake(&self) -> Result<(), Error> {
            self.0.send(()).map_err(|_| Error::WindowDestroyed)
        }
    }

    #[test]
    fn idle_worker_wakes_without_frames_in_both_visibility_states() {
        let bridge = ClientBridge::spawn(PathBuf::new());
        let (tx, rx) = mpsc::channel();
        bridge.set_waker(WindowWaker::new(Arc::new(Wake(tx))));
        for background in [false, true] {
            bridge.set_background(background);
            rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(bridge.take_poll_due());
            assert!(!bridge.take_poll_due());
        }
        bridge.shutdown();
    }

    #[cfg(unix)]
    #[test]
    fn shutdown_is_bounded_and_skips_queued_requests_and_bundles() {
        use std::os::unix::net::UnixListener;

        let path = std::env::temp_dir().join(format!("ui-stop-{}.sock", std::process::id()));
        let listener = UnixListener::bind(&path).unwrap();
        let bridge = ClientBridge::spawn(path.clone());
        bridge.send(RequestTag::PollStatus, ControlRequest::GetStatus);
        // The supervisor probes the listener before the actual RPC.
        drop(listener.accept().unwrap());
        let (stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(&stream).read_line(&mut line).unwrap();
        assert!(!line.is_empty());
        bridge.collect_bundle(Vec::new());
        bridge.send(RequestTag::PollStatus, ControlRequest::GetStatus);

        let start = Instant::now();
        bridge.clone().shutdown();
        assert!(start.elapsed() < Duration::from_secs(5));
        assert!(bridge.drain_events().is_empty());
        drop(stream);
        bridge
            .worker_done
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(2))
            .unwrap();
        std::fs::remove_file(path).unwrap();
        assert_eq!(bridge.drain_events().len(), 1);
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}
