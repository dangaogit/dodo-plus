//! Asynchronous Unix control-socket RPC worker talking directly to `dodo-client`.

use dodo_bridge::control::{ControlRequest, ControlResponse};
use oxiview::desktop::WindowWaker;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

/// Default `dodo-client` Unix control socket path.
pub const DEFAULT_CONTROL_SOCK: &str = "/tmp/dodo-plus-client.sock";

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
}

impl ClientBridge {
    /// Spawns a live background worker speaking to `dodo-client` at `sock_path`.
    pub fn spawn(sock_path: PathBuf) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCommand>();
        let (evt_tx, evt_rx) = mpsc::channel::<WorkerEvent>();
        let waker: Arc<Mutex<Option<WindowWaker>>> = Arc::new(Mutex::new(None));
        let worker_waker = waker.clone();
        let worker_sock = sock_path.clone();

        let _ = thread::Builder::new()
            .name("dodo-ui-control".into())
            .spawn(move || {
                let mut supervisor = crate::daemon::ClientSupervisor::new(worker_sock.clone());
                for cmd in cmd_rx {
                    match cmd {
                        WorkerCommand::Shutdown => {
                            supervisor.shutdown();
                            break;
                        }
                        WorkerCommand::Request { tag, request } => {
                            let for_connect = matches!(
                                request,
                                ControlRequest::Connect | ControlRequest::Reconnect
                            );
                            let ready = supervisor.ensure_ready(for_connect);
                            let started = Instant::now();
                            let result =
                                ready.and_then(|()| send_control_request(&worker_sock, &request));
                            let elapsed_ms = started.elapsed().as_millis() as u64;
                            let _ = evt_tx.send(WorkerEvent::Response {
                                tag,
                                elapsed_ms,
                                result: result.map(Box::new),
                            });
                            if let Ok(guard) = worker_waker.lock()
                                && let Some(w) = guard.as_ref()
                            {
                                let _ = w.wake();
                            }
                        }
                        WorkerCommand::CollectBundle { recent_logs } => {
                            let _ = supervisor.ensure_ready(false);
                            let report =
                                crate::diagnostics::collect_bundle(&worker_sock, &recent_logs);
                            let _ = evt_tx.send(WorkerEvent::BundleReady(report));
                            if let Ok(guard) = worker_waker.lock()
                                && let Some(w) = guard.as_ref()
                            {
                                let _ = w.wake();
                            }
                        }
                    }
                }
                supervisor.shutdown();
            });

        Self {
            tx: cmd_tx,
            rx: Arc::new(Mutex::new(evt_rx)),
            waker,
            sock_path,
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

    pub fn send(&self, tag: RequestTag, request: ControlRequest) {
        if !self.enabled {
            return;
        }
        let _ = self.tx.send(WorkerCommand::Request { tag, request });
    }

    pub fn collect_bundle(&self, recent_logs: Vec<String>) {
        if !self.enabled {
            return;
        }
        let _ = self.tx.send(WorkerCommand::CollectBundle { recent_logs });
    }

    pub fn shutdown(&self) {
        if self.enabled {
            let _ = self.tx.send(WorkerCommand::Shutdown);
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
    sock_path: &PathBuf,
    req: &ControlRequest,
) -> Result<ControlResponse, String> {
    const MAX_CONTROL_REPLY_BYTES: usize = 4 * 1024 * 1024;
    let mut stream = dodo_bridge::control::connect_same_uid(sock_path)
        .map_err(|e| format!("dodo-client unavailable ({}): {e}", sock_path.display()))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(12)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut payload =
        serde_json::to_string(req).map_err(|e| format!("serialize control request: {e}"))?;
    payload.push('\n');
    stream
        .write_all(payload.as_bytes())
        .map_err(|e| format!("write control sock: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("flush control sock: {e}"))?;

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
