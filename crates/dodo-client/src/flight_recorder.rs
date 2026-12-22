//! Bounded, credential-free evidence, independent of the ordinary log tail.
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    io::Write,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tracing_subscriber::{Layer, layer::Context};

const MAX_EVENTS: usize = 2048;
const MAX_MEMORY: usize = 2 * 1024 * 1024;
const FILE_BYTES: u64 = 4 * 1024 * 1024;
static RECORDER: OnceLock<Recorder> = OnceLock::new();
static SECRETS: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
tokio::task_local! { pub static ATTEMPT: String; }

pub fn protect(secrets: impl IntoIterator<Item = String>) {
    let mut known = SECRETS
        .get_or_init(|| Mutex::new(Vec::new()))
        .lock()
        .unwrap();
    for secret in secrets {
        if !secret.is_empty() && !known.contains(&secret) {
            known.push(secret);
        }
    }
    // Keep previous profile credentials too: failures may arrive after a profile switch.
    known.sort_by_key(|s| std::cmp::Reverse(s.len()));
}

pub fn redact(text: &str) -> String {
    let mut text = text.to_owned();
    if let Some(secrets) = SECRETS.get() {
        for secret in secrets.lock().unwrap().iter() {
            text = text.replace(secret, "<REDACTED>");
        }
    }
    static PATTERN: OnceLock<regex::Regex> = OnceLock::new();
    PATTERN.get_or_init(|| regex::Regex::new(r#"(?i)((?:password|passwd|session_token|access_token|refresh_token|token|secret|private_key|api_key|authorization)\s*[=:]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,}]+)"#).unwrap()).replace_all(&text,"${1}<REDACTED>").into_owned()
}

struct Buffer {
    events: VecDeque<Value>,
    bytes: usize,
    evicted: u64,
    incident: Vec<Value>,
    last_incident: Option<Instant>,
}
impl Buffer {
    fn push(&mut self, value: Value) {
        let size = value.to_string().len();
        while self.events.len() >= MAX_EVENTS || self.bytes + size > MAX_MEMORY {
            if let Some(old) = self.events.pop_front() {
                self.bytes -= old.to_string().len();
                self.evicted += 1;
            } else {
                break;
            }
        }
        self.bytes += size;
        self.events.push_back(value);
    }
}
struct Recorder {
    dir: std::path::PathBuf,
    epoch: Instant,
    run: String,
    buffer: Mutex<Buffer>,
    disk: std::sync::mpsc::SyncSender<Value>,
    dropped: Arc<std::sync::atomic::AtomicU64>,
    disk_error: Arc<Mutex<Option<String>>>,
}

pub fn init() {
    init_in(crate::persist::state_dir())
}
pub fn init_in(root: std::path::PathBuf) {
    RECORDER.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::sync_channel::<Value>(256);
        let dropped = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let disk_error = Arc::new(Mutex::new(None));
        let error = disk_error.clone();
        let dir = root.join("diagnostics");
        let journal_dir = dir.clone();
        std::thread::spawn(move || {
            let mut writer = Journal::new(journal_dir);
            for event in rx {
                // Unit tests exercise the in-memory recorder without touching the user's journal.
                if cfg!(test) {
                    continue;
                }
                if let Err(e) = writer.append(&event) {
                    *error.lock().unwrap() = Some(e.to_string());
                }
            }
        });
        Recorder {
            dir,
            epoch: Instant::now(),
            run: uuid::Uuid::new_v4().to_string(),
            buffer: Mutex::new(Buffer {
                events: VecDeque::new(),
                bytes: 0,
                evicted: 0,
                incident: Vec::new(),
                last_incident: None,
            }),
            disk: tx,
            dropped,
            disk_error,
        }
    });
    record(
        "runtime_start",
        json!({"version": dodo_core::VERSION, "git_sha": dodo_core::GIT_SHA, "git_dirty": dodo_core::GIT_DIRTY,
        "os": std::env::consts::OS, "arch": std::env::consts::ARCH, "pid": std::process::id()}),
    );
}

pub fn record(kind: &str, data: Value) {
    let Some(r) = RECORDER.get() else { return };
    fn scrub(value: Value) -> Value {
        match value {
            Value::String(s) => Value::String(redact(&s)),
            Value::Array(a) => Value::Array(a.into_iter().map(scrub).collect()),
            Value::Object(o) => Value::Object(o.into_iter().map(|(k, v)| (k, scrub(v))).collect()),
            v => v,
        }
    }
    let mut value = json!({"time_unix_ms": SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64,
        "elapsed_ms": r.epoch.elapsed().as_millis() as u64, "run_id": r.run, "attempt_id": ATTEMPT.try_with(Clone::clone).ok(), "kind": kind, "data": scrub(data)});
    let size = value.to_string().len();
    if size > 64 * 1024 {
        r.dropped.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        return;
    }
    {
        let mut b = r.buffer.lock().unwrap();
        value["incident_window"] =
            json!(b.last_incident.is_some_and(|t| t.elapsed().as_secs() < 300));
        b.push(value.clone());
    }
    if r.disk.try_send(value).is_err() {
        r.dropped.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Pin the pre-failure timeline. A retry storm must not immediately overwrite it.
pub fn incident(reason: &str) {
    record("incident", json!({"reason": reason}));
    let Some(r) = RECORDER.get() else { return };
    let mut b = r.buffer.lock().unwrap();
    if b.last_incident.is_some_and(|t| t.elapsed().as_secs() < 600) {
        return;
    }
    b.incident = b
        .events
        .iter()
        .rev()
        .take(256)
        .cloned()
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    b.last_incident = Some(Instant::now());
    let event = json!({"kind": "pinned_incident", "events": b.incident});
    if r.disk.try_send(event).is_err() {
        r.dropped.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

pub fn export() -> Value {
    let Some(r) = RECORDER.get() else {
        return json!({"available": false});
    };
    let b = r.buffer.lock().unwrap();
    json!({"schema": 1, "available": true, "run_id": r.run, "events": b.events, "incident_before": b.incident,
        "evicted_events": b.evicted, "dropped_events": r.dropped.load(std::sync::atomic::Ordering::Relaxed),
        "disk_error": *r.disk_error.lock().unwrap(), "directory": r.dir,
        "limits": {"memory_events": MAX_EVENTS, "memory_bytes": MAX_MEMORY, "journal_files": 3, "journal_bytes_each": FILE_BYTES},
        "limitations": ["UDP send success means accepted by the local socket, not delivered to the server",
            "No client evidence can show ICMP already discarded at the router",
            "Remote server logs and router counters are not automatically accessible",
            "Missing/failed collectors are not evidence of a healthy network"]})
}

pub fn persisted() -> Value {
    use std::io::{Read, Seek, SeekFrom};
    let dir = RECORDER
        .get()
        .map(|r| r.dir.clone())
        .unwrap_or_else(|| crate::persist::state_dir().join("diagnostics"));
    let files: Vec<Value> = [
        "incident.previous.json",
        "incident.json",
        "incident-after.previous.jsonl",
        "incident-after.jsonl",
        "events.2.jsonl",
        "events.1.jsonl",
        "events.jsonl",
    ]
    .iter()
    .map(|name| {
        let path = dir.join(name);
        let read = || -> std::io::Result<Value> {
            let mut f = std::fs::File::open(&path)?;
            let size = f.metadata()?.len();
            let limit = if name.starts_with("incident") {
                2 * 1024 * 1024
            } else {
                512 * 1024
            };
            let start = size.saturating_sub(limit);
            f.seek(SeekFrom::Start(start))?;
            let mut bytes = Vec::new();
            f.take(limit).read_to_end(&mut bytes)?;
            let mut text = String::from_utf8_lossy(&bytes).into_owned();
            if start > 0 {
                text = text
                    .split_once('\n')
                    .map_or(String::new(), |(_, s)| s.to_owned());
            }
            Ok(json!({"path":path,"bytes":size,"truncated":start>0,"recording_truncated":dir.join(format!("{name}.truncated")).exists(),"text":redact(&text)}))
        };
        read().unwrap_or_else(|e| json!({"path":path,"error":e.to_string()}))
    })
    .collect();
    json!(files)
}

struct Journal {
    dir: PathBuf,
    file: Option<std::fs::File>,
    bytes: u64,
}
impl Journal {
    fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            file: None,
            bytes: 0,
        }
    }
    fn append(&mut self, event: &Value) -> std::io::Result<()> {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        std::fs::create_dir_all(&self.dir)?;
        std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700))?;
        let path = self.dir.join("events.jsonl");
        if event["kind"] == "pinned_incident" {
            // Retain the preceding incident across restarts as well.
            let incident = self.dir.join("incident.json");
            if incident.exists() {
                std::fs::rename(&incident, self.dir.join("incident.previous.json"))?;
            }
            let after = self.dir.join("incident-after.jsonl");
            if after.exists() {
                std::fs::rename(&after, self.dir.join("incident-after.previous.jsonl"))?;
            }
            let marker = self.dir.join("incident-after.jsonl.truncated");
            let previous_marker = self.dir.join("incident-after.previous.jsonl.truncated");
            if previous_marker.exists() {
                std::fs::remove_file(&previous_marker)?;
            }
            if marker.exists() {
                std::fs::rename(marker, previous_marker)?;
            }
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(incident)?;
            serde_json::to_writer(&mut f, event)?;
            return f.flush();
        }
        if self.file.is_none() {
            self.bytes = std::fs::metadata(&path).map_or(0, |m| m.len());
            self.file = Some(
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .mode(0o600)
                    .open(&path)?,
            );
        }
        let mut bytes = serde_json::to_vec(event)?;
        bytes.push(b'\n');
        if event["incident_window"] == true {
            let path = self.dir.join("incident-after.jsonl");
            if std::fs::metadata(&path).map_or(0, |m| m.len()) + bytes.len() as u64
                <= 2 * 1024 * 1024
            {
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .mode(0o600)
                    .open(path)?
                    .write_all(&bytes)?;
            } else {
                std::fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(self.dir.join("incident-after.jsonl.truncated"))?;
            }
        }
        if self.bytes + bytes.len() as u64 > FILE_BYTES {
            self.file.take();
            let previous = self.dir.join("events.1.jsonl");
            if previous.exists() {
                std::fs::rename(&previous, self.dir.join("events.2.jsonl"))?;
            }
            std::fs::rename(&path, previous)?;
            self.file = Some(
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .mode(0o600)
                    .open(&path)?,
            );
            self.bytes = 0;
        }
        self.file.as_mut().unwrap().write_all(&bytes)?;
        self.file.as_mut().unwrap().flush()?;
        self.bytes += bytes.len() as u64;
        Ok(())
    }
}

/// Capture existing diagnostic instrumentation without retaining arbitrary auth/error text.
pub struct DiagnosticLayer;
impl<S: tracing::Subscriber> Layer<S> for DiagnosticLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
        #[derive(Default)]
        struct Fields(serde_json::Map<String, Value>);
        impl tracing::field::Visit for Fields {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                // Deliberate allowlist: server-supplied errors may echo credentials.
                const FIELDS: &[&str] = &[
                    "message",
                    "reason",
                    "stage",
                    "server",
                    "peer",
                    "local",
                    "session_gen",
                    "connection_id",
                    "elapsed_ms",
                    "rtt_ms",
                    "cwnd",
                    "mtu",
                    "lost_packets",
                    "congestion_events",
                    "udp_tx",
                    "udp_rx",
                    "udp_tx_bytes",
                    "udp_rx_bytes",
                    "stream_tx",
                    "stream_rx",
                    "acks_rx",
                    "data_blocked",
                    "stream_data_blocked",
                    "streams_blocked_bidi",
                    "max_streams_bidi_rx",
                    "up",
                    "down",
                    "reader_stage",
                    "reader_stage_ms",
                    "tun_packets",
                    "datapath",
                    "capacity_limits",
                    "still_current",
                    "session_age_ms",
                    "transport",
                    "failures",
                    "delay",
                ];
                if FIELDS.contains(&field.name())
                    || ["error", "reason_kind"].contains(&field.name())
                {
                    let text = format!("{value:?}");
                    self.0.insert(
                        field.name().into(),
                        Value::String(text.chars().take(8192).collect()),
                    );
                }
            }
        }
        let mut fields = Fields::default();
        event.record(&mut fields);
        if fields
            .0
            .get("message")
            .and_then(Value::as_str)
            .is_some_and(|s| s.contains("[DODO-DIAG]"))
        {
            record("runtime_event", Value::Object(fields.0));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn long_running_recorder_evicts_without_losing_pinned_evidence() {
        let mut b = Buffer {
            events: VecDeque::new(),
            bytes: 0,
            evicted: 0,
            incident: vec![json!({"kind":"failure"})],
            last_incident: None,
        };
        for seq in 0..6000 {
            b.push(json!({"seq":seq,"text":"x".repeat(1100),"incident_window":false}));
        }
        assert!(b.events.len() <= MAX_EVENTS && b.bytes <= MAX_MEMORY);
        assert!(b.evicted > 0);
        assert_eq!(
            b.bytes,
            b.events.iter().map(|e| e.to_string().len()).sum::<usize>()
        );
        assert_eq!(b.incident[0]["kind"], "failure");
        assert_eq!(b.events.back().unwrap()["seq"], 5999);
    }
    #[test]
    fn redacts_known_credentials_even_inside_unstructured_remote_errors() {
        protect(["diagnostic-test-password-unique".to_string()]);
        assert!(
            !redact("peer echoed diagnostic-test-password-unique")
                .contains("diagnostic-test-password-unique")
        );
        assert!(!redact("session_token=machine-secret").contains("machine-secret"));
    }
    #[test]
    fn journal_rotates_and_retains_incident_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let mut j = Journal::new(dir.path().to_owned());
        j.append(&json!({"kind":"start"})).unwrap();
        j.bytes = FILE_BYTES;
        j.append(&json!({"kind":"after_rotation"})).unwrap();
        assert!(dir.path().join("events.1.jsonl").exists());
        j.append(&json!({"kind":"pinned_incident","events":[1]}))
            .unwrap();
        let mut reopened = Journal::new(dir.path().to_owned());
        reopened
            .append(&json!({"kind":"pinned_incident","events":[2]}))
            .unwrap();
        assert!(
            std::fs::read_to_string(dir.path().join("incident.previous.json"))
                .unwrap()
                .contains("[1]")
        );
    }
}
