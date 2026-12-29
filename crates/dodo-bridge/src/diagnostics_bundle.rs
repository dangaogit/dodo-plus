//! Compact, redacted diagnostic reports for desktop and embedded clients.
//!
//! Produces a bounded Markdown report suitable for pasting into issue reports
//! or saving to disk, preserving high-signal failure evidence (status,
//! privileged installer logs, incidents, non-periodic diagnostics events,
//! network/DNS state, and client log tails) while filtering repetitive
//! `session_sample` telemetry and redacting credentials, tokens, `auth` blocks,
//! and inline private keys.

use crate::ControlResponse;
use serde_json::{Value, json};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const MAX_INSTALL_LOG_BYTES: u64 = 16 * 1024;
const MAX_INSTALL_LOG_LINES: usize = 120;
const MAX_CLIENT_LOG_BYTES: u64 = 16 * 1024;
const MAX_CLIENT_LOG_LINES: usize = 80;
const MAX_UI_LOGS: usize = 100;
const MAX_DNS_ENTRIES: usize = 100;

const MAX_LIVE_EVENTS_NON_PERIODIC: usize = 120;
const MAX_LIVE_EVENTS_BYTES: usize = 48 * 1024;
const MAX_INCIDENT_NON_PERIODIC: usize = 60;
const MAX_INCIDENT_BYTES: usize = 20 * 1024;
const MAX_PERSISTED_EVENTS_BYTES: usize = 12 * 1024;

/// Sensitive key names redacted in YAML, JSON, and `key=value` text.
const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "passwd",
    "password_hash",
    "pass",
    "session_token",
    "access_token",
    "refresh_token",
    "auth_token",
    "token",
    "tokens",
    "secret",
    "shared_secret",
    "pre_shared_key",
    "psk",
    "api_key",
    "private_key",
    "key_pem",
    "client_key",
    "authorization",
    "credential",
    "credentials",
];

/// Snapshots collected by the host. A failed request is included as an error
/// so a partial report can still be exported when the client is offline.
pub struct BundleInputs<'a> {
    pub version: &'a str,
    /// Embedded clients omit the control socket and privileged installer log.
    pub sock_path: Option<&'a Path>,
    pub state_dir: &'a Path,
    pub status: Result<ControlResponse, String>,
    pub diagnostics: Result<ControlResponse, String>,
    /// Omit this section on platforms without a privileged helper.
    pub netcfg: Option<Result<ControlResponse, String>>,
    pub dns_log: Result<ControlResponse, String>,
    pub config_yaml: Result<ControlResponse, String>,
    pub recent_logs: &'a [String],
    /// Named platform snapshots, e.g. ConnectivityManager and VpnService.
    /// Both headings and bodies pass through the final report redaction.
    pub extra_sections: &'a [(&'a str, &'a str)],
}

/// Assemble a redacted Markdown report from control responses and local log tails.
pub fn assemble_bundle(inputs: BundleInputs<'_>) -> String {
    let mut sections = Vec::new();
    let mut header = format!(
        "# Dodo Plus Diagnostic Report\nversion: {}\nos: {}/{}\n",
        inputs.version,
        std::env::consts::OS,
        std::env::consts::ARCH,
    );
    if let Some(sock) = inputs.sock_path {
        header.push_str(&format!("control_sock: {}\n", sock.display()));
    }
    header.push_str(&format!("state_dir: {}\n", inputs.state_dir.display()));
    sections.push(header);

    sections.push(format!(
        "## status\n{}\n",
        format_json_response(&inputs.status)
    ));

    if inputs.sock_path.is_some() {
        let install_log_path = inputs
            .state_dir
            .join("diagnostics")
            .join("privileged-install.log");
        sections.push(format!(
            "## privileged_install_log\n{}\n",
            read_log_tail(
                &install_log_path,
                MAX_INSTALL_LOG_BYTES,
                MAX_INSTALL_LOG_LINES
            )
        ));
    }

    sections.push(format!(
        "## diagnostics\n{}\n",
        format_diagnostics_response(&inputs.diagnostics)
    ));

    if let Some(netcfg) = &inputs.netcfg {
        sections.push(format!("## netcfg\n{}\n", format_json_response(netcfg)));
    }
    for (title, body) in inputs.extra_sections {
        sections.push(format!("## {title}\n{body}\n"));
    }

    sections.push(format!(
        "## dns_log\n{}\n",
        format_dns_log_response(&inputs.dns_log)
    ));

    sections.push(format!(
        "## config_yaml\n{}\n",
        format_config_yaml_response(&inputs.config_yaml)
    ));

    let client_log_path = inputs.state_dir.join("logs").join("dodo-client.log");
    sections.push(format!(
        "## dodo_client_log\n{}\n",
        read_log_tail(&client_log_path, MAX_CLIENT_LOG_BYTES, MAX_CLIENT_LOG_LINES)
    ));

    let ui_logs_block = if inputs.recent_logs.is_empty() {
        "(no ui logs)".to_string()
    } else {
        let start = inputs.recent_logs.len().saturating_sub(MAX_UI_LOGS);
        let mut out = String::new();
        if start > 0 {
            out.push_str(&format!(
                "[showing last {} of {} ui log lines]\n",
                inputs.recent_logs.len() - start,
                inputs.recent_logs.len()
            ));
        }
        out.push_str(&inputs.recent_logs[start..].join("\n"));
        out
    };
    sections.push(format!("## ui_logs\n{ui_logs_block}\n"));

    redact_text(&sections.join("\n"))
}

fn format_json_response(resp: &Result<ControlResponse, String>) -> String {
    match resp {
        Ok(r) => serde_json::to_string_pretty(r).unwrap_or_else(|e| format!("err: {e}")),
        Err(err) => format!("error: {err}"),
    }
}

fn format_dns_log_response(resp: &Result<ControlResponse, String>) -> String {
    match resp {
        Ok(ControlResponse::DnsLog {
            entries,
            domain_rule_count,
            domain_rule_soft,
            domain_rule_max,
        }) => {
            let total = entries.len();
            // The producer sorts by descending hits and recency. Keep the
            // entire mobile log, and prefer the head if a newer peer sends more.
            let shown = &entries[..total.min(MAX_DNS_ENTRIES)];
            let mut lines = Vec::with_capacity(shown.len() + 2);
            lines.push(format!(
                "total_entries={total}, showing={}, domain_rules={domain_rule_count}/{domain_rule_max} (soft={domain_rule_soft})",
                shown.len()
            ));
            let mut sources = std::collections::BTreeMap::new();
            for source in shown
                .iter()
                .filter_map(|entry| entry.rule_source.as_deref())
            {
                if matches!(source, "custom" | "cloud" | "default") {
                    *sources.entry(source).or_insert(0usize) += 1;
                }
            }
            if !sources.is_empty() {
                lines.push(format!("shown_rule_sources={}", serde_json::json!(sources)));
            }
            for entry in shown {
                lines.push(
                    serde_json::to_string(entry).unwrap_or_else(|e| format!("{{\"err\":\"{e}\"}}")),
                );
            }
            lines.join("\n")
        }
        Ok(other) => serde_json::to_string_pretty(other).unwrap_or_else(|e| format!("err: {e}")),
        Err(err) => format!("error: {err}"),
    }
}

fn format_config_yaml_response(resp: &Result<ControlResponse, String>) -> String {
    match resp {
        Ok(ControlResponse::ConfigYaml { yaml }) => redact_config_yaml(yaml),
        Ok(ControlResponse::Error { code, message }) => format!("error: {code}: {message}"),
        Ok(other) => serde_json::to_string_pretty(other).unwrap_or_else(|e| format!("err: {e}")),
        Err(err) => format!("error: {err}"),
    }
}

/// Formats `ControlResponse::Diagnostics` into a bounded, high-signal summary.
pub fn format_diagnostics_response(resp: &Result<ControlResponse, String>) -> String {
    match resp {
        Ok(ControlResponse::Diagnostics { data }) => format_diagnostics_value(data),
        Ok(ControlResponse::Error { code, message }) => format!("error: {code}: {message}"),
        Ok(other) => serde_json::to_string_pretty(other).unwrap_or_else(|e| format!("err: {e}")),
        Err(err) => format!("error: {err}"),
    }
}

fn format_diagnostics_value(data: &Value) -> String {
    let Some(obj) = data.as_object() else {
        return serde_json::to_string_pretty(data).unwrap_or_else(|e| format!("err: {e}"));
    };

    let mut out = Vec::new();

    // 1. Metadata + current snapshot (excluding large arrays handled below).
    let mut meta = serde_json::Map::new();
    for (k, v) in obj {
        if !matches!(k.as_str(), "events" | "incident_before" | "persisted") {
            meta.insert(k.clone(), v.clone());
        }
    }
    out.push("### summary".into());
    out.push(
        serde_json::to_string_pretty(&Value::Object(meta)).unwrap_or_else(|e| format!("err: {e}")),
    );

    // 2. Live ring-buffer events (compact JSONL, periodic samples bounded).
    if let Some(events) = obj.get("events").and_then(Value::as_array) {
        out.push("### events".into());
        out.push(summarize_event_slice(
            events,
            MAX_LIVE_EVENTS_NON_PERIODIC,
            2,
            8,
            MAX_LIVE_EVENTS_BYTES,
        ));
    }

    // 3. Pinned in-memory pre-incident events.
    if let Some(incident_before) = obj.get("incident_before").and_then(Value::as_array)
        && !incident_before.is_empty()
    {
        out.push("### incident_before".into());
        out.push(summarize_event_slice(
            incident_before,
            MAX_INCIDENT_NON_PERIODIC,
            1,
            6,
            MAX_INCIDENT_BYTES,
        ));
    }

    // 4. Persisted diagnostic files (metadata + bounded high-signal events).
    if let Some(persisted) = obj.get("persisted").and_then(Value::as_array) {
        out.push("### persisted".into());
        out.push(summarize_persisted_files(persisted));
    }

    out.join("\n")
}

/// Errors are cumulative. Keep the first observation of an error and every
/// change, without promoting every subsequent poll of the same counter.
fn changed_error(data: &Value, previous: &Value, fields: &[&str]) -> bool {
    fields.iter().any(|&field| {
        let value = &data[field];
        !value.is_null() && *value != 0 && *value != previous[field]
    })
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Priority {
    SessionEdge,
    KeyEvent,
    Event,
    Sample,
    Poll,
}

/// Strips repeated static capacity tables from `session_sample` records to keep
/// each sample line compact (capacity is already emitted in `summary.current`).
fn compact_event(ev: &Value) -> Value {
    if ev.get("kind").and_then(Value::as_str) != Some("session_sample") {
        return ev.clone();
    }
    let mut cloned = ev.clone();
    if let Some(dp) = cloned
        .get_mut("data")
        .and_then(Value::as_object_mut)
        .and_then(|d| d.get_mut("datapath"))
        .and_then(Value::as_object_mut)
    {
        dp.remove("capacity");
    }
    cloned
}

fn summarize_event_slice(
    events: &[Value],
    max_non_periodic: usize,
    keep_first_periodic: usize,
    keep_last_periodic: usize,
    max_bytes: usize,
) -> String {
    let total = events.len();
    if total == 0 {
        return "total=0".into();
    }

    let mut candidates = Vec::new();
    let mut samples = Vec::new();
    let mut polls = [Vec::new(), Vec::new(), Vec::new()];
    let mut last_udp = &Value::Null;
    let mut last_h3 = &Value::Null;

    for (idx, ev) in events.iter().enumerate() {
        let kind = ev["kind"].as_str().unwrap_or_default();
        let data = &ev["data"];
        let periodic = data["reason"] == "periodic";
        let priority = match kind {
            "session_sample" => {
                samples.push(idx);
                continue;
            }
            "udp_socket" if periodic && data["error"].is_null() => {
                let previous = std::mem::replace(&mut last_udp, data);
                let baseline = if previous["socket_id"] == data["socket_id"] {
                    previous
                } else {
                    &Value::Null
                };
                if !changed_error(
                    data,
                    baseline,
                    &["tx_errors", "rx_errors", "icmp_errors", "last_os_error"],
                ) {
                    polls[0].push(idx);
                    continue;
                }
                Priority::KeyEvent
            }
            "h3_datagram_snapshot" if periodic && data["error"].is_null() => {
                let previous = std::mem::replace(&mut last_h3, data);
                let baseline = if previous["connection_id"] == data["connection_id"] {
                    &previous["h3_datagram"]
                } else {
                    &Value::Null
                };
                if !changed_error(
                    &data["h3_datagram"],
                    baseline,
                    &[
                        "originals_blocked",
                        "burst_expired",
                        "burst_full",
                        "burst_cancelled",
                    ],
                ) {
                    polls[1].push(idx);
                    continue;
                }
                Priority::KeyEvent
            }
            "runtime_event"
                if data["message"] == "[DODO-DIAG] session snapshot"
                    && data["reason"]
                        .as_str()
                        .is_some_and(|r| r.contains("periodic"))
                    && data["error"].is_null() =>
            {
                polls[2].push(idx);
                continue;
            }
            "incident"
            | "quic_close"
            | "icmp_error"
            | "udp_socket"
            | "h3_datagram_snapshot"
            | "connect_attempt_begin"
            | "connect_attempt_end"
            | "quic_handshake_complete"
            | "dns_repair"
            | "before_tun_teardown"
            | "before_tun_rebuild"
            | "initial_cloud_routes"
            | "mobile_tun_established"
            | "mobile_network_change" => Priority::KeyEvent,
            _ if !data["error"].is_null() || data["ok"] == false => Priority::KeyEvent,
            _ => Priority::Event,
        };
        candidates.push((priority, idx));
    }

    let mut omitted_non_periodic = candidates.len();
    let mut omitted_periodic = total - omitted_non_periodic;
    // The ring can span several connections. Anchor the beginning of the
    // most recent session, rather than an old session at the ring head.
    if let Some(&last) = samples.last() {
        let session = &events[last]["data"];
        let start = samples
            .iter()
            .rposition(|&idx| {
                let d = &events[idx]["data"];
                d["session_gen"] != session["session_gen"]
                    || d["connection_id"] != session["connection_id"]
            })
            .map_or(0, |pos| pos + 1);
        for (pos, &idx) in samples.iter().enumerate() {
            let first = pos >= start && pos - start < keep_first_periodic;
            let recent = samples.len() - pos <= keep_last_periodic;
            if first || recent {
                let edge = (first && pos == start) || (recent && idx == last);
                candidates.push((
                    if edge {
                        Priority::SessionEdge
                    } else {
                        Priority::Sample
                    },
                    idx,
                ));
            }
        }
    }
    for group in polls {
        if keep_last_periodic > 0
            && let Some(&idx) = group.last()
        {
            candidates.push((Priority::Poll, idx));
        }
        if keep_first_periodic > 0 && group.len() > 1 {
            candidates.push((Priority::Poll, group[0]));
        }
    }

    // Reserve space for the header, then admit whole lines by priority,
    // newest first on ties. Never let a single oversize line stop the scan.
    let header = |included, periodic, other, truncated| {
        format!(
            "total={total}, included={included}, omitted_periodic={periodic}, omitted_non_periodic={other}, byte_truncated={truncated}"
        )
    };
    let mut remaining = max_bytes.saturating_sub(header(total, total, total, false).len());
    let mut rendered = Vec::new();
    let mut byte_truncated = false;
    let mut non_periodic_left = max_non_periodic;
    candidates.sort_unstable_by_key(|&(priority, idx)| (priority, std::cmp::Reverse(idx)));
    for (priority, idx) in candidates {
        let non_periodic = matches!(priority, Priority::KeyEvent | Priority::Event);
        if non_periodic && non_periodic_left == 0 {
            continue;
        }
        let line = compact_event(&events[idx]).to_string();
        if line.len() + 1 > remaining {
            byte_truncated = true;
            continue;
        }
        remaining -= line.len() + 1;
        if non_periodic {
            non_periodic_left -= 1;
            omitted_non_periodic -= 1;
        } else {
            omitted_periodic -= 1;
        }
        rendered.push((idx, line));
    }

    rendered.sort_unstable_by_key(|(idx, _)| *idx);
    let mut out = header(
        rendered.len(),
        omitted_periodic,
        omitted_non_periodic,
        byte_truncated,
    );
    for (_, line) in rendered {
        out.push('\n');
        out.push_str(&line);
    }
    out
}

fn summarize_persisted_files(files: &[Value]) -> String {
    let mut blocks = Vec::new();
    for entry in files {
        let path_str = entry
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or("<unknown>");
        let name = Path::new(path_str)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(path_str);

        if let Some(err) = entry.get("error").and_then(Value::as_str) {
            blocks.push(format!("- {name}: error={err}"));
            continue;
        }

        let bytes = entry.get("bytes").and_then(Value::as_u64).unwrap_or(0);
        let truncated = entry
            .get("truncated")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let rec_trunc = entry
            .get("recording_truncated")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let meta = json!({
            "file": name,
            "path": path_str,
            "bytes": bytes,
            "truncated": truncated,
            "recording_truncated": rec_trunc,
        });
        let Some(text) = entry.get("text").and_then(Value::as_str) else {
            blocks.push(format!("- {meta}"));
            continue;
        };

        if name.starts_with("incident") && name.ends_with(".json") {
            match serde_json::from_str::<Value>(text) {
                Ok(parsed) => {
                    let evs = parsed
                        .get("events")
                        .and_then(Value::as_array)
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    let summary = summarize_event_slice(evs, 40, 1, 4, MAX_INCIDENT_BYTES);
                    blocks.push(format!("#### {name}\n{meta}\n{summary}"));
                }
                Err(_) => {
                    blocks.push(format!(
                        "#### {name}\n{meta}\n(unparsed json, {} bytes)",
                        text.len()
                    ));
                }
            }
        } else if name.starts_with("incident-after") {
            let evs = parse_jsonl_events(text);
            let summary = summarize_event_slice(&evs, 40, 1, 4, MAX_PERSISTED_EVENTS_BYTES);
            blocks.push(format!("#### {name}\n{meta}\n{summary}"));
        } else if name == "events.jsonl" {
            let evs = parse_jsonl_events(text);
            let summary = summarize_event_slice(&evs, 20, 0, 2, MAX_PERSISTED_EVENTS_BYTES);
            blocks.push(format!("#### {name}\n{meta}\n{summary}"));
        } else {
            // Older rotated journals (`events.1.jsonl`, `events.2.jsonl`): counts + last 5 non-periodic.
            let evs = parse_jsonl_events(text);
            let summary = summarize_event_slice(&evs, 5, 0, 0, 4 * 1024);
            blocks.push(format!("#### {name}\n{meta}\n{summary}"));
        }
    }
    if blocks.is_empty() {
        "(none)".into()
    } else {
        blocks.join("\n")
    }
}

fn parse_jsonl_events(text: &str) -> Vec<Value> {
    text.lines()
        .filter_map(|line| {
            let t = line.trim();
            if t.is_empty() {
                None
            } else {
                serde_json::from_str::<Value>(t).ok()
            }
        })
        .collect()
}

/// Reads the tail of a local text/log file, normalizing `\r` line endings.
pub fn read_log_tail(path: &Path, max_bytes: u64, max_lines: usize) -> String {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return format!("(not present: {})", path.display());
        }
        Err(err) => return format!("(unreadable {}: {err})", path.display()),
    };

    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    if size == 0 {
        return format!("(empty: {})", path.display());
    }

    let start = size.saturating_sub(max_bytes);
    if start > 0 && file.seek(SeekFrom::Start(start)).is_err() {
        return format!("(seek failed: {})", path.display());
    }

    let mut buf = Vec::new();
    if let Err(err) = file.take(max_bytes).read_to_end(&mut buf) {
        return format!("(read failed {}: {err})", path.display());
    }

    let raw = String::from_utf8_lossy(&buf);
    // Normalize CRLF and lone CR (common in macOS `osascript` stdout/stderr).
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let slice = if start > 0 {
        normalized
            .split_once('\n')
            .map_or(normalized.as_str(), |(_, rest)| rest)
    } else {
        normalized.as_str()
    };

    let lines: Vec<&str> = slice.lines().collect();
    let drop_lines = lines.len().saturating_sub(max_lines);
    let kept = &lines[drop_lines..];

    let mut out = String::new();
    if start > 0 || drop_lines > 0 {
        out.push_str(&format!(
            "[path: {}, bytes: {size}, showing last {} lines]\n",
            path.display(),
            kept.len()
        ));
    } else {
        out.push_str(&format!("[path: {}, bytes: {size}]\n", path.display()));
    }
    out.push_str(&kept.join("\n"));
    out
}

/// Redacts `auth:` sections, inline private keys, and sensitive scalar/block values in YAML.
pub fn redact_config_yaml(yaml: &str) -> String {
    let mut out = Vec::new();
    let mut skip_indent: Option<usize> = None;

    for line in yaml.lines() {
        let trimmed = line.trim();
        let indent = line.len() - line.trim_start_matches([' ', '\t']).len();

        if let Some(base_indent) = skip_indent {
            if trimmed.is_empty() || indent > base_indent {
                continue;
            }
            // Also skip sequence items aligned with the key when inside a list under a sensitive key
            // (`tokens:\n- secret`).
            if indent == base_indent && trimmed.starts_with("- ") {
                continue;
            }
            skip_indent = None;
        }

        if let Some((prefix_and_key, raw_key, rest)) = split_yaml_key_line(line) {
            let key_lower = raw_key.to_ascii_lowercase();
            let is_auth_block = key_lower == "auth";
            let is_sensitive = is_auth_block || SENSITIVE_KEYS.contains(&key_lower.as_str());

            if is_sensitive {
                let val = rest.trim();
                let starts_block = val.is_empty()
                    || val.starts_with('#')
                    || matches!(val, "|" | ">" | "|-" | "|+" | ">-" | ">+");
                if starts_block {
                    skip_indent = Some(indent);
                }
                out.push(format!("{prefix_and_key} <REDACTED>"));
                continue;
            }
        }

        out.push(line.to_string());
    }

    redact_text(&out.join("\n"))
}

fn split_yaml_key_line(line: &str) -> Option<(&str, &str, &str)> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    // Support both `key: val` and `- key: val`.
    let leading_ws = line.len() - trimmed.len();
    let (key_start, after_dash) = if let Some(rest) = trimmed.strip_prefix("- ") {
        (leading_ws + 2, rest)
    } else {
        (leading_ws, trimmed)
    };
    let colon_rel = after_dash.find(':')?;
    let raw_key = after_dash[..colon_rel]
        .trim()
        .trim_matches(|c| c == '"' || c == '\'');
    if raw_key.is_empty()
        || !raw_key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    let colon_abs = key_start + colon_rel;
    let rest = &line[colon_abs + 1..];
    // Require whitespace or EOL after `:` so URLs like `https://...` are not misclassified.
    if !rest.is_empty() && !rest.starts_with([' ', '\t']) {
        return None;
    }
    Some((&line[..=colon_abs], raw_key, rest))
}

/// Redacts inline PEM private keys, credentials in URLs, Bearer/Basic tokens,
/// and sensitive JSON/YAML/`key=value` fields anywhere in free-form text.
pub fn redact_text(input: &str) -> String {
    let step1 = redact_pem_private_keys(input);
    let step2 = redact_url_credentials(&step1);
    let step3 = redact_bearer_basic(&step2);
    redact_sensitive_kv(&step3)
}

fn redact_pem_private_keys(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(begin_idx) = rest.find("-----BEGIN ") {
        let after_begin = &rest[begin_idx..];
        let tag = after_begin[11..]
            .find("-----")
            .map(|end| &after_begin[11..11 + end]);
        let is_private_key = tag
            .is_some_and(|t| !t.contains('\n') && !t.contains('\r') && t.contains("PRIVATE KEY"));
        if is_private_key {
            out.push_str(&rest[..begin_idx]);
            out.push_str("<REDACTED_PRIVATE_KEY>");
            if let Some(end_marker) = after_begin.find("-----END ") {
                let tail = &after_begin[end_marker..];
                if let Some(close_dashes) = tail[9..].find("-----") {
                    rest = &tail[9 + close_dashes + 5..];
                } else {
                    rest = "";
                }
            } else {
                // Truncated PEM private key block: redact through the end of input.
                rest = "";
            }
        } else {
            let advance = begin_idx + 11;
            out.push_str(&rest[..advance]);
            rest = &rest[advance..];
        }
    }
    out.push_str(rest);
    out
}

fn redact_url_credentials(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_sep) = rest.find("://") {
        let after_scheme = &rest[scheme_sep + 3..];
        let authority_end = after_scheme
            .find(['/', ' ', '\t', '\n', '\r', '"', '\'', ')', ']', '}'])
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            let userinfo = &authority[..at_pos];
            out.push_str(&rest[..scheme_sep + 3]);
            if let Some(colon_pos) = userinfo.find(':') {
                out.push_str(&userinfo[..=colon_pos]);
                out.push_str("<REDACTED>");
            } else {
                out.push_str("<REDACTED>");
            }
            out.push('@');
            rest = &after_scheme[at_pos + 1..];
        } else {
            let advance = scheme_sep + 3;
            out.push_str(&rest[..advance]);
            rest = &rest[advance..];
        }
    }
    out.push_str(rest);
    out
}

fn redact_bearer_basic(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let matched = ["Bearer ", "bearer ", "Basic ", "basic "]
            .iter()
            .find(|prefix| input[i..].starts_with(**prefix))
            .copied();
        let boundary_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if boundary_ok && let Some(prefix) = matched {
            out.push_str(prefix);
            i += prefix.len();
            let start = i;
            while i < bytes.len()
                && !matches!(
                    bytes[i],
                    b' ' | b'\t' | b'\n' | b'\r' | b'"' | b'\'' | b',' | b'}' | b']' | b')'
                )
            {
                i += 1;
            }
            if i > start {
                out.push_str("<REDACTED>");
            }
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn redact_sensitive_kv(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let prev_is_ident = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if !prev_is_ident && let Some(key_len) = match_sensitive_key_at(input, i) {
            let mut j = i + key_len;
            // Optional closing quote around JSON/escaped key (`"password":` or `\"password\":`).
            if j < bytes.len() && bytes[j] == b'\\' && j + 1 < bytes.len() && bytes[j + 1] == b'"' {
                j += 2;
            } else if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                j += 1;
            }
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            if j < bytes.len() && (bytes[j] == b'=' || bytes[j] == b':') {
                j += 1;
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                if let Some((end_idx, replacement)) = scan_value_to_redact(input, j) {
                    out.push_str(&input[i..j]);
                    out.push_str(&replacement);
                    i = end_idx;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn match_sensitive_key_at(input: &str, start: usize) -> Option<usize> {
    let tail = &input[start..];
    for &key in SENSITIVE_KEYS {
        if tail
            .get(..key.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(key))
        {
            let next_byte = tail.as_bytes().get(key.len()).copied();
            let boundary_ok = match next_byte {
                None => true,
                Some(b) => !(b.is_ascii_alphanumeric() || b == b'_'),
            };
            if boundary_ok {
                return Some(key.len());
            }
        }
    }
    None
}

fn scan_value_to_redact(input: &str, start: usize) -> Option<(usize, String)> {
    let bytes = input.as_bytes();
    if start >= bytes.len() {
        return None;
    }

    // Already redacted? Preserve as-is.
    if input[start..].starts_with("<REDACTED>") || input[start..].starts_with("\"<REDACTED>\"") {
        return None;
    }

    // JSON/YAML `null`, boolean, or empty quoted string: preserve safe non-secret literals.
    for safe in ["null", "true", "false", "None", "\"\"", "''"] {
        if input[start..].starts_with(safe) {
            let after = start + safe.len();
            let delim = bytes
                .get(after)
                .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_');
            if delim {
                return None;
            }
        }
    }

    // Escaped quoted string: `\"...\"`
    if bytes[start] == b'\\' && start + 1 < bytes.len() && bytes[start + 1] == b'"' {
        let mut k = start + 2;
        while k < bytes.len() {
            if bytes[k] == b'\\' && bytes.get(k + 1) == Some(&b'"') {
                return Some((k + 2, "\\\"<REDACTED>\\\"".into()));
            }
            if bytes[k] == b'\n' || bytes[k] == b'\r' {
                break;
            }
            k += 1;
        }
        return Some((k, "\\\"<REDACTED>\\\"".into()));
    }

    // Single- or double-quoted string.
    if bytes[start] == b'"' || bytes[start] == b'\'' {
        let quote = bytes[start];
        let mut k = start + 1;
        while k < bytes.len() {
            if bytes[k] == b'\\' && k + 1 < bytes.len() {
                k += 2;
                continue;
            }
            if bytes[k] == quote {
                let q = quote as char;
                return Some((k + 1, format!("{q}<REDACTED>{q}")));
            }
            if bytes[k] == b'\n' || bytes[k] == b'\r' {
                break;
            }
            k += 1;
        }
        let q = quote as char;
        return Some((k, format!("{q}<REDACTED>{q}")));
    }

    // Platform snapshots may contain pretty-printed token lists or nested
    // credentials. Consume exactly one JSON value, preserving adjacent fields.
    if matches!(bytes[start], b'[' | b'{') {
        let mut values = serde_json::Deserializer::from_str(&input[start..])
            .into_iter::<serde::de::IgnoredAny>();
        if let Some(Ok(_)) = values.next() {
            let replacement = if bytes[start] == b'[' {
                r#"["<REDACTED>"]"#
            } else {
                r#""<REDACTED>""#
            };
            return Some((start + values.byte_offset(), replacement.into()));
        }
    }

    // Inline non-JSON lists such as YAML `[tok1, tok2]`.
    if bytes[start] == b'[' {
        let mut k = start + 1;
        while k < bytes.len() && bytes[k] != b']' && bytes[k] != b'\n' {
            k += 1;
        }
        if k < bytes.len() && bytes[k] == b']' {
            return Some((k + 1, "[\"<REDACTED>\"]".into()));
        }
    }

    // Bare scalar value up to whitespace or delimiter.
    let mut k = start;
    while k < bytes.len()
        && !matches!(
            bytes[k],
            b' ' | b'\t' | b'\n' | b'\r' | b',' | b'}' | b']' | b';'
        )
    {
        k += 1;
    }
    if k > start {
        Some((k, "<REDACTED>".into()))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_export_includes_the_full_hundred_and_keeps_the_hottest_first() {
        for total in [100, 101] {
            let entries = (0..total)
                .map(|n| {
                    serde_json::from_value(serde_json::json!({
                        "name":format!("host{n}.test"), "suffix":"test", "ip":"192.0.2.1",
                        "via_tunnel":false, "outbound":"DIRECT", "upstream":"local", "via":"system",
                        "hits":200-n,"last_unix":200-n,"rule_source":"cloud"
                    }))
                    .unwrap()
                })
                .collect();
            let report = format_dns_log_response(&Ok(ControlResponse::DnsLog {
                entries,
                domain_rule_count: 0,
                domain_rule_soft: 80,
                domain_rule_max: 100,
            }));
            assert!(report.contains("showing=100"));
            assert!(report.contains(r#"shown_rule_sources={"cloud":100}"#));
            assert!(report.lines().nth(2).unwrap().contains("host0.test"));
            assert!(report.lines().last().unwrap().contains("host99.test"));
            assert!(!report.contains("host100.test"));
        }
    }

    #[test]
    fn redacts_yaml_auth_blocks_private_keys_and_tokens() {
        let yaml = concat!(
            "server: 198.51.100.10:443\n",
            "tls:\n",
            "  mode: inline\n",
            "  cert_pem: |\n",
            "    -----BEGIN CERTIFICATE-----\n",
            "    PUBLIC_CERT_DATA\n",
            "    -----END CERTIFICATE-----\n",
            "  key_pem: |\n",
            "    -----BEGIN ",
            "PRIVATE KEY-----\n",
            "    SUPER_SECRET_KEY_LINE_1\n",
            "    SUPER_SECRET_KEY_LINE_2\n",
            "    -----END ",
            "PRIVATE KEY-----\n",
            "auth:\n",
            "  username: alice\n",
            "  password: my-super-secret-password\n",
            "  session_token: tok-999999\n",
            "  tokens:\n",
            "    - tok-alpha\n",
            "    - tok-beta\n",
            "mode: rule\n",
        );
        let redacted = redact_config_yaml(yaml);
        assert!(redacted.contains("server: 198.51.100.10:443"));
        assert!(redacted.contains("PUBLIC_CERT_DATA"));
        assert!(redacted.contains("mode: rule"));
        assert!(redacted.contains("key_pem: <REDACTED>"));
        assert!(redacted.contains("auth: <REDACTED>"));
        assert!(!redacted.contains("SUPER_SECRET_KEY"));
        assert!(!redacted.contains("my-super-secret-password"));
        assert!(!redacted.contains("tok-999999"));
        assert!(!redacted.contains("tok-alpha"));
    }

    #[test]
    fn redacts_freeform_secrets_without_breaking_has_password() {
        let text = r#"{"has_password": true, "password": "secret-value", "token": "abc123", "url": "https://user:topsecret@example.com/path", "hdr": "Bearer jwt.secret.here"}"#;
        let redacted = redact_text(text);
        assert!(redacted.contains(r#""has_password": true"#));
        assert!(redacted.contains(r#""password": "<REDACTED>""#));
        assert!(redacted.contains(r#""token": "<REDACTED>""#));
        assert!(redacted.contains("https://user:<REDACTED>@example.com/path"));
        assert!(redacted.contains("Bearer <REDACTED>"));
        assert!(!redacted.contains("secret-value"));
        assert!(!redacted.contains("abc123"));
        assert!(!redacted.contains("topsecret"));
        assert!(!redacted.contains("jwt.secret.here"));
    }

    #[test]
    fn mobile_socket_samples_cannot_evict_connect_errors_or_teardown() {
        // The mobile recorder polls UDP every 2 s, session counters every 5 s
        // and H3 every 30 s. Two minutes used to evict the first minute.
        let mut events = vec![
            json!({"kind":"connect_attempt_begin"}),
            json!({"kind":"quic_handshake_complete"}),
            json!({"kind":"connect_attempt_end", "data":{"ok":true}}),
        ];
        for t in 0..120 {
            if t % 2 == 0 {
                events.push(json!({"kind":"udp_socket", "data":{
                    "reason":"periodic", "socket_id":1, "age_ms":t*1000,
                    "rx_errors":u32::from(t >= 46), "padding":"s".repeat(530)
                }}));
            }
            if t % 5 == 0 {
                events.push(json!({"kind":"session_sample", "data":{
                    "session_gen":1, "up":t, "padding":"q".repeat(3100)
                }}));
            }
            if t % 30 == 0 {
                events.push(json!({"kind":"h3_datagram_snapshot","data":{
                    "reason":"periodic", "h3_datagram":{"burst_expired":u32::from(t >= 60)}
                }}));
            }
        }
        events.push(json!({"kind":"h3_datagram_snapshot","data":{"reason":"teardown"}}));
        events.push(json!({"kind":"udp_socket","data":{"reason":"socket_dropped"}}));
        let text = summarize_event_slice(&events, 120, 2, 8, MAX_LIVE_EVENTS_BYTES);
        assert!(text.len() <= MAX_LIVE_EVENTS_BYTES);
        let kept = parse_jsonl_events(&text);
        assert_eq!(&kept[..3], &events[..3]);
        assert!(kept.iter().any(|e| e["data"]["age_ms"] == 46_000));
        assert!(
            kept.iter()
                .any(|e| e["data"]["h3_datagram"]["burst_expired"] == 1)
        );
        let samples: Vec<_> = kept
            .iter()
            .filter(|e| e["kind"] == "session_sample")
            .collect();
        assert_eq!(samples.first().unwrap()["data"]["up"], 0);
        assert_eq!(samples.last().unwrap()["data"]["up"], 115);
        assert_eq!(&kept[kept.len() - 2..], &events[events.len() - 2..]);
    }

    #[test]
    fn oversized_tail_does_not_hide_latest_session_or_bypass_budget() {
        let events = [
            json!({"kind":"session_sample","data":{"session_gen":1,"up":99}}),
            json!({"kind":"connect_attempt_begin"}),
            json!({"kind":"session_sample","data":{"session_gen":2,"up":1}}),
            json!({"kind":"session_sample","data":{"session_gen":2,"up":2}}),
            json!({"kind":"session_sample","data":{"session_gen":2,"up":3}}),
            json!({"kind":"incident","data":{"reason":"path_stalled"}}),
            json!({"kind":"os_network","data":{"result":"x".repeat(4096)}}),
        ];
        let text = summarize_event_slice(&events, 10, 1, 1, 1024);
        assert!(text.len() <= 1024);
        assert!(text.contains("omitted_periodic=2, omitted_non_periodic=1, byte_truncated=true"));
        assert_eq!(
            parse_jsonl_events(&text),
            [1, 2, 4, 5].map(|i| events[i].clone())
        );
    }

    #[test]
    fn compacts_thousands_of_periodic_session_samples_while_keeping_incidents() {
        let mut events = Vec::new();
        for i in 0..1500 {
            events.push(json!({
                "kind": "session_sample",
                "time_unix_ms": 1_700_000_000_000u64 + i * 5000,
                "data": {
                    "up": i * 100,
                    "down": i * 200,
                    "datapath": {
                        "proxy_flows": 12,
                        "capacity": {
                            "transport_streams": 1024,
                            "proxy_budget_bytes": 67108864
                        }
                    }
                }
            }));
        }
        events.push(json!({
            "kind": "incident",
            "time_unix_ms": 1_700_008_000_000u64,
            "data": {"reason": "path_stalled"}
        }));

        let resp = Ok(ControlResponse::Diagnostics {
            data: json!({
                "available": true,
                "schema": 1,
                "run_id": "test-run",
                "current": {"connected": false},
                "events": events,
                "incident_before": [],
                "persisted": []
            }),
        });

        let formatted = format_diagnostics_response(&resp);
        assert!(
            formatted.len() < 12 * 1024,
            "compacted diagnostics should be small, got {} bytes",
            formatted.len()
        );
        assert!(formatted.contains("omitted_periodic=1490"));
        assert!(formatted.contains("path_stalled"));
        assert!(!formatted.contains("transport_streams"));
    }

    #[test]
    fn redaction_preserves_safe_fields_and_handles_truncated_utf8_text() {
        let safe = r#"密码已隐藏 password=<REDACTED> "token": null"#;
        assert_eq!(redact_text(safe), safe);
        assert_eq!(redact_text(r#"token=\"密钥"#), r#"token=\"<REDACTED>\""#);
    }

    #[test]
    fn redacts_multiline_json_containers_without_losing_neighboring_fields() {
        let snapshot = json!({
            "credentials": {"value": "secret", "details": [1, 2]},
            "tokens": ["first]token", "second"],
            "mtu": 1500
        });
        let redacted = redact_text(&serde_json::to_string_pretty(&snapshot).unwrap());
        assert_eq!(
            serde_json::from_str::<Value>(&redacted).unwrap(),
            json!({"credentials": "<REDACTED>", "tokens": ["<REDACTED>"], "mtu": 1500})
        );
    }

    #[test]
    fn embedded_report_redacts_platform_snapshots_without_desktop_services() {
        let dir = tempfile::tempdir().unwrap();
        let report = assemble_bundle(BundleInputs {
            version: "test-ver",
            sock_path: None,
            state_dir: dir.path(),
            status: Err("offline".into()),
            diagnostics: Err("offline".into()),
            netcfg: None,
            dns_log: Err("offline".into()),
            config_yaml: Ok(ControlResponse::ConfigYaml {
                yaml: "password: config-secret\nmode: rule".into(),
            }),
            recent_logs: &[],
            extra_sections: &[
                (
                    "ConnectivityManager",
                    r#"{"network":"移动网络","token":"network-secret"}"#,
                ),
                ("VpnService", "route=10.8.0.0/16 password=vpn-secret"),
            ],
        });
        assert!(!report.contains("control_sock:"));
        assert!(!report.contains("## privileged_install_log"));
        assert!(!report.contains("## netcfg"));
        assert!(report.contains("## ConnectivityManager"));
        assert!(report.contains(r#""network":"移动网络","token":"<REDACTED>""#));
        assert!(report.contains("## VpnService\nroute=10.8.0.0/16 password=<REDACTED>"));
        assert!(report.contains("## config_yaml\npassword: <REDACTED>\nmode: rule"));
        assert!(!report.contains("-secret"));
    }

    #[test]
    fn assemble_bundle_includes_install_and_client_logs_and_normalizes_cr() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        std::fs::create_dir_all(dir.join("diagnostics")).unwrap();
        std::fs::create_dir_all(dir.join("logs")).unwrap();
        std::fs::write(
            dir.join("diagnostics").join("privileged-install.log"),
            "line1\rerror = 155: Refusing to execute/trust quarantined program/file\r",
        )
        .unwrap();
        std::fs::write(
            dir.join("logs").join("dodo-client.log"),
            "2026-12-10 INFO started password=leakme\n",
        )
        .unwrap();

        let report = assemble_bundle(BundleInputs {
            version: "test-ver",
            sock_path: Some(Path::new("/tmp/test.sock")),
            state_dir: dir,
            status: Err("offline".into()),
            diagnostics: Ok(ControlResponse::Error {
                code: "unsupported".into(),
                message: "old client".into(),
            }),
            netcfg: Some(Err("offline".into())),
            dns_log: Ok(ControlResponse::DnsLog {
                entries: vec![serde_json::from_value(serde_json::json!({
                    "name":"x.test", "suffix":"x.test", "ip":"1.2.3.4", "outbound":"DIRECT",
                    "via_tunnel":false, "upstream":"local", "via":"system", "hits":1, "last_unix":1,
                    "rule_source":"cloud", "matched_rule":"DOMAIN,x.test token=hiddensecret"
                })).unwrap()],
                domain_rule_count: 12,
                domain_rule_soft: 2000,
                domain_rule_max: 4000,
            }),
            config_yaml: Ok(ControlResponse::ConfigYaml {
                yaml: "auth:\n  password: topsecret\nmode: rule\n".into(),
            }),
            recent_logs: &["[10:00:00] [core] INFO ready".into()],
            extra_sections: &[],
        });

        assert!(report.contains(r#"shown_rule_sources={"cloud":1}"#));
        assert!(report.contains("DOMAIN,x.test"));
        assert!(!report.contains("hiddensecret"));
        assert!(report.contains("control_sock: /tmp/test.sock"));
        assert!(report.contains("## netcfg\nerror: offline"));
        assert!(report.contains("## privileged_install_log"));
        assert!(report.contains("line1\nerror = 155:"));
        assert!(report.contains("## dodo_client_log"));
        assert!(report.contains("password=<REDACTED>"));
        assert!(!report.contains("leakme"));
        assert!(!report.contains("topsecret"));
        assert!(report.contains("error: unsupported: old client"));
    }
}
