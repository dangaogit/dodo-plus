//! Collect desktop control responses for the shared diagnostic report.

use crate::client::send_control_request;
use dodo_bridge::ControlRequest;
use dodo_bridge::diagnostics_bundle::{BundleInputs, assemble_bundle};
pub use dodo_bridge::diagnostics_bundle::{
    format_diagnostics_response, read_log_tail, redact_config_yaml, redact_text,
};
use std::path::PathBuf;

/// Collects a full redacted diagnostic bundle from `dodo-client` and local state files.
pub fn collect_bundle(sock_path: &PathBuf, recent_logs: &[String]) -> Result<String, String> {
    let state_dir = crate::daemon::state_dir();
    let status = send_control_request(sock_path, &ControlRequest::GetStatus);
    let diagnostics =
        send_control_request(sock_path, &ControlRequest::GetDiagnostics { live: true });
    let netcfg = send_control_request(sock_path, &ControlRequest::GetNetcfg);
    let dns_log = send_control_request(sock_path, &ControlRequest::GetDnsLog);
    let config_yaml = send_control_request(sock_path, &ControlRequest::GetConfigYaml);

    Ok(assemble_bundle(BundleInputs {
        version: dodo_core::LONG_VERSION,
        sock_path: Some(sock_path),
        state_dir: &state_dir,
        status,
        diagnostics,
        netcfg: Some(netcfg),
        dns_log,
        config_yaml,
        recent_logs,
        extra_sections: &[],
    }))
}
