//! `dodo-helper` — privileged TUN creator with Unix-socket JSON-line IPC.

use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use tracing_subscriber::EnvFilter;

use dodo_helper::{ServerConfig, run_server};

#[derive(Debug, Parser)]
#[command(
    name = "dodo-helper",
    version = dodo_core::VERSION,
    long_version = dodo_core::LONG_VERSION,
    about = "Dodo Plus privileged helper (TUN / SCM_RIGHTS)"
)]
struct Args {
    /// Unix stream socket path (mode 0600).
    #[arg(long, default_value = "/tmp/dodo-plus-helper.sock")]
    sock: PathBuf,

    /// Create a socketpair FD named `mock0` instead of a real utun (no root).
    #[arg(long)]
    mock_tun: bool,

    /// When root: chown the sock to this uid so userspace client can connect.
    /// Needed for osascript/admin launches that do not set `SUDO_UID`.
    #[arg(long)]
    reown_uid: Option<u32>,

    /// When root: chown the sock to this gid (pair with `--reown-uid`).
    #[arg(long)]
    reown_gid: Option<u32>,

    /// Terminate any previous helper recorded in `<sock>.pid` before binding.
    #[arg(long, default_value_t = false)]
    replace: bool,

    /// Sock file mode after bind (octal string, default `600`). Use `660` for
    /// console-user + group access (LaunchDaemon multi-user).
    #[arg(long, default_value = "600")]
    sock_mode: String,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("info".parse()?))
        .with_writer(std::io::stderr)
        .init();

    let args = Args::parse();
    tracing::info!(
        version = dodo_core::VERSION,
        git_sha = dodo_core::GIT_SHA,
        git_dirty = dodo_core::GIT_DIRTY,
        pkg = dodo_core::PKG_VERSION,
        "dodo-helper starting"
    );
    let sock_mode = u32::from_str_radix(args.sock_mode.trim_start_matches('0'), 8)
        .or_else(|_| u32::from_str_radix(&args.sock_mode, 8))
        .unwrap_or(0o600);
    run_server(ServerConfig {
        sock_path: args.sock,
        mock_tun: args.mock_tun,
        reown_uid: args.reown_uid,
        reown_gid: args.reown_gid,
        replace: args.replace,
        allow_uids: dodo_helper::allow_uids_from_env(),
        granted_caps: dodo_bridge::helper::helper_caps_from_env(),
        sock_mode,
    })
}
