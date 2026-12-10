//! Privileged helper library: FD passing and TUN creation.

pub mod fdpass;
pub mod icmp_evidence;
pub mod netcfg;
pub mod peercred;
pub mod server;
#[cfg(target_os = "linux")]
pub mod tun_linux;

#[cfg(target_os = "macos")]
pub mod utun_macos;

pub use fdpass::{recv_fd, send_fd};
pub use netcfg::{NetcfgState, flush_system_dns_cache, reset_all};
pub use peercred::{PeerCred, PeerCredError, allow_uids_from_env, authorize, peer_cred, pid_alive};
pub use server::{
    ServerConfig, request_create_tun, request_create_tun_mtu, request_destroy_tun, request_netcfg,
    request_ok, request_response, run_server,
};
