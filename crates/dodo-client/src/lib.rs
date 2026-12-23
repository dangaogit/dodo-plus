//! Client runtime modules, shared with performance benchmarks.
mod connect_io;
pub mod control_server;
pub mod delivery;
pub mod diagnostics;
pub mod direct_bind;
pub mod direct_udp;
pub mod dns_log;
pub mod dns_pave;
pub mod dns_stub;
pub mod flight_recorder;
pub mod flow_mux;
pub mod health;
#[cfg(unix)]
pub mod helper_client;
pub mod network_evidence;
pub mod packet_queue;
pub mod persist;
#[cfg(test)]
pub mod proxy_test_support;
pub mod quic;
pub mod reconnect;
pub mod session_slot;
pub mod system_dns;
pub mod tcp_pool;
pub mod tun_io;
pub mod tun_pump;
pub mod tunnel;
pub mod udp_evidence;
#[cfg(windows)]
pub mod win;

#[cfg(test)]
mod connect_reliability_tests;
#[cfg(test)]
mod sni_pending_tests;
