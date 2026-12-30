//! Thin wrappers around `dodo-helper` library IPC (blocking; call via `spawn_blocking`).

use std::collections::BTreeMap;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use dodo_bridge::helper::{HelperRequest, HelperResponse};

/// Receive a benchmark socket without invoking the privileged helper.
pub async fn receive_mock_tun(path: PathBuf) -> Result<OwnedFd> {
    tokio::task::spawn_blocking(move || {
        let stream = dodo_bridge::control::connect_verified(&path)
            .with_context(|| format!("connect mock TUN {}", path.display()))?;
        stream.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
        dodo_helper::recv_fd(&stream).context("receive mock TUN fd")
    })
    .await
    .context("mock TUN handoff join")?
}

/// Ask helper for a TUN fd (`create_tun` + SCM_RIGHTS).
pub fn create_tun(helper_sock: &Path) -> Result<(String, OwnedFd)> {
    dodo_helper::request_create_tun_mtu(helper_sock, Some(dodo_core::tun_mtu()))
        .with_context(|| format!("helper create_tun via {}", helper_sock.display()))
}

pub fn destroy_tun(helper_sock: &Path) -> Result<()> {
    dodo_helper::request_destroy_tun(helper_sock)
        .with_context(|| format!("helper destroy_tun via {}", helper_sock.display()))
}

pub fn hijack_dns(helper_sock: &Path, ifaces: Vec<String>, servers: Vec<String>) -> Result<()> {
    dodo_helper::request_ok(helper_sock, &HelperRequest::HijackDns { ifaces, servers })
        .with_context(|| format!("helper hijack_dns via {}", helper_sock.display()))
}

#[allow(dead_code)] // retained for callers / future selective restore
pub fn restore_dns(helper_sock: &Path, restore: BTreeMap<String, Vec<String>>) -> Result<()> {
    dodo_helper::request_ok(helper_sock, &HelperRequest::RestoreDns { restore })
        .with_context(|| format!("helper restore_dns via {}", helper_sock.display()))
}

pub fn ensure_host_route(
    helper_sock: &Path,
    dest: String,
    gateway: Option<String>,
    iface: Option<String>,
) -> Result<()> {
    dodo_helper::request_ok(
        helper_sock,
        &HelperRequest::EnsureHostRoute {
            dest,
            gateway,
            iface,
        },
    )
    .with_context(|| format!("helper ensure_host_route via {}", helper_sock.display()))
}

#[allow(dead_code)] // retained for callers / future selective remove
pub fn remove_host_route(helper_sock: &Path, dest: String) -> Result<()> {
    dodo_helper::request_ok(helper_sock, &HelperRequest::RemoveHostRoute { dest })
        .with_context(|| format!("helper remove_host_route via {}", helper_sock.display()))
}

pub fn ensure_global_routes(
    helper_sock: &Path,
    tun: String,
    server: String,
    gateway: String,
    direct_cidrs: Vec<String>,
    tunnel_cidrs: Vec<String>,
) -> Result<()> {
    dodo_helper::request_ok(
        helper_sock,
        &HelperRequest::EnsureGlobalRoutes {
            tun,
            server,
            gateway,
            direct_cidrs,
            tunnel_cidrs,
        },
    )
    .with_context(|| format!("helper ensure_global_routes via {}", helper_sock.display()))
}

pub fn clear_global_routes(helper_sock: &Path, server: Option<String>) -> Result<()> {
    dodo_helper::request_ok(helper_sock, &HelperRequest::ClearGlobalRoutes { server })
        .with_context(|| format!("helper clear_global_routes via {}", helper_sock.display()))
}

pub async fn apply_global_routes_async(
    helper_sock: PathBuf,
    tun: String,
    server: String,
    gateway: String,
    direct_cidrs: Vec<String>,
    tunnel_cidrs: Vec<String>,
) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        ensure_global_routes(
            &helper_sock,
            tun,
            server,
            gateway,
            direct_cidrs,
            tunnel_cidrs,
        )
    })
    .await
    .context("ensure_global_routes join")?
}

pub async fn clear_global_routes_async(helper_sock: PathBuf, server: Option<String>) {
    let _ = tokio::task::spawn_blocking(move || clear_global_routes(&helper_sock, server)).await;
}

pub async fn sync_ipv6_capture_async(
    helper_sock: PathBuf,
    tun: String,
    gateway: String,
    policy: dodo_core::profile::Ipv6Policy,
) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        let request = if policy.capture {
            HelperRequest::EnsureIpv6Capture {
                tun,
                gateway,
                lan_bypass: policy.lan_bypass,
            }
        } else {
            HelperRequest::ClearIpv6Capture
        };
        dodo_helper::request_ok(&helper_sock, &request)
    })
    .await
    .context("IPv6 capture join")?
}

pub async fn clear_ipv6_capture_async(helper_sock: PathBuf) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        dodo_helper::request_ok(&helper_sock, &HelperRequest::ClearIpv6Capture)
    })
    .await
    .context("clear IPv6 capture join")?
}

pub fn get_netcfg(helper_sock: &Path) -> Result<HelperResponse> {
    dodo_helper::request_netcfg(helper_sock)
        .with_context(|| format!("helper get_netcfg via {}", helper_sock.display()))
}

pub async fn create_tun_async(helper_sock: PathBuf) -> Result<(String, OwnedFd)> {
    tokio::task::spawn_blocking(move || create_tun(&helper_sock))
        .await
        .context("create_tun join")?
}

pub async fn create_tun_async_mtu(helper_sock: PathBuf, mtu: u32) -> Result<(String, OwnedFd)> {
    tokio::task::spawn_blocking(move || {
        dodo_helper::request_create_tun_mtu(&helper_sock, Some(mtu))
    })
    .await
    .context("create_tun MTU join")?
}

#[cfg(test)]
#[tokio::test]
async fn negotiated_mtu_is_sent_to_mock_helper() {
    use std::io::{BufRead, Write};
    use std::os::fd::AsRawFd;
    let dir = tempfile::Builder::new()
        .prefix("dodo-test-")
        .tempdir_in("/tmp")
        .unwrap();
    let path = dir.path().join("mtu.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        std::io::BufReader::new(stream.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        let request: HelperRequest = serde_json::from_str(&line).unwrap();
        assert!(matches!(
            request,
            HelperRequest::CreateTun { mtu: Some(1320) }
        ));
        let response = serde_json::to_string(&HelperResponse::TunCreated {
            tun_name: "mock-mtu".into(),
        })
        .unwrap();
        writeln!(stream, "{response}").unwrap();
        let fd = std::fs::File::open("/dev/null").unwrap();
        dodo_helper::send_fd(&stream, fd.as_raw_fd()).unwrap();
    });
    let mtu = dodo_core::tun_mtu::datagram_mtu(1380, Some(1320));
    let (name, fd) = create_tun_async_mtu(path, mtu).await.unwrap();
    assert_eq!(name, "mock-mtu");
    drop(fd);
    server.join().unwrap();
}

pub async fn destroy_tun_async(helper_sock: PathBuf) {
    let _ = tokio::task::spawn_blocking(move || destroy_tun(&helper_sock)).await;
}

/// The VPN endpoint is already resolved. Pause system queries at the stub
/// before dialing, including cold connects which do not yet own a TUN.
#[cfg(target_os = "macos")]
pub async fn guard_dns_for_dial(helper_sock: PathBuf) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        hijack_dns(&helper_sock, dns_ifaces(false), vec!["127.0.0.1".into()])
    })
    .await
    .context("DNS preflight worker")?
}

pub async fn apply_netcfg_on_connect(
    helper_sock: PathBuf,
    tun_name: String,
    server_host: String,
) -> Result<(Vec<String>, String)> {
    tokio::task::spawn_blocking(move || {
        let ifaces = dns_ifaces(tun_name == "mock0");
        hijack_dns(
            &helper_sock,
            ifaces.clone(),
            vec!["127.0.0.1".into()],
        )?;

        // Host route dest:
        // - mock0: always record server host (incl. 127.0.0.1) for Netcfg UI
        // - real: never pave loopback by default; use DODO_ROUTE_DEST to force a test dest
        let route_dest = if tun_name == "mock0" {
            Some(server_host.clone())
        } else {
            route_dest_for_server(&server_host)
        };
        if let Some(dest) = route_dest.clone() {
            if tun_name == "mock0" {
                ensure_host_route(&helper_sock, dest.clone(), None, Some(tun_name))?;
            } else {
                let gateway = std::env::var("DODO_ROUTE_GATEWAY")
                    .ok()
                    .filter(|s| !s.is_empty())
                    .or_else(|| dodo_helper::netcfg::detect_default_gateway().ok());
                match gateway {
                    Some(gw) => {
                        ensure_host_route(&helper_sock, dest.clone(), Some(gw), None)?;
                    }
                    None => {
                        ensure_host_route(
                            &helper_sock,
                            dest.clone(),
                            None,
                            Some(tun_name),
                        )?;
                    }
                }
            }
            Ok((ifaces, dest))
        } else {
            tracing::info!(%server_host, "skip host route (loopback server; set DODO_ROUTE_DEST to force)");
            Ok((ifaces, String::new()))
        }
    })
    .await
    .context("apply_netcfg join")?
}

fn route_dest_for_server(server_host: &str) -> Option<String> {
    if let Ok(over) = std::env::var("DODO_ROUTE_DEST") {
        let over = over.trim().to_string();
        if !over.is_empty() {
            return Some(over);
        }
    }
    if is_loopback_v4(server_host) {
        None
    } else {
        Some(server_host.to_string())
    }
}

fn is_loopback_v4(host: &str) -> bool {
    host.parse::<std::net::Ipv4Addr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

pub fn reset_netcfg(helper_sock: &Path) -> Result<()> {
    dodo_helper::request_ok(helper_sock, &HelperRequest::ResetNetcfg)
        .with_context(|| format!("helper reset_netcfg via {}", helper_sock.display()))
}

pub fn flush_dns_cache(helper_sock: &Path) -> Result<()> {
    dodo_helper::request_ok(helper_sock, &HelperRequest::FlushDnsCache)
        .with_context(|| format!("helper flush_dns_cache via {}", helper_sock.display()))
}

pub async fn clear_netcfg_on_disconnect(
    helper_sock: PathBuf,
    _ifaces: Vec<String>,
    _route_dest: String,
) {
    // ResetNetcfg removes every paved host route (server + DNS answers) and restores DNS.
    let _ = tokio::task::spawn_blocking(move || reset_netcfg(&helper_sock)).await;
}

pub async fn get_netcfg_async(helper_sock: PathBuf) -> Result<HelperResponse> {
    tokio::task::spawn_blocking(move || get_netcfg(&helper_sock))
        .await
        .context("get_netcfg join")?
}

fn dns_ifaces(mock: bool) -> Vec<String> {
    if let Ok(raw) = std::env::var("DODO_DNS_IFACES") {
        let list: Vec<String> = raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !list.is_empty() {
            return list;
        }
    }
    if mock {
        vec!["mock-iface".into()]
    } else {
        vec!["Wi-Fi".into()]
    }
}

/// Extract host IPv4 from `host:port` (control `--server`).
pub fn server_ipv4_host(server: &str) -> Option<String> {
    let host = server.rsplit_once(':').map(|(h, _)| h).unwrap_or(server);
    host.parse::<std::net::Ipv4Addr>()
        .ok()
        .map(|ip| ip.to_string())
}

#[cfg(test)]
mod mock_pair_tests {
    use super::*;
    use crate::{delivery::DeliveryHandle, health::HealthCounters, tun_pump, tunnel};
    use std::os::fd::AsRawFd;
    use std::time::Duration;

    #[tokio::test]
    async fn handed_off_socket_receives_dns_reply_through_main_stream() {
        let dir = tempfile::Builder::new()
            .prefix("dodo-test-")
            .tempdir_in("/tmp")
            .unwrap();
        let path = dir.path().join("fd.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let (tun, peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let handoff = tokio::task::spawn_blocking(move || {
            let (stream, _) = listener.accept().unwrap();
            dodo_helper::send_fd(&stream, tun.as_raw_fd()).unwrap();
            // On macOS, closing this endpoint before recvmsg completes can
            // leave the other end of the datagram pair permanently unwritable.
            tun
        });
        let fd = receive_mock_tun(path).await.unwrap();
        drop(handoff.await.unwrap());
        peer.set_nonblocking(true).unwrap();
        let peer = tokio::net::UnixDatagram::from_std(peer).unwrap();
        let (_client, _server, conn, server_conn) = crate::proxy_test_support::quic_pair(4).await;
        let (send, recv) = conn.open_bi().await.unwrap();
        let cfg = dodo_core::Config::example();
        let delivery = DeliveryHandle::from_parts(
            cfg.clone(),
            dodo_core::RuleEngine::from_config(&cfg).unwrap(),
            None,
        );
        delivery.set_mode(dodo_core::Mode::Global);
        let pump = tun_pump::spawn(
            fd,
            tunnel::TunnelStreams {
                send,
                recv,
                recv_buf: bytes::BytesMut::new(),
                capsules: false,
            },
            tun_pump::PumpOpts {
                tun_framing: Default::default(),
                socket_protector: None,
                virtual_dns: None,
                traffic: Default::default(),
                health: HealthCounters::default(),
                delivery,
                ifindex: None,
                quic: None,
                tcp_connect: false,
                connect_host: false,
                fake_zone: None,
                fake_udp: None,
                sni_peek: false,
            },
        );
        let result = tokio::time::timeout(Duration::from_secs(3), async {
            let query = dodo_core::UdpV4Packet {
                src: "10.8.0.2".parse().unwrap(), dst: "203.0.113.1".parse().unwrap(),
                src_port: 31000, dst_port: 53,
                payload: b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04test\x07invalid\x00\x00\x01\x00\x01".to_vec(),
            };
            let ip = dodo_core::build_udp_v4(&query).unwrap();
            peer.send(&crate::tun_io::prefix_af_header(&ip).unwrap()).await.unwrap();
            let (mut send, mut recv) = server_conn.accept_bi().await.unwrap();
            let (_, received) = tunnel::read_one_frame(&mut recv, &mut bytes::BytesMut::new()).await.unwrap();
            assert_eq!(dodo_core::parse_udp_v4(&received).unwrap(), query);
            let mut payload = query.payload.clone();
            payload[2..4].copy_from_slice(&[0x81, 0x80]);
            let response = dodo_core::UdpV4Packet {
                src: query.dst, dst: query.src, src_port: 53, dst_port: 31000, payload,
            };
            tunnel::send_ip_frame(&mut send, &dodo_core::build_udp_v4(&response).unwrap()).await.unwrap();
            let mut raw = [0; 4096];
            let n = peer.recv(&mut raw).await.unwrap();
            assert_eq!(dodo_core::parse_udp_v4(&raw[4..n]).unwrap(), response);
        }).await;
        pump.abort();
        let _ = pump.await;
        result.expect("DNS roundtrip through handed-off socket stalled");
    }
}
