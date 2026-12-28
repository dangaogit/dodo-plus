//! Tunnel IP datapath: echo (debug) or IPv4 UDP+TCP egress.

use anyhow::{Context, Result};
use clap::ValueEnum;
use dodo_core::PacketError;
#[cfg(test)]
use dodo_core::ipv4_udp::parse_udp_v4;
#[cfg(test)]
use dodo_core::tunnel_frame::encode;
use dodo_core::tunnel_frame::{FRAME_TYPE_IP, FrameError, decode_owned};
use dodo_transport::{RecvStream, SendStream};
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::tcp_relay::TcpRelay;
use dodo_core::UdpNat;

pub static FRAGMENT_DROPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How the server handles `FRAME_TYPE_IP` on tunnel streams.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "lower")]
pub enum DatapathMode {
    /// Echo encoded frames back (P3 / debug).
    Echo,
    /// Parse IPv4/UDP and IPv4/TCP; egress via sockets; rebuild reply frames.
    #[default]
    Udp,
}

/// Read tunnel frames and process according to `mode`.
pub async fn handle_tunnel(
    mode: DatapathMode,
    send: SendStream,
    recv: RecvStream,
    runtime: std::sync::Arc<crate::capacity::ServerRuntime>,
) -> Result<()> {
    handle_tunnel_framed(mode, send, recv, runtime, false, None, None).await
}

/// Capsule mode is selected explicitly by the negotiated IP request.
pub async fn handle_capsule_tunnel(
    mode: DatapathMode,
    send: SendStream,
    recv: RecvStream,
    runtime: std::sync::Arc<crate::capacity::ServerRuntime>,
    datagrams: Option<dodo_transport::Connection>,
) -> Result<()> {
    handle_tunnel_framed(mode, send, recv, runtime, true, datagrams, None).await
}

pub async fn handle_tunnel_framed(
    mode: DatapathMode,
    send: SendStream,
    recv: RecvStream,
    runtime: std::sync::Arc<crate::capacity::ServerRuntime>,
    capsules: bool,
    datagrams: Option<dodo_transport::Connection>,
    sweeper: Option<std::sync::Arc<dodo_core::sweep::SessionSweeper>>,
) -> Result<()> {
    // Reserve worst-case queue, decoder and staging memory before allocating
    // any per-stream state. Refusal never waits behind a healthy live tunnel.
    let _stream = runtime
        .tunnel_streams
        .clone()
        .try_acquire_owned()
        .context("process tunnel memory budget exhausted")?;
    match mode {
        DatapathMode::Echo => echo_tunnel(send, recv, capsules).await,
        DatapathMode::Udp => ip_tunnel(send, recv, runtime, capsules, datagrams, sweeper).await,
    }
}

// Cancellation and reset must close the target abortively, while a complete
// bidirectional FIN exchange retains normal TCP close semantics.
struct ConnectSocket {
    socket: tokio::net::TcpStream,
    complete: bool,
}
impl Drop for ConnectSocket {
    fn drop(&mut self) {
        if !self.complete {
            #[allow(deprecated)]
            let _ = self.socket.set_linger(Some(std::time::Duration::ZERO));
        }
    }
}
struct ConnectSender {
    send: SendStream,
    complete: bool,
}
impl Drop for ConnectSender {
    fn drop(&mut self) {
        if !self.complete {
            let _ = self.send.reset(0u32.into());
        }
    }
}

async fn splice_connect_socket(
    pending: dodo_transport::PendingStream,
    socket: tokio::net::TcpStream,
) -> Result<()> {
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut target = ConnectSocket {
        socket,
        complete: false,
    };
    target.socket.set_nodelay(true)?;
    let (send, mut recv) =
        tokio::time::timeout(Duration::from_secs(8), pending.respond(200, None)).await??;
    let mut outbound = ConnectSender {
        send,
        complete: false,
    };
    {
        let (mut read, mut write) = target.socket.split();
        let upload = async {
            let mut buf = vec![0u8; 32 * 1024];
            while let Some(n) = recv.read(&mut buf).await? {
                write.write_all(&buf[..n]).await?;
            }
            write.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        let download = async {
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                let n = read.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                outbound.send.write_all(&buf[..n]).await?;
            }
            outbound.send.finish()?;
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(upload, download)?;
    }
    target.complete = true;
    outbound.complete = true;
    Ok(())
}

pub async fn connect_stream(
    pending: dodo_transport::PendingStream,
    dst: std::net::SocketAddrV4,
    runtime: std::sync::Arc<crate::capacity::ServerRuntime>,
) -> Result<()> {
    if !runtime.egress_policy.allows(dst) {
        let _ = pending.respond(502, Some("destination")).await?;
        return Ok(());
    }
    // Reserve before dialing; memory stays owned through reset/drain. CONNECT
    // has no packet decoder/reply queue, so it consumes no legacy stream slot.
    let permits = (
        runtime.tcp_connections.clone().try_acquire_owned(),
        runtime.outbound_sockets.clone().try_acquire_owned(),
        runtime
            .outbound_memory
            .clone()
            .try_acquire_many_owned((dodo_core::capacity::CONNECT_FLOW_BYTES / 1024) as u32),
    );
    let (Ok(_tcp), Ok(_socket), Ok(_memory)) = permits else {
        let _ = pending.respond(503, Some("capacity")).await?;
        return Ok(());
    };
    dial_and_splice(pending, &[dst.into()]).await
}

// All candidates share one deadline. A long A record set must not multiply
// the lifetime of the pending socket and memory reservations.
async fn dial_and_splice(
    pending: dodo_transport::PendingStream,
    destinations: &[std::net::SocketAddr],
) -> Result<()> {
    let connected = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        tokio::net::TcpStream::connect(destinations),
    )
    .await;
    let socket = match connected {
        Ok(Ok(socket)) => socket,
        failed => {
            let reason = match failed {
                Err(_) => "timeout",
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => "refused",
                _ => "connect",
            };
            let _ = pending.respond(502, Some(reason)).await?;
            return Ok(());
        }
    };
    splice_connect_socket(pending, socket).await
}

/// Domain-based CONNECT: resolves the domain on the server side after
/// acquiring resource permits, validates every resolved IPv4 against
/// `runtime.egress_policy` (blocking loopback/private/link-local/Fake-IP SSRF),
/// and dials the first allowed IPv4.
pub async fn connect_host_stream(
    pending: dodo_transport::PendingStream,
    target: dodo_transport::ConnectHost,
    runtime: std::sync::Arc<crate::capacity::ServerRuntime>,
) -> Result<()> {
    use std::net::SocketAddr;
    use std::time::Duration;
    // Acquire resource permits BEFORE DNS lookup so unauthenticated or
    // malicious hostnames cannot exhaust DNS or socket budgets.
    let permits = (
        runtime.tcp_connections.clone().try_acquire_owned(),
        runtime.outbound_sockets.clone().try_acquire_owned(),
        runtime
            .outbound_memory
            .clone()
            .try_acquire_many_owned((dodo_core::capacity::CONNECT_FLOW_BYTES / 1024) as u32),
    );
    let (Ok(_tcp), Ok(_socket), Ok(_memory)) = permits else {
        let _ = pending.respond(503, Some("capacity")).await?;
        return Ok(());
    };
    let resolved = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((target.host(), target.port())),
    )
    .await;
    let addrs: Vec<std::net::SocketAddrV4> = match resolved {
        Ok(Ok(iter)) => iter
            .filter_map(|addr| match addr {
                SocketAddr::V4(v4) => Some(v4),
                SocketAddr::V6(_) => None,
            })
            .collect(),
        Ok(Err(_)) => {
            let _ = pending.respond(502, Some("dns")).await?;
            return Ok(());
        }
        Err(_) => {
            let _ = pending.respond(502, Some("timeout")).await?;
            return Ok(());
        }
    };
    if addrs.is_empty() || addrs.iter().any(|&v4| !runtime.egress_policy.allows(v4)) {
        let _ = pending.respond(502, Some("destination")).await?;
        return Ok(());
    }
    let destinations: Vec<_> = addrs.into_iter().map(SocketAddr::V4).collect();
    dial_and_splice(pending, &destinations).await
}

/// Read length-prefixed tunnel frames and echo each encoded frame back.
async fn echo_tunnel(mut send: SendStream, mut recv: RecvStream, capsules: bool) -> Result<()> {
    let mut buf = bytes::BytesMut::with_capacity(dodo_core::MAX_FRAME_BODY + 16 + 8 * 1024);
    let mut chunk = [0u8; 8 * 1024];
    let mut bytes_echoed: u64 = 0;

    loop {
        match recv.read(&mut chunk).await.context("tunnel read")? {
            Some(n) => {
                anyhow::ensure!(
                    buf.len() + n <= dodo_core::MAX_FRAME_BODY + 16 + chunk.len(),
                    "tunnel decoder buffer budget exhausted"
                );
                buf.extend_from_slice(&chunk[..n]);
                loop {
                    if capsules {
                        match dodo_core::capsule::decode(&mut buf) {
                            Ok(capsule) => {
                                let frame = dodo_core::capsule::encode(capsule.ty, &capsule.body)?;
                                bytes_echoed += frame.len() as u64;
                                send.write_bytes(frame).await?;
                                continue;
                            }
                            Err(dodo_core::capsule::CapsuleError::Truncated) => break,
                            Err(e) => return Err(e.into()),
                        }
                    }
                    match dodo_core::tunnel_frame::decode(&buf) {
                        Ok((_ty, _body, consumed)) => {
                            let frame = buf.split_to(consumed);
                            send.write_bytes(frame.into())
                                .await
                                .context("tunnel echo write")?;
                            bytes_echoed += consumed as u64;
                        }
                        Err(FrameError::Truncated) => break,
                        Err(e) => return Err(e).context("tunnel frame"),
                    }
                }
            }
            None => break,
        }
    }

    send.finish().context("tunnel finish")?;
    info!(bytes_echoed, "tunnel stream closed (echo)");
    Ok(())
}

// Bounded carrier hints; eviction falls back to reliable delivery, never loses
// the NAT binding. Reverse tuples include DNS transaction IDs for isolation.
#[derive(Clone, Copy, Hash, PartialEq, Eq)]
enum ReplyKey {
    Udp(std::net::Ipv4Addr, std::net::Ipv4Addr, u16, u16, u16),
    Icmp(std::net::Ipv4Addr, std::net::Ipv4Addr, u16, u16),
}
fn reply_key(packet: &[u8], reply: bool) -> Option<ReplyKey> {
    if packet.get(9) == Some(&1) {
        let p = dodo_core::parse_icmp_echo_v4(packet).ok()?;
        return Some(if reply {
            ReplyKey::Icmp(p.dst, p.src, p.identifier, p.sequence)
        } else {
            ReplyKey::Icmp(p.src, p.dst, p.identifier, p.sequence)
        });
    }
    let p = dodo_core::view_udp_v4(packet).ok()?;
    let dns = if (reply && p.src_port == 53) || (!reply && p.dst_port == 53) {
        u16::from_be_bytes(p.payload.get(..2)?.try_into().ok()?)
    } else {
        0
    };
    Some(if reply {
        ReplyKey::Udp(p.dst, p.src, p.dst_port, p.src_port, dns)
    } else {
        ReplyKey::Udp(p.src, p.dst, p.src_port, p.dst_port, dns)
    })
}

async fn write_h2_capsule_replies(
    mut send: SendStream,
    mut replies: mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    let mut pending = replies.recv().await;
    while pending.is_some() {
        let mut batch = dodo_transport::H2PacketBatch::default();
        while let Some(packet) = pending.as_ref() {
            let datagram = dodo_core::view_udp_v4(packet).is_ok_and(|p| p.src_port != 53);
            if !batch.try_push(packet, datagram)? {
                break;
            }
            pending = replies.try_recv().ok();
        }
        batch.write(&mut send).await.context("tunnel reply write")?;
        if pending.is_none() {
            pending = replies.recv().await;
        }
    }
    send.finish().context("tunnel finish")
}

pub(crate) fn new_swept_tcp_relay(
    reply_tx: mpsc::Sender<Vec<u8>>,
    runtime: &crate::capacity::ServerRuntime,
    sweeper: &dodo_core::sweep::SessionSweeper,
) -> std::sync::Arc<TcpRelay> {
    let init = dodo_core::sweep::SessionSweeper::new();
    let mut tcp = TcpRelay::with_session_sweeper(
        reply_tx,
        runtime.tcp_connections.clone(),
        runtime.outbound_sockets.clone(),
        Some(runtime.outbound_memory.clone()),
        &init,
    );
    drop(init);
    std::sync::Arc::get_mut(&mut tcp)
        .expect("fresh TcpRelay must have no other owners after init sweeper drop")
        .set_egress_policy(runtime.egress_policy.clone());
    sweeper.register(&tcp);
    tcp
}

pub(crate) fn new_swept_udp_nat(
    reply_tx: mpsc::Sender<Vec<u8>>,
    runtime: &crate::capacity::ServerRuntime,
    sweeper: &dodo_core::sweep::SessionSweeper,
) -> std::sync::Arc<UdpNat> {
    let init = dodo_core::sweep::SessionSweeper::new();
    let mut udp = UdpNat::with_session_sweeper(
        reply_tx,
        runtime.outbound_sockets.clone(),
        runtime.dns_pending.clone(),
        &init,
        Some(runtime.outbound_memory.clone()),
    );
    drop(init);
    std::sync::Arc::get_mut(&mut udp)
        .expect("fresh UdpNat must have no other owners after init sweeper drop")
        .set_egress_policy(runtime.egress_policy.clone());
    sweeper.register(&udp);
    udp
}

/// Decode IP frames; UDP and TCP egress with replies via mpsc + select.
///
/// UDP/TCP connect must not block this loop: a single DNS wait used to stall
/// every other flow on the bi-stream (HOL), which felt like a dead VPN.
async fn ip_tunnel(
    mut send: SendStream,
    mut recv: RecvStream,
    runtime: std::sync::Arc<crate::capacity::ServerRuntime>,
    capsules: bool,
    datagrams: Option<dodo_transport::Connection>,
    sweeper: Option<std::sync::Arc<dodo_core::sweep::SessionSweeper>>,
) -> Result<()> {
    let (reply_tx, mut reply_rx) =
        mpsc::channel::<Vec<u8>>(runtime.limits.reply_queue_packets as usize);
    let mut reply_tx = Some(reply_tx);
    let sweeper = sweeper.unwrap_or_else(dodo_core::sweep::SessionSweeper::new);
    let mut tcp = Some(new_swept_tcp_relay(
        reply_tx.as_ref().unwrap().clone(),
        &runtime,
        &sweeper,
    ));
    let mut udp = Some(new_swept_udp_nat(
        reply_tx.as_ref().unwrap().clone(),
        &runtime,
        &sweeper,
    ));

    let routes = std::sync::Arc::new(std::sync::Mutex::new(dodo_core::lru::LruMap::new(256)));
    let writer_routes = routes.clone();
    let writer_datagrams = datagrams.clone();
    // Full duplex: waiting for H2 send credit must not prevent reading ACKs.
    let writer = async move {
        if capsules && matches!(send, SendStream::H2(_)) {
            return write_h2_capsule_replies(send, reply_rx).await;
        }
        while let Some(reply_ip) = reply_rx.recv().await {
            let via_datagram = writer_datagrams.is_some()
                && reply_key(&reply_ip, true).is_some_and(|key| {
                    writer_routes
                        .lock()
                        .unwrap()
                        .peek(&key)
                        .copied()
                        .unwrap_or(false)
                });
            if via_datagram {
                if let Some(conn) = &writer_datagrams {
                    // A short burst stays on the same unreliable association.
                    // Never duplicate an accepted reply on the reliable stream
                    // or block unrelated DNS/control traffic behind UDP.
                    match conn.send_ip_datagram(&reply_ip) {
                        Ok(()) | Err(dodo_transport::DatagramError::Blocked) => continue,
                        Err(
                            dodo_transport::DatagramError::TooLarge
                            | dodo_transport::DatagramError::Disabled,
                        ) => {}
                    }
                }
            }
            let datagram = capsules
                && writer_datagrams.is_none()
                && dodo_core::view_udp_v4(&reply_ip).is_ok_and(|p| p.src_port != 53);
            send.write_ip_packet(reply_ip.into(), capsules, datagram)
                .await
                .context("tunnel reply write")?;
        }
        send.finish().context("tunnel finish")
    };
    let reader = async move {
        let mut buf = bytes::BytesMut::with_capacity(dodo_core::MAX_FRAME_BODY + 16 + 8 * 1024);
        let mut chunk = [0u8; 8 * 1024];
        loop {
            let n = tokio::select! {
                read = recv.read(&mut chunk) => {
                    match read.context("tunnel read")? { Some(n) => n, None => break }
                }
                packet = async {
                    match &datagrams {
                        Some(conn) => conn.recv_datagram().await,
                        None => std::future::pending().await,
                    }
                } => {
                    let packet = packet?;
                    // Only UDP/ICMP belong to the unreliable carrier.
                    if !matches!(packet.get(9), Some(1 | 17)) { continue; }
                    if let Some(key) = reply_key(&packet, false) { routes.lock().unwrap().insert(key, true); }
                    if let Err(e) = dispatch_ip_nonblocking(tcp.as_ref().unwrap(), udp.as_ref().unwrap(), reply_tx.as_ref().unwrap(), packet).await {
                        warn!(error = %e, "datagram IP forward error; skip");
                    }
                    continue;
                }
            };
            anyhow::ensure!(
                buf.len() + n <= dodo_core::MAX_FRAME_BODY + 16 + chunk.len(),
                "tunnel decoder buffer budget exhausted"
            );
            buf.extend_from_slice(&chunk[..n]);
            loop {
                let body = if capsules {
                    match dodo_core::capsule::decode_ip(&mut buf) {
                        Ok(Some((_datagram, body))) => body,
                        Ok(None) => continue,
                        Err(dodo_core::capsule::CapsuleError::Truncated) => break,
                        Err(e) => return Err(e.into()),
                    }
                } else {
                    match decode_owned(&mut buf) {
                        Ok((FRAME_TYPE_IP, body)) => body,
                        Ok(_) => continue,
                        Err(FrameError::Truncated) => break,
                        Err(e) => return Err(e).context("tunnel frame"),
                    }
                };
                if datagrams.is_some() {
                    if let Some(key) = reply_key(&body, false) {
                        routes.lock().unwrap().insert(key, false);
                    }
                }
                if let Err(e) = dispatch_ip_nonblocking(
                    tcp.as_ref().unwrap(),
                    udp.as_ref().unwrap(),
                    reply_tx.as_ref().unwrap(),
                    body,
                )
                .await
                {
                    warn!(error = %e, "IP forward error; skip");
                }
            }
        }
        anyhow::ensure!(buf.is_empty(), "EOF in IP frame");
        if let Some(u) = &udp {
            u.drain_and_wait().await;
        }
        tcp.take();
        udp.take();
        reply_tx.take();
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(reader, writer)?;
    Ok(())
}

/// UDP → spawned wait; ICMP → sync via reply_tx; TCP → relay (connect also spawned).
async fn dispatch_ip_nonblocking(
    tcp: &TcpRelay,
    udp: &UdpNat,
    reply_tx: &mpsc::Sender<Vec<u8>>,
    body: bytes::Bytes,
) -> Result<()> {
    match dodo_core::view_udp_v4(&body) {
        Ok(_) => {
            udp.handle_ip(&body).await?;
            Ok(())
        }
        Err(PacketError::Fragment) => {
            FRAGMENT_DROPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }
        Err(PacketError::NotUdp) => match dodo_core::echo_reply_v4(&body) {
            Ok(Some(reply)) => {
                let _ = reply_tx.try_send(reply);
                Ok(())
            }
            Ok(None) => {
                tcp.handle_ip(&body).await?;
                Ok(())
            }
            Err(e) => {
                warn!(error = %e, "drop bad ICMP frame");
                Ok(())
            }
        },
        Err(e) => {
            warn!(error = %e, "drop non-IP/UDP/TCP/ICMP frame");
            Ok(())
        }
    }
}

/// One-shot UDP egress (legacy; production uses [`UdpNat`]). Kept for unit tests.
#[cfg(test)]
pub async fn forward_udp_v4(ip_packet: &[u8]) -> Result<Option<Vec<u8>>> {
    use std::net::SocketAddr;
    use std::time::Duration;

    use dodo_core::ipv4_udp::{UdpV4Packet, build_udp_v4};
    use tokio::net::UdpSocket;
    use tokio::time::timeout;

    const UDP_RECV_TIMEOUT: Duration = Duration::from_secs(2);
    let pkt = match parse_udp_v4(ip_packet) {
        Ok(p) => p,
        Err(e) => {
            warn!(error = %e, "drop non-UDP/v4 IP frame");
            return Ok(None);
        }
    };

    let sock = UdpSocket::bind("0.0.0.0:0")
        .await
        .context("bind ephemeral udp")?;
    let dest = SocketAddr::from((pkt.dst, pkt.dst_port));
    if let Err(e) = sock.send_to(&pkt.payload, dest).await {
        warn!(error = %e, %dest, "udp send_to failed");
        return Ok(None);
    }

    let mut rbuf = [0u8; 64 * 1024];
    match timeout(UDP_RECV_TIMEOUT, sock.recv_from(&mut rbuf)).await {
        Ok(Ok((n, _from))) => {
            let reply = UdpV4Packet {
                src: pkt.dst,
                dst: pkt.src,
                src_port: pkt.dst_port,
                dst_port: pkt.src_port,
                payload: rbuf[..n].to_vec(),
            };
            match build_udp_v4(&reply) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(e) => {
                    warn!(error = %e, "build udp reply failed");
                    Ok(None)
                }
            }
        }
        Ok(Err(e)) => {
            warn!(error = %e, %dest, "udp recv failed");
            Ok(None)
        }
        Err(_) => {
            warn!(%dest, "udp recv timeout");
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dodo_core::ipv4_udp::{UdpV4Packet, build_udp_v4};
    use std::net::Ipv4Addr;
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn server_drops_fragment_without_nat_entry() {
        let (tx, _rx) = mpsc::channel(4);
        let tcp = TcpRelay::new(tx.clone());
        let udp = UdpNat::new(tx.clone());
        let mut packet = build_udp_v4(&UdpV4Packet {
            src: Ipv4Addr::new(10, 8, 0, 2),
            dst: Ipv4Addr::LOCALHOST,
            src_port: 40000,
            dst_port: 9,
            payload: vec![0; 16],
        })
        .unwrap();
        packet[6..8].copy_from_slice(&1u16.to_be_bytes());
        let before = FRAGMENT_DROPS.load(std::sync::atomic::Ordering::Relaxed);
        dispatch_ip_nonblocking(&tcp, &udp, &tx, packet.into())
            .await
            .unwrap();
        assert_eq!(udp.flow_count().await, 0);
        assert!(FRAGMENT_DROPS.load(std::sync::atomic::Ordering::Relaxed) > before);
    }

    #[tokio::test]
    async fn stream_memory_exhaustion_refuses_new_tunnel_and_preserves_live_tunnel() {
        use dodo_transport::{Connection, Limits};
        use std::{sync::Arc, time::Duration};
        use tokio::{net::TcpListener, time::timeout};
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let spec = dodo_core::TlsSpec::default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, server) = tokio::join!(
            dodo_transport::dial_h2(
                addr,
                "localhost",
                dodo_transport::client_tls(&spec).unwrap(),
                Limits::default()
            ),
            async {
                dodo_transport::accept_h2(
                    listener.accept().await.unwrap().0,
                    dodo_transport::server_tls(&spec).unwrap(),
                    Limits::default(),
                )
                .await
            }
        );
        let (client, server): (Connection, Connection) = (client.unwrap(), server.unwrap());
        let local = dodo_core::capacity::Resources {
            memory_bytes: 1024 * 1024 * 1024,
            fd_soft: 8192,
            fd_open: 32,
        };
        let mut limits = dodo_core::capacity::ServerCapacity::default().resolve(&local);
        limits.max_tunnel_streams = 1;
        let runtime = crate::capacity::ServerRuntime::new(limits);
        let frame = encode(FRAME_TYPE_IP, b"healthy").unwrap();
        let (opened, accepted) = tokio::join!(client.open_bi(), server.accept_bi());
        let (mut first_send, mut first_recv) = opened.unwrap();
        let (send, recv) = accepted.unwrap();
        let first = tokio::spawn(handle_tunnel(
            DatapathMode::Echo,
            send,
            recv,
            runtime.clone(),
        ));
        first_send.write_all(&frame).await.unwrap();
        let mut reply = vec![0; frame.len()];
        timeout(Duration::from_secs(1), first_recv.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, frame);
        let (opened, accepted) = tokio::join!(client.open_bi(), server.accept_bi());
        let (_second_send, _second_recv) = opened.unwrap();
        let (send, recv) = accepted.unwrap();
        assert!(
            timeout(
                Duration::from_secs(1),
                handle_tunnel(DatapathMode::Echo, send, recv, runtime.clone())
            )
            .await
            .unwrap()
            .is_err()
        );
        first_send.write_all(&frame).await.unwrap();
        timeout(Duration::from_secs(1), first_recv.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            reply, frame,
            "admission pressure must preserve the existing tunnel"
        );
        first_send.finish().unwrap();
        timeout(Duration::from_secs(1), first)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(runtime.tunnel_streams.available_permits(), 1);
        let (opened, accepted) = tokio::join!(client.open_bi(), server.accept_bi());
        let (mut send, mut recv) = opened.unwrap();
        let (server_send, server_recv) = accepted.unwrap();
        let replacement = tokio::spawn(handle_tunnel(
            DatapathMode::Echo,
            server_send,
            server_recv,
            Arc::clone(&runtime),
        ));
        send.write_all(&frame).await.unwrap();
        send.finish().unwrap();
        assert_eq!(
            timeout(Duration::from_secs(1), recv.read_to_end(128))
                .await
                .unwrap()
                .unwrap(),
            frame
        );
        replacement.await.unwrap().unwrap();
        client.close(0u32.into(), b"done");
        server.close(0u32.into(), b"done");
    }

    #[tokio::test]
    async fn forward_udp_v4_echo_localhost() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.expect("bind echo");
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                match echo.recv_from(&mut buf).await {
                    Ok((n, peer)) => {
                        let _ = echo.send_to(&buf[..n], peer).await;
                    }
                    Err(_) => break,
                }
            }
        });

        let req = UdpV4Packet {
            src: Ipv4Addr::new(10, 8, 0, 2),
            dst: Ipv4Addr::new(127, 0, 0, 1),
            src_port: 40_000,
            dst_port: echo_addr.port(),
            payload: b"ping-udp".to_vec(),
        };
        let ip = build_udp_v4(&req).expect("build request");
        let reply_ip = forward_udp_v4(&ip)
            .await
            .expect("forward")
            .expect("expected reply");
        let parsed = parse_udp_v4(&reply_ip).expect("parse reply");
        assert_eq!(parsed.src, req.dst);
        assert_eq!(parsed.dst, req.src);
        assert_eq!(parsed.src_port, req.dst_port);
        assert_eq!(parsed.dst_port, req.src_port);
        assert_eq!(parsed.payload, b"ping-udp");
    }

    #[tokio::test]
    async fn forward_udp_v4_drops_non_udp() {
        let mut fake = vec![0u8; 40];
        fake[0] = 0x45;
        fake[2..4].copy_from_slice(&40u16.to_be_bytes());
        fake[8] = 64;
        fake[9] = 6; // TCP
        fake[12..16].copy_from_slice(&Ipv4Addr::new(1, 1, 1, 1).octets());
        fake[16..20].copy_from_slice(&Ipv4Addr::new(2, 2, 2, 2).octets());
        assert!(forward_udp_v4(&fake).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn server_public_only_egress_blocks_ssrf_across_connect_tcp_udp_and_group_udp() {
        use dodo_core::EgressPolicy;
        use dodo_core::ipv4_tcp::{TCP_SYN, TcpV4Packet, build_tcp_v4};
        use dodo_core::ipv4_udp::{UdpV4Packet, build_udp_v4};
        use dodo_transport::{Limits, StreamKind};
        use std::net::SocketAddrV4;
        use std::sync::Arc;
        use std::time::Duration;
        use tokio::net::{TcpListener, UdpSocket};
        use tokio::time::timeout;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let local = dodo_core::capacity::Resources {
            memory_bytes: 1024 * 1024 * 1024,
            fd_soft: 8192,
            fd_open: 32,
        };
        let limits = dodo_core::capacity::ServerCapacity::default().resolve(&local);
        let runtime =
            crate::capacity::ServerRuntime::with_egress(limits, EgressPolicy::server_public_only());

        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = tcp_listener.local_addr().unwrap().port();
        let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp_sock.local_addr().unwrap().port();

        // 1) HTTP CONNECT path blocks 127.0.0.1, 169.254.169.254, 10.0.0.1, 0.0.0.1.
        let spec = dodo_core::TlsSpec::default();
        let h2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = h2_listener.local_addr().unwrap();
        let (client, server) = tokio::join!(
            dodo_transport::dial_h2(
                addr,
                "localhost",
                dodo_transport::client_tls(&spec).unwrap(),
                Limits::default()
            ),
            async {
                dodo_transport::accept_h2(
                    h2_listener.accept().await.unwrap().0,
                    dodo_transport::server_tls(&spec).unwrap(),
                    Limits::default(),
                )
                .await
            }
        );
        let (client, server) = (client.unwrap(), server.unwrap());
        let server_keep = server.clone();
        let rt_clone = runtime.clone();
        let server_task = tokio::spawn(async move {
            for _ in 0..4 {
                let pending = server.accept_pending(StreamKind::Ip).await.unwrap();
                let StreamKind::Connect(dst) = pending.kind() else {
                    unreachable!()
                };
                connect_stream(pending, dst, rt_clone.clone())
                    .await
                    .unwrap();
            }
        });
        for ip in [
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(0, 0, 0, 1),
        ] {
            let port = if ip == Ipv4Addr::LOCALHOST {
                tcp_port
            } else {
                80
            };
            let err = client
                .open_stream(StreamKind::Connect(SocketAddrV4::new(ip, port)))
                .await
                .unwrap_err();
            let ce = err
                .downcast_ref::<dodo_transport::ConnectError>()
                .unwrap_or_else(|| panic!("expected ConnectError for {ip}, got {err:#}"));
            assert_eq!(ce.status, 502, "expected 502 for {ip}");
            assert_eq!(ce.reason.as_deref(), Some("destination"));
        }
        timeout(Duration::from_secs(5), server_task)
            .await
            .expect("part 1 CONNECT server_task timed out")
            .unwrap();
        assert!(
            timeout(Duration::from_millis(50), tcp_listener.accept())
                .await
                .is_err(),
            "CONNECT must not dial 127.0.0.1 under server_public_only"
        );

        // 2 & 3) ip_tunnel TcpRelay + UdpNat reject SSRF targets without allocating sockets.
        drop(server_keep);
        drop(client);
        // Open fresh pair for ip_tunnel test.
        let (c2, s2) = tokio::join!(
            dodo_transport::dial_h2(
                addr,
                "localhost",
                dodo_transport::client_tls(&spec).unwrap(),
                Limits::default()
            ),
            async {
                dodo_transport::accept_h2(
                    h2_listener.accept().await.unwrap().0,
                    dodo_transport::server_tls(&spec).unwrap(),
                    Limits::default(),
                )
                .await
            }
        );
        let (c2, s2) = (c2.unwrap(), s2.unwrap());
        let (opened, accepted) = timeout(Duration::from_secs(3), async {
            tokio::join!(c2.open_bi(), s2.accept_bi())
        })
        .await
        .expect("c2/s2 open_bi timed out");
        let (mut tsend, _trecv) = opened.unwrap();
        let (ssend, srecv) = accepted.unwrap();
        let tunnel_task = tokio::spawn(handle_tunnel(
            DatapathMode::Udp,
            ssend,
            srecv,
            runtime.clone(),
        ));
        let sockets_before = runtime.outbound_sockets.available_permits();
        let tcp_before = runtime.tcp_connections.available_permits();
        for ip in [
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(0, 0, 0, 1),
        ] {
            let syn = build_tcp_v4(&TcpV4Packet {
                src: Ipv4Addr::new(10, 8, 0, 2),
                dst: ip,
                src_port: 40001,
                dst_port: if ip == Ipv4Addr::LOCALHOST {
                    tcp_port
                } else {
                    80
                },
                seq: 1,
                ack: 0,
                flags: TCP_SYN,
                window: 65535,
                payload: vec![],
            })
            .unwrap();
            tsend
                .write_all(&encode(FRAME_TYPE_IP, &syn).unwrap())
                .await
                .unwrap();
            let udp_pkt = build_udp_v4(&UdpV4Packet {
                src: Ipv4Addr::new(10, 8, 0, 2),
                dst: ip,
                src_port: 40002,
                dst_port: if ip == Ipv4Addr::LOCALHOST {
                    udp_port
                } else {
                    80
                },
                payload: b"ssrf".to_vec(),
            })
            .unwrap();
            tsend
                .write_all(&encode(FRAME_TYPE_IP, &udp_pkt).unwrap())
                .await
                .unwrap();
        }
        tsend.finish().unwrap();
        timeout(Duration::from_secs(5), tunnel_task)
            .await
            .expect("part 2/3 ip_tunnel timed out")
            .unwrap()
            .unwrap();
        assert_eq!(runtime.outbound_sockets.available_permits(), sockets_before);
        assert_eq!(runtime.tcp_connections.available_permits(), tcp_before);
        assert!(
            timeout(Duration::from_millis(50), tcp_listener.accept())
                .await
                .is_err()
        );
        let mut buf = [0u8; 64];
        assert!(
            timeout(Duration::from_millis(50), udp_sock.recv_from(&mut buf))
                .await
                .is_err()
        );

        // 4) GroupUdp path blocks SSRF targets as well.
        let group_udp = Arc::new(crate::udp_pool::GroupUdp::new(&runtime).unwrap());
        let (c3, s3) = tokio::join!(
            dodo_transport::dial_h2(
                addr,
                "localhost",
                dodo_transport::client_tls(&spec).unwrap(),
                Limits::default()
            ),
            async {
                dodo_transport::accept_h2(
                    h2_listener.accept().await.unwrap().0,
                    dodo_transport::server_tls(&spec).unwrap(),
                    Limits::default(),
                )
                .await
            }
        );
        let (c3, s3) = (c3.unwrap(), s3.unwrap());
        let ((mut lsend, _lrecv), (usend, urecv)) = timeout(Duration::from_secs(3), async {
            tokio::try_join!(c3.open_stream(StreamKind::UdpLane), async {
                s3.accept_pending(StreamKind::Ip)
                    .await?
                    .respond(200, None)
                    .await
            })
        })
        .await
        .expect("c3/s3 open_stream UdpLane timed out")
        .unwrap();
        let lane_task = tokio::spawn({
            let group_udp = group_udp.clone();
            async move { group_udp.handle_lane(usend, urecv).await }
        });
        for ip in [
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(0, 0, 0, 1),
        ] {
            let udp_pkt = build_udp_v4(&UdpV4Packet {
                src: Ipv4Addr::new(10, 8, 0, 2),
                dst: ip,
                src_port: 40003,
                dst_port: if ip == Ipv4Addr::LOCALHOST {
                    udp_port
                } else {
                    80
                },
                payload: b"ssrf-group".to_vec(),
            })
            .unwrap();
            lsend
                .write_ip_packet(udp_pkt.into(), true, true)
                .await
                .unwrap();
        }
        lsend.finish().unwrap();
        timeout(Duration::from_secs(5), lane_task)
            .await
            .expect("part 4 GroupUdp lane_task timed out")
            .unwrap()
            .unwrap();
        assert!(
            timeout(Duration::from_millis(50), udp_sock.recv_from(&mut buf))
                .await
                .is_err()
        );
        group_udp.close();
    }

    #[tokio::test]
    async fn connect_host_stream_blocks_loopback_and_private_ssrf() {
        use dodo_core::egress::EgressPolicy;
        use dodo_transport::{ConnectError, ConnectHost, Limits, StreamKind};
        use std::time::Duration;
        use tokio::time::timeout;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let spec = dodo_core::TlsSpec::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, server) = tokio::join!(
            dodo_transport::dial_h2(
                addr,
                "localhost",
                dodo_transport::client_tls(&spec).unwrap(),
                Limits::default()
            ),
            async {
                dodo_transport::accept_h2(
                    listener.accept().await.unwrap().0,
                    dodo_transport::server_tls(&spec).unwrap(),
                    Limits::default(),
                )
                .await
            }
        );
        let (client, server) = (client.unwrap(), server.unwrap());
        let runtime = crate::capacity::ServerRuntime::with_egress(
            dodo_core::capacity::ServerCapacity::default()
                .resolve(&dodo_core::capacity::Resources::detect()),
            EgressPolicy::server_public_only(),
        );

        for host in ["127.0.0.1", "localhost", "198.18.0.1", "10.0.0.1"] {
            let target = ConnectHost::new(host, 80).unwrap();
            let rt = runtime.clone();
            let (opened, handled) = timeout(Duration::from_secs(3), async {
                tokio::join!(
                    client.open_stream(StreamKind::ConnectHost(target.clone())),
                    async {
                        let pending = server.accept_pending(StreamKind::Ip).await.unwrap();
                        connect_host_stream(pending, target, rt).await
                    }
                )
            })
            .await
            .unwrap();
            handled.unwrap();
            let err = opened.unwrap_err();
            let ce = err
                .downcast_ref::<ConnectError>()
                .expect("ConnectError on SSRF host");
            assert_eq!(ce.status, 502, "host={host}");
            assert_eq!(ce.reason.as_deref(), Some("destination"), "host={host}");
        }
    }
}
