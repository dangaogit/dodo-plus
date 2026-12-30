//! Bidirectional pump: utun L3 ↔ tunnel `FRAME_TYPE_IP` frames + DIRECT egress.
//!
//! Both directions (plus DIRECT replies) run as sibling futures under one
//! `select!`. Aborting the outer task drops all of them so the utun FD closes.

use crate::control_server::PlatformTunFd as OwnedFd;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

#[cfg(all(test, unix))]
use anyhow::Context;
#[cfg(all(test, unix))]
use dodo_core::ipv4_udp::parse_udp_v4;
#[cfg(all(test, unix))]
use dodo_core::ipv4_udp::{UdpV4Packet, build_udp_v4};
use dodo_core::tunnel_frame::FRAME_TYPE_IP;
use dodo_core::{TcpEgress, TcpRelay};
#[cfg(all(test, unix))]
use tokio::net::UdpSocket;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::delivery::{self, DeliveryHandle, L3Action};
use crate::direct_bind;
use crate::direct_udp::{DirectUdp, SWEEP_INTERVAL};
use crate::flow_mux::{self, FlowMux};
use crate::health::HealthCounters;
#[cfg(all(test, unix))]
use crate::packet_queue::PacketSender;
use crate::packet_queue::{self, Packet};
use crate::session_slot::{DatagramFlow, FakeUdpMap, is_fake_ip};
use crate::tun_io::{TunBatch, TunDevice};
use crate::tunnel::{self, TunnelStreams};

#[cfg(all(test, unix))]
const MAIN_Q: usize = 256;

fn direct_socket_budget(limit: u32) -> Arc<Semaphore> {
    // The first resolved process allowance is fixed until restart. Reconnects
    // must share it: an aborted old pump can still be releasing bound sockets.
    #[cfg(not(test))]
    static SOCKETS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    #[cfg(not(test))]
    let sockets = &SOCKETS;
    // Independent simulated clients must not inherit another test's FD budget.
    #[cfg(test)]
    let sockets = OnceLock::new();
    sockets
        .get_or_init(|| Arc::new(Semaphore::new(limit as usize)))
        .clone()
}

fn direct_relays(
    protector: Option<Arc<dyn dodo_core::SocketProtector>>,
    ifindex: Option<u32>,
    replies: mpsc::Sender<Vec<u8>>,
    budget: Arc<Semaphore>,
) -> (Option<TcpRelay>, Option<DirectUdp>) {
    if let Some(p) = protector {
        return (
            Some(
                TcpRelay::with_egress(replies.clone(), TcpEgress::Protected(p.clone()))
                    .with_shared_socket_budget(budget.clone()),
            ),
            Some(DirectUdp::protected(p, replies).with_shared_socket_budget(budget)),
        );
    }
    let tcp = ifindex.map(|i| {
        TcpRelay::with_egress(replies.clone(), TcpEgress::Bound { ifindex: i })
            .with_shared_socket_budget(budget.clone())
    });
    let udp = ifindex.map(|i| DirectUdp::new(i, replies).with_shared_socket_budget(budget));
    (tcp, udp)
}

/// Byte counters shared with `get_status` (up = tun→quic, down = quic→tun).
#[derive(Clone, Default)]
pub struct TrafficCounters {
    pub up: Arc<AtomicU64>,
    pub down: Arc<AtomicU64>,
}

impl TrafficCounters {
    pub fn snapshot(&self) -> (u64, u64) {
        (
            self.up.load(Ordering::Relaxed),
            self.down.load(Ordering::Relaxed),
        )
    }
}

#[derive(Clone)]
pub struct PumpOpts {
    pub tun_framing: crate::tun_io::TunFraming,
    pub socket_protector: Option<Arc<dyn dodo_core::SocketProtector>>,
    pub virtual_dns: Option<crate::control_server::VirtualDns>,
    pub traffic: TrafficCounters,
    pub health: HealthCounters,
    pub delivery: DeliveryHandle,
    pub ifindex: Option<u32>,
    /// Live QUIC connection for per-flow TUNNEL TCP streams (P1-1).
    pub quic: Option<dodo_transport::Connection>,
    pub tcp_connect: bool,
    pub connect_host: bool,
    pub fake_zone: Option<Arc<dodo_dns_stub::Zone>>,
    pub fake_udp: Option<Arc<FakeUdpMap>>,
    pub sni_peek: bool,
}

/// Control handle for replacing transport while preserving the TUN and DIRECT relays.
#[derive(Clone)]
pub struct PumpSession {
    pub slot: crate::session_slot::SessionSlot,
    pub stopped: tokio::sync::watch::Receiver<bool>,
    pub(crate) tun: Arc<TunDevice>,
    replies: mpsc::Sender<Vec<u8>>,
    tunnel_tcp: Arc<TcpRelay>,
    pending_tcp: Arc<TcpRelay>,
    sni_peek: Arc<std::sync::atomic::AtomicBool>,
}

impl PumpSession {
    pub fn install(&self, streams: TunnelStreams, opts: &PumpOpts) {
        use crate::session_slot::ActiveSession;
        *opts.health.pending_relay.lock().unwrap() = Arc::downgrade(&self.pending_tcp);
        self.sni_peek
            .store(opts.tcp_connect && opts.sni_peek, Ordering::Relaxed);
        self.pending_tcp
            .set_flow_limit(if opts.tcp_connect && opts.sni_peek {
                opts.health.limits.proxy_flows as usize
            } else {
                0
            });

        *opts.health.connect_relay.lock().unwrap() = if opts.tcp_connect {
            Arc::downgrade(&self.tunnel_tcp)
        } else {
            Default::default()
        };
        self.tunnel_tcp.set_flow_limit(if opts.tcp_connect {
            opts.health.limits.proxy_flows as usize
        } else {
            0
        });
        let (main_tx, main_rx) = packet_queue::channel_with_dropped(
            opts.health.limits.main_queue_packets as usize,
            opts.health.main_budget.clone(),
            "main",
            opts.health.main_packet_drops.clone(),
            Some(opts.health.main_queued.clone()),
        );
        let shared_udp = streams.capsules
            && opts.tcp_connect
            && matches!(&opts.quic, Some(dodo_transport::Connection::Pool(pool)) if pool.shared_udp());
        let (data_tx, data_io) = if let Some(dodo_transport::Connection::Pool(pool)) = &opts.quic {
            let depth = opts.health.limits.main_queue_packets as usize;
            let members = pool.members().len();
            // CONNECT starts its round robin at slot zero. Keep ordinary UDP
            // off that TCP connection when enough other capsule lanes exist.
            // All members remain available for TCP flows.
            let first_slot = usize::from(streams.capsules && opts.tcp_connect && members >= 4);
            let slots = if shared_udp {
                let eligible_lanes = members - first_slot;
                info!(eligible_lanes, "H2 shared UDP enabled");
                eligible_lanes
            } else if streams.capsules {
                (members - first_slot).min(depth)
            } else {
                1
            };
            // Reserve a few slots for every shard and let whichever shard is
            // busy draw the rest from the session's existing packet budget.
            let reserved = (depth / slots).min(8);
            let overflow = depth - slots * reserved;
            let shared = (slots > 1 && !shared_udp).then(|| Arc::new(Semaphore::new(overflow)));
            let queue_count = if shared_udp { 1 } else { slots };
            let (senders, receivers): (Vec<_>, Vec<_>) = (0..queue_count)
                .map(|_| {
                    let (tx, rx) = packet_queue::channel_with_dropped(
                        if shared.is_some() {
                            reserved + overflow
                        } else {
                            depth
                        },
                        opts.health.proxy_budget.clone(),
                        "data-udp",
                        opts.health.proxy_packet_drops.clone(),
                        None,
                    );
                    let tx = match &shared {
                        _ if shared_udp => tx.with_packet_slots(depth, None),
                        Some(shared) => tx.with_packet_slots(reserved, Some(shared.clone())),
                        None => tx,
                    };
                    (tx, rx)
                })
                .unzip();
            (senders, Some((pool.clone(), first_slot, slots, receivers)))
        } else {
            (Vec::new(), None)
        };
        let flows = opts
            .quic
            .as_ref()
            .filter(|_| !opts.tcp_connect && flow_mux::per_flow_enabled())
            .map(|conn| {
                Arc::new(FlowMux::with_health(
                    conn.clone(),
                    self.tun.clone(),
                    opts.traffic.down.clone(),
                    opts.traffic.up.clone(),
                    self.replies.clone(),
                    opts.health.clone(),
                ))
            });
        let capsules = streams.capsules;
        let udp_datagram = capsules && opts.quic.as_ref().is_some_and(|c| c.protocol() == "h3");
        let tun = self.tun.clone();
        let traffic = opts.traffic.clone();
        let conn = opts.quic.clone();
        let gc = flows.clone();
        let datagram_health = opts.health.clone();
        let fake_udp = opts.fake_udp.clone().filter(|_| opts.connect_host);
        let replies_map = fake_udp.clone();
        let worker = tokio::spawn(async move {
            let TunnelStreams {
                send,
                recv,
                recv_buf,
                capsules: _,
            } = streams;
            let fake_udp = replies_map;
            let data_fake_udp = fake_udp.clone();
            let data = async {
                if let Some((pool, first_slot, slots, receivers)) = data_io {
                    let mut workers = tokio::task::JoinSet::new();
                    if shared_udp {
                        let mut rx = receivers.into_iter().next().expect("UDP queue");
                        // The first packet starts all configured lanes. It stays
                        // in the common queue until a lane is ready to send.
                        let first = rx.recv().await;
                        if first.is_none() {
                            return Ok(());
                        }
                        let queue = Arc::new(tokio::sync::Mutex::new(SharedUdpQueue { first, rx }));
                        for slot in first_slot..first_slot + slots {
                            workers.spawn(shared_udp_lane(
                                pool.clone(),
                                slot,
                                tun.clone(),
                                queue.clone(),
                                traffic.clone(),
                                data_fake_udp.clone(),
                            ));
                        }
                    } else {
                        for (slot, rx) in receivers.into_iter().enumerate() {
                            workers.spawn(data_packet_loop(
                                pool.clone(),
                                capsules.then_some(first_slot + slot),
                                tun.clone(),
                                rx,
                                traffic.clone(),
                                capsules,
                                data_fake_udp.clone(),
                            ));
                        }
                    }
                    while let Some(result) = workers.join_next().await {
                        result?;
                    }
                    Ok(())
                } else {
                    std::future::pending().await
                }
            };
            let sweep = async {
                if let Some(mux) = gc {
                    mux.sweep_loop().await
                } else {
                    std::future::pending::<()>().await
                }
            };
            let dgram_fake_udp = fake_udp.clone();
            let result = tokio::select! {
                r = main_send_loop_framed(send, main_rx, traffic.up.clone(), capsules, !udp_datagram) => r,
                r = quic_to_tun_framed(tun.clone(), recv, recv_buf, traffic.down.clone(), capsules, fake_udp) => r,
                r = async {
                    if udp_datagram {
                        let conn = conn.as_ref().expect("datagram connection");
                        loop {
                            let packet = conn.recv_datagram().await?;
                            if !matches!(packet.get(9), Some(1 | 17)) { continue; }
                            let packet = translate_inbound(packet, dgram_fake_udp.as_deref());
                            tun.write_l3(&packet).await?;
                            datagram_health.udp_datagram_rx.fetch_add(1, Ordering::Relaxed);
                            traffic.down.fetch_add(packet.len() as u64, Ordering::Relaxed);
                        }
                    } else { std::future::pending::<anyhow::Result<()>>().await }
                } => r,
                r = data => r,
                _ = sweep => Ok(()),
            };
            if let Err(e) = result {
                warn!(error = %e, "transport packet worker stopped");
            }
            if let Some(conn) = conn {
                conn.close(0u32.into(), b"packet worker stopped");
            }
        });
        self.slot.install(
            ActiveSession::new(main_tx, flows, None, Some(worker), opts.quic.clone())
                .with_data_senders(data_tx)
                .with_shared_udp(shared_udp)
                .with_tcp_connect(opts.tcp_connect)
                .with_connect_host(opts.connect_host)
                .with_fake_zone(opts.fake_zone.clone())
                .with_fake_udp(fake_udp)
                .with_udp_datagram(udp_datagram)
                .with_traffic(opts.traffic.clone()),
        );
    }
}

/// Compatibility entry point for isolated tests and non-rebinding callers.
pub fn spawn(tun_fd: OwnedFd, streams: TunnelStreams, opts: PumpOpts) -> JoinHandle<()> {
    match spawn_capture(tun_fd, streams, opts) {
        Ok((task, _)) => task,
        Err(e) => tokio::spawn(async move {
            warn!(error = %e, "TUN pump setup failed");
        }),
    }
}

pub fn spawn_capture(
    tun_fd: OwnedFd,
    streams: TunnelStreams,
    opts: PumpOpts,
) -> anyhow::Result<(JoinHandle<()>, PumpSession)> {
    let tun = Arc::new(TunDevice::new_with_framing(tun_fd, opts.tun_framing)?);
    Ok(start_capture(tun, Some(streams), opts))
}
pub(crate) fn start_capture(
    tun: Arc<TunDevice>,
    streams: Option<TunnelStreams>,
    opts: PumpOpts,
) -> (JoinHandle<()>, PumpSession) {
    let (direct_tx, direct_rx) =
        mpsc::channel(opts.health.limits.direct_reply_queue_packets.max(1) as usize);
    let ifindex = if opts.socket_protector.is_some() {
        None
    } else {
        opts.ifindex
            .or_else(|| direct_bind::physical_ifindex().ok())
    };
    let (tcp, udp) = direct_relays(
        opts.socket_protector.clone(),
        ifindex,
        direct_tx.clone(),
        direct_socket_budget(opts.health.limits.direct_sockets),
    );
    let tcp = tcp.map(|r| r.with_path_counters(opts.health.tcp.clone()));
    let udp = udp.map(|r| r.with_counters(opts.health.direct_udp.clone()));
    let (stopped_tx, stopped) = tokio::sync::watch::channel(false);
    let slot = crate::session_slot::SessionSlot::default();
    let local = (*opts.health.limits)
        .clone()
        .for_tcp_connect(&dodo_core::capacity::Resources::detect());
    let shared_tcp_budget = Arc::new(Semaphore::new(local.local_flow_cap as usize));
    let tunnel_tcp = Arc::new(
        TcpRelay::with_egress_and_limit(
            direct_tx.clone(),
            TcpEgress::Tunnel(Arc::new(slot.clone())),
            dodo_core::capacity::MAX_PROXY_FLOWS as usize,
        )
        .with_path_counters(opts.health.tcp.clone())
        .with_flow_budget(shared_tcp_budget.clone()),
    );
    let pending_tcp = Arc::new(
        TcpRelay::with_egress_and_limit(
            direct_tx.clone(),
            TcpEgress::Deferred(Arc::new(delivery::SniRoute {
                protector: opts.socket_protector.clone(),
                delivery: opts.delivery.clone(),
                tunnel: slot.clone(),
                ifindex,
            })),
            dodo_core::capacity::MAX_PROXY_FLOWS as usize,
        )
        .with_path_counters(opts.health.tcp.clone())
        .with_flow_budget(shared_tcp_budget),
    );
    let sni_peek = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let session = PumpSession {
        stopped,
        slot,
        tunnel_tcp: tunnel_tcp.clone(),
        pending_tcp: pending_tcp.clone(),
        sni_peek: sni_peek.clone(),
        tun: tun.clone(),
        replies: direct_tx.clone(),
    };
    if let Some(streams) = streams {
        session.install(streams, &opts);
    }
    let slot = session.slot.clone();
    // Create outside the async block, so abort before first poll also clears workers.
    let guard = crate::session_slot::StopOnDrop(slot.clone(), stopped_tx);
    let watch_slot = slot.clone();
    let task = tokio::spawn(async move {
        let _guard = guard;
        let result = tokio::select! {
            r = tun_dispatch_slot(tun.clone(), slot, opts.delivery, tcp, udp, direct_tx, opts.health, Some(tunnel_tcp), Some((pending_tcp, sni_peek)),opts.virtual_dns) => r,
            r = write_direct_replies(tun, direct_rx) => r,
        };
        if let Err(e) = result {
            warn!(error = %e, "TUN pump exited");
        } else {
            info!("TUN pump stopped");
        }
        if let Some(conn) = watch_slot.snapshot().and_then(|s| s.conn.clone()) {
            conn.close(0u32.into(), b"TUN pump stopped");
        }
    });
    (task, session)
}

#[cfg(all(test, unix))]
#[allow(clippy::too_many_arguments)]
async fn tun_to_delivery(
    tun: Arc<TunDevice>,
    send: dodo_transport::SendStream,
    bytes_up: Arc<AtomicU64>,
    delivery: DeliveryHandle,
    tcp: Option<TcpRelay>,
    udp: Option<DirectUdp>,
    direct_tx: mpsc::Sender<Vec<u8>>,
    flows: Option<Arc<FlowMux>>,
    health: HealthCounters,
    data_tx: Option<packet_queue::PacketSender>,
) -> anyhow::Result<()> {
    let (main_tx, main_rx) = packet_queue::channel_with_dropped(
        health.limits.main_queue_packets as usize,
        health.main_budget.clone(),
        "main",
        health.main_packet_drops.clone(),
        Some(health.main_queued.clone()),
    );
    // Keep ownership under the pump's select: aborting the pump drops the writer
    // and reader together, including a partially written frame and queued packets.
    tokio::select! {
        r = main_send_loop(send, main_rx, bytes_up.clone()) => r.context("main stream send"),
        r = tun_dispatch_loop(tun, main_tx, delivery, tcp, udp, direct_tx, flows, health, data_tx) => r.context("TUN dispatch"),
    }
}

struct SharedUdpQueue {
    first: Option<Packet>,
    rx: mpsc::Receiver<Packet>,
}

async fn shared_udp_lane(
    pool: Arc<dodo_transport::ConnectionPool>,
    slot: usize,
    tun: Arc<TunDevice>,
    queue: Arc<tokio::sync::Mutex<SharedUdpQueue>>,
    traffic: TrafficCounters,
    fake_udp: Option<Arc<FakeUdpMap>>,
) {
    const INITIAL_RETRY: std::time::Duration = std::time::Duration::from_millis(250);
    const MAX_RETRY: std::time::Duration = std::time::Duration::from_secs(4);
    let mut retry = INITIAL_RETRY;
    loop {
        let Some(member) = pool.member(slot) else {
            return;
        };
        let opened = tokio::select! {
            _ = member.retired() => continue,
            r = member.open_stream(dodo_transport::StreamKind::UdpLane) => r.ok(),
            _ = member.closed() => None,
        };
        if let Some((mut send, recv)) = opened {
            retry = INITIAL_RETRY;
            let upload = async {
                loop {
                    let packet = {
                        let mut queue = queue.lock().await;
                        match queue.first.take() {
                            Some(first) => Some(first),
                            None => queue.rx.recv().await,
                        }
                    };
                    let Some(mut packet) = packet else {
                        return Ok::<_, anyhow::Error>(());
                    };
                    let len = packet.bytes.len();
                    send.write_ip_packet(std::mem::take(&mut packet.bytes), true, true)
                        .await?;
                    traffic.up.fetch_add(len as u64, Ordering::Relaxed);
                }
            };
            tokio::select! {
                // Shared NAT belongs to the group. Reopen this persistent
                // lane on the new member so the old HTTP/2 driver can drain.
                _ = member.retired() => continue,
                _ = member.closed() => {},
                r = upload => { if r.is_ok() { return; } },
                _ = quic_to_tun_framed(tun.clone(), recv, bytes::BytesMut::new(), traffic.down.clone(), true, fake_udp.clone()) => {},
            }
            tokio::time::sleep(INITIAL_RETRY).await;
        } else {
            tokio::time::sleep(retry).await;
            retry = (retry * 2).min(MAX_RETRY);
        }
    }
}

// A failed ordinary-packet stream does not tear down unrelated TCP flows.
// Reopen for new datagrams after a member repair; never replay the failed packet.
async fn data_packet_loop(
    pool: Arc<dodo_transport::ConnectionPool>,
    slot: Option<usize>,
    tun: Arc<TunDevice>,
    mut rx: mpsc::Receiver<Packet>,
    traffic: TrafficCounters,
    capsules: bool,
    fake_udp: Option<Arc<FakeUdpMap>>,
) {
    // An idle shard needs no stream or server-side NAT. Reopen on the same
    // slot so failure or repair on one member leaves the other NATs intact.
    let mut pending = rx.recv().await;
    while pending.is_some() {
        let (member, mut send, recv) = loop {
            let member = match slot {
                Some(slot) => {
                    let Some(member) = pool.member(slot) else {
                        return;
                    };
                    member
                }
                // Legacy framing has a single packet stream. Let the pool
                // choose another healthy member when that stream fails.
                None => dodo_transport::Connection::Pool(pool.clone()),
            };
            let opened = tokio::select! {
                r = member.open_packet_stream(capsules) => r.ok(),
                _ = member.closed() => None,
            };
            if let Some((send, recv)) = opened {
                break (member, send, recv);
            }
            // Hold the first packet and its budget until we can attempt its
            // write. Session cancellation drops it along with the worker.
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        };
        let upload = async {
            while pending.is_some() {
                let bytes_sent = if capsules {
                    let mut batch = dodo_transport::H2PacketBatch::default();
                    let mut admitted = [const { None }; dodo_transport::H2_PACKET_BATCH_LIMIT];
                    let mut bytes = 0;
                    for permit in &mut admitted {
                        let Some(packet) = pending.as_ref() else {
                            break;
                        };
                        let datagram =
                            dodo_core::view_udp_v4(&packet.bytes).is_ok_and(|p| p.dst_port != 53);
                        if !batch.try_push(&packet.bytes, datagram)? {
                            break;
                        }
                        bytes += packet.bytes.len();
                        *permit = pending.take();
                        pending = rx.try_recv().ok();
                    }
                    batch.write(&mut send).await?;
                    bytes
                } else {
                    let mut packet = pending.take().expect("pending packet");
                    let len = packet.bytes.len();
                    tunnel::send_ip_bytes_framed(
                        &mut send,
                        std::mem::take(&mut packet.bytes),
                        false,
                        true,
                    )
                    .await?;
                    len
                };
                traffic.up.fetch_add(bytes_sent as u64, Ordering::Relaxed);
                if pending.is_none() {
                    pending = rx.recv().await;
                }
            }
            Ok::<_, anyhow::Error>(())
        };
        tokio::select! {
            _ = member.closed() => {},
            r = upload => { if r.is_ok() { return; } },
            _ = quic_to_tun_framed(tun.clone(), recv, bytes::BytesMut::new(), traffic.down.clone(), capsules, fake_udp.clone()) => {},
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        if pending.is_none() {
            pending = rx.recv().await;
        }
    }
}

#[cfg(all(test, unix))]
async fn main_send_loop(
    send: dodo_transport::SendStream,
    rx: mpsc::Receiver<Packet>,
    bytes_up: Arc<AtomicU64>,
) -> anyhow::Result<()> {
    main_send_loop_framed(send, rx, bytes_up, false, false).await
}

async fn main_send_loop_framed(
    mut send: dodo_transport::SendStream,
    mut rx: mpsc::Receiver<Packet>,
    bytes_up: Arc<AtomicU64>,
    capsules: bool,
    udp_capsules: bool,
) -> anyhow::Result<()> {
    while let Some(mut packet) = rx.recv().await {
        let len = packet.bytes.len();
        tunnel::send_ip_bytes_framed(
            &mut send,
            std::mem::take(&mut packet.bytes),
            capsules,
            udp_capsules,
        )
        .await?;
        bytes_up.fetch_add(len as u64, Ordering::Relaxed);
    }
    Ok(())
}

struct PumpFlowOwners<'a> {
    mux: Option<&'a FlowMux>,
    relay: Option<&'a TcpRelay>,
    tunnel_relay: Option<&'a TcpRelay>,
    tun_src: Ipv4Addr,
}

impl delivery::FlowOwners for PumpFlowOwners<'_> {
    fn owner(&self, key: &dodo_core::tcp_relay::FlowKey) -> Option<dodo_core::classify::Delivery> {
        // PROXY ingress is SNATed after classification; DIRECT retains the
        // original source endpoint. Query each owner in its own key space.
        let proxy_key = flow_mux::TcpFlowKey {
            src: self.tun_src,
            sport: key.sport,
            dst: key.dst,
            dport: key.dport,
        };
        if self.tunnel_relay.is_some_and(|relay| relay.contains(key))
            || self.mux.is_some_and(|mux| mux.contains(&proxy_key))
        {
            Some(dodo_core::classify::Delivery::Tunnel)
        } else if self.relay.is_some_and(|relay| relay.contains(key)) {
            Some(dodo_core::classify::Delivery::Direct)
        } else {
            None
        }
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::too_many_arguments)]
async fn tun_dispatch_loop(
    tun: Arc<TunDevice>,
    main_tx: PacketSender,
    delivery: DeliveryHandle,
    tcp: Option<TcpRelay>,
    udp: Option<DirectUdp>,
    direct_tx: mpsc::Sender<Vec<u8>>,
    flows: Option<Arc<FlowMux>>,
    health: HealthCounters,
    data_tx: Option<packet_queue::PacketSender>,
) -> anyhow::Result<()> {
    let slot = crate::session_slot::SessionSlot::default();
    slot.install(crate::session_slot::ActiveSession::new(
        main_tx, flows, data_tx, None, None,
    ));
    tun_dispatch_slot(
        tun, slot, delivery, tcp, udp, direct_tx, health, None, None, None,
    )
    .await
}

async fn tun_dispatch_slot(
    tun: Arc<TunDevice>,
    slot: crate::session_slot::SessionSlot,
    delivery: DeliveryHandle,
    tcp: Option<TcpRelay>,
    mut udp: Option<DirectUdp>,
    direct_tx: mpsc::Sender<Vec<u8>>,
    health: HealthCounters,
    tunnel_tcp: Option<Arc<TcpRelay>>,
    pending: Option<(Arc<TcpRelay>, Arc<std::sync::atomic::AtomicBool>)>,
    virtual_dns: Option<crate::control_server::VirtualDns>,
) -> anyhow::Result<()> {
    let mut gc = tokio::time::interval(SWEEP_INTERVAL);
    gc.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut fragments = dodo_core::ipv4_frag::Reassembler::new();
    let mut fragment_gc = tokio::time::interval(std::time::Duration::from_secs(1));
    fragment_gc.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let record_fragments = |stats: dodo_core::ipv4_frag::Stats| {
        health
            .frag_reassembled
            .store(stats.reassembled, Ordering::Relaxed);
        health.frag_dropped.store(stats.dropped, Ordering::Relaxed);
        health.frag_timeout.store(stats.timeout, Ordering::Relaxed);
    };
    let mut udp_drops = 0u64;
    let mut ipv6_replies = dodo_core::ipv6::RejectLimiter::new(std::time::Instant::now());
    let mut batch = TunBatch::default();
    let virtual_peer = virtual_dns.as_ref().map(|handler| handler.peer);
    let mut dns = virtual_dns.map(|handler| handler.interceptor(direct_tx.clone()));
    let tun_src: Ipv4Addr = std::env::var("DODO_TUN_LOCAL")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| Ipv4Addr::new(10, 8, 0, 2));
    let tun_src = dns.as_ref().map_or(tun_src, |d| d.local_ip());
    loop {
        health.reader.mark(1);
        let count = tokio::select! {
            result = tun.read_batch(&mut batch) => result?,
            _ = fragment_gc.tick() => {
                fragments.expire(std::time::Instant::now());
                record_fragments(fragments.stats());
                continue;
            }
            _ = gc.tick() => {
                if let Some(relay) = udp.as_mut() { relay.sweep(); }
                continue;
            }
        };
        health.tun_read_batches.fetch_add(1, Ordering::Relaxed);
        health
            .tun_readiness_waits
            .store(batch.readiness_waits(), Ordering::Relaxed);
        for index in 0..count {
            let packet = batch.packet_mut(index);
            health.reader.packets.fetch_add(1, Ordering::Relaxed);
            health.reader.mark(2);
            let mut assembled;
            let packet = if dodo_core::ipv4_frag::ipv4_frag(packet).is_some() {
                let result = fragments.push(packet, std::time::Instant::now());
                record_fragments(fragments.stats());
                let Some(bytes) = result else {
                    continue;
                };
                assembled = bytes.try_into_mut().expect("unique reassembled packet");
                assembled.as_mut()
            } else {
                packet
            };
            if let Some(peer) = virtual_peer {
                health.reader.ingress.observe(packet, peer);
            }
            if dns.as_mut().is_some_and(|d| d.intercept(packet)) {
                continue;
            }
            let n = packet.len();
            let session = slot.snapshot();
            let synthetic = dodo_core::classify::ipv4_l3_dest(packet).is_some_and(is_fake_ip);
            // Snapshot the DNS generation before routing so an invalidation
            // between classification and queue admission cannot revive a packet.
            let generation = if synthetic {
                session
                    .as_ref()
                    .and_then(|s| s.fake_udp.as_ref())
                    .map_or(0, |m| m.generation())
            } else {
                0
            };
            if !synthetic && let Some((relay, _)) = &pending {
                if let Ok(p) = dodo_core::view_tcp_v4(packet) {
                    if relay.contains(&dodo_core::tcp_relay::FlowKey {
                        src: p.src,
                        sport: p.src_port,
                        dst: p.dst,
                        dport: p.dst_port,
                    }) {
                        relay.try_handle_with_reset(packet, delivery::rst_tcp)?;
                        continue;
                    }
                }
            }
            let action = if !synthetic
                && pending
                    .as_ref()
                    .is_some_and(|(_, enabled)| enabled.load(Ordering::Relaxed))
                && delivery.should_peek_sni(packet)
            {
                L3Action::TcpPending
            } else {
                delivery::l3_action_with_owners(
                    &delivery,
                    packet,
                    Some(&PumpFlowOwners {
                        mux: session.as_ref().and_then(|s| s.mux.as_deref()),
                        relay: tcp.as_ref(),
                        tunnel_relay: tunnel_tcp.as_deref(),
                        tun_src,
                    }),
                )
            };
            // OS DNS caches may outlive a mode switch, reconnect or downgrade.
            // Synthetic addresses never enter DIRECT, SNI probing or legacy IP forwarding.
            if synthetic
                && (!matches!(action, L3Action::Tunnel)
                    || !session
                        .as_ref()
                        .is_some_and(|s| s.connect_host && s.tcp_connect && s.fake_zone.is_some()))
            {
                if let Some(rst) = delivery::rst_tcp(packet) {
                    let _ = direct_tx.try_send(rst);
                }
                continue;
            }
            match action {
                L3Action::TcpPending => {
                    if let Some((relay, _)) = &pending {
                        relay.try_handle_with_reset(packet, delivery::rst_tcp)?;
                    }
                }
                L3Action::RejectV6 => {
                    if let Some(reply) = ipv6_replies.reply(packet, std::time::Instant::now()) {
                        let _ = direct_tx.try_send(reply);
                    }
                }
                L3Action::Ignore | L3Action::Reject => {
                    debug!(bytes = n, "delivery drop");
                }
                L3Action::Tunnel => {
                    let Some(ref session) = session else {
                        if let Some(rst) = delivery::rst_tcp(packet) {
                            let _ = direct_tx.try_send(rst);
                        }
                        continue;
                    };
                    if session.tcp_connect && flow_mux::ipv4_is_tcp(packet) {
                        if let Some(relay) = &tunnel_tcp {
                            if let Err(e) = relay.try_handle_with_reset(packet, delivery::rst_tcp) {
                                warn!(error = %e, "tunnel TCP relay");
                            }
                        }
                        continue;
                    }
                    let mtu = if session.udp_datagram && matches!(packet.get(9), Some(1 | 17)) {
                        session
                            .conn
                            .as_ref()
                            .and_then(|c| c.max_datagram_size())
                            .unwrap_or(dodo_core::tun_mtu() as usize)
                    } else {
                        dodo_core::tun_mtu() as usize
                    };
                    if packet.len() > mtu && packet.get(6).is_some_and(|flags| flags & 0x40 != 0) {
                        if let Some(reply) =
                            ipv6_replies.reply_with(std::time::Instant::now(), || {
                                dodo_core::ipv4_icmp::frag_needed_v4(
                                    packet,
                                    mtu.min(u16::MAX as usize) as u16,
                                )
                            })
                        {
                            let _ = direct_tx.try_send(reply);
                        }
                        continue;
                    }
                    if let Err(e) = dodo_core::snat_ipv4_source(packet, tun_src) {
                        warn!(error = %e, bytes = n, "snat skipped");
                    }
                    if flow_mux::ipv4_is_tcp(packet) {
                        if let Some(ref mux) = session.mux {
                            mux.try_send_tcp(packet);
                        } else if let Some(rst) = flow_mux::reset_for(packet) {
                            let _ = direct_tx.try_send(rst);
                        }
                        continue;
                    }
                    forward_datagram(session, &health, packet, synthetic, generation);
                }
                L3Action::DirectIcmp => {
                    if let Some(reply) = delivery::direct_icmp_reply(packet) {
                        let _ = direct_tx.try_send(reply);
                    }
                }
                L3Action::DirectUdp => {
                    if let (Some(relay), Ok(packet)) =
                        (udp.as_mut(), dodo_core::view_udp_v4(packet))
                    {
                        health.reader.mark(4);
                        if let Err(e) = relay.try_send_view(&packet) {
                            udp_drops = udp_drops.saturating_add(1);
                            if udp_drops.is_power_of_two() {
                                warn!(error = %e, dropped = udp_drops, "DIRECT UDP send dropped");
                            }
                        }
                    }
                }
                L3Action::DirectTcp => {
                    drop(session);
                    if let Some(ref relay) = tcp {
                        health.reader.mark(3);
                        if let Err(e) = relay.try_handle_with_reset(packet, delivery::rst_tcp) {
                            warn!(error = %e, "direct tcp relay");
                            if let Some(rst) = delivery::rst_tcp(packet) {
                                let _ = direct_tx.try_send(rst);
                            }
                        }
                    } else if let Some(rst) = delivery::rst_tcp(packet) {
                        warn!("DIRECT TCP without bound iface; RST");
                        let _ = direct_tx.try_send(rst);
                    }
                }
            }
        }
        if count == crate::tun_io::TUN_BATCH_PACKETS {
            tokio::task::yield_now().await;
        }
    }
}

async fn write_direct_replies(
    tun: Arc<TunDevice>,
    mut rx: mpsc::Receiver<Vec<u8>>,
) -> anyhow::Result<()> {
    let mut batch: Vec<Vec<u8>> = Vec::with_capacity(crate::tun_io::TUN_BATCH_PACKETS);
    loop {
        let Some(first) = rx.recv().await else {
            return Ok(());
        };
        batch.clear();
        batch.push(first);
        while batch.len() < crate::tun_io::TUN_BATCH_PACKETS {
            match rx.try_recv() {
                Ok(pkt) => batch.push(pkt),
                Err(_) => break,
            }
        }
        tun.write_l3_batch(&batch).await?;
    }
}

fn datagram_flow(packet: &[u8], reply: bool) -> Option<DatagramFlow> {
    let protocol = *packet.get(9)?;
    if protocol == 17 {
        let p = dodo_core::view_udp_v4(packet).ok()?;
        let (local, remote, local_port, remote_port) = if reply {
            (p.dst, p.src, p.dst_port, p.src_port)
        } else {
            (p.src, p.dst, p.src_port, p.dst_port)
        };
        return Some(DatagramFlow {
            local,
            remote,
            local_port,
            remote_port,
            protocol,
        });
    }
    if protocol != 1 {
        return None;
    }
    let p = dodo_core::ipv4_icmp::parse_icmp_echo_v4(packet).ok()?;
    if p.icmp_type != if reply { 0 } else { 8 } {
        return None;
    }
    let (local, remote) = if reply {
        (p.dst, p.src)
    } else {
        (p.src, p.dst)
    };
    Some(DatagramFlow {
        local,
        remote,
        local_port: p.identifier,
        remote_port: 0,
        protocol,
    })
}

// RFC 1624, applied to the changed IP address and (only on collision)
// the local UDP port or ICMP echo identifier. Never enable a disabled UDP checksum.
fn update_checksum(checksum: u16, old: u16, new: u16) -> u16 {
    let mut sum = u32::from(!checksum) + u32::from(!old) + u32::from(new);
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn rewrite_datagram(packet: &mut [u8], flow: DatagramFlow, reply: bool) {
    // datagram_flow has already validated the IP and transport header lengths.
    let ihl = usize::from(packet[0] & 0xf) * 4;
    let udp = flow.protocol == 17;
    let address = if reply { 12 } else { 16 };
    let port = ihl
        + if !udp {
            4
        } else if reply {
            2
        } else {
            0
        };
    let checksum = ihl + if udp { 6 } else { 2 };
    let read = |at: usize| u16::from_be_bytes([packet[at], packet[at + 1]]);
    let mut ip_sum = read(10);
    let mut sum = read(checksum);
    let enabled = !udp || sum != 0;
    let old_port = read(port);
    let old_addr = [read(address), read(address + 2)];
    let octets = flow.remote.octets();
    for (old, bytes) in old_addr.into_iter().zip(octets.chunks_exact(2)) {
        let new = u16::from_be_bytes([bytes[0], bytes[1]]);
        ip_sum = update_checksum(ip_sum, old, new);
        if udp {
            sum = update_checksum(sum, old, new);
        }
    }
    packet[address..address + 4].copy_from_slice(&octets);
    packet[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    packet[port..port + 2].copy_from_slice(&flow.local_port.to_be_bytes());
    if enabled {
        sum = update_checksum(sum, old_port, flow.local_port);
        if udp && sum == 0 {
            sum = 0xffff;
        }
        packet[checksum..checksum + 2].copy_from_slice(&sum.to_be_bytes());
    }
}

fn translate_outbound(packet: &mut [u8], synthetic: bool, map: Option<&FakeUdpMap>) -> bool {
    let Some(map) = map else {
        return !synthetic;
    };
    let Some(flow) = datagram_flow(packet, false) else {
        return !synthetic;
    };
    let Some(wire) = map.outbound(flow) else {
        return false;
    };
    if wire != flow {
        rewrite_datagram(packet, wire, false);
    }
    true
}

fn forward_datagram(
    session: &Arc<crate::session_slot::ActiveSession>,
    health: &HealthCounters,
    packet: &mut [u8],
    synthetic: bool,
    generation: u64,
) {
    if translate_outbound(packet, synthetic, session.fake_udp.as_deref()) {
        send_tunnel_packet(session, health, packet);
    } else if synthetic {
        let accepted = session.fake_udp.as_ref().is_some_and(|map| {
            datagram_flow(packet, false)
                .is_some_and(|flow| map.defer(session, health, flow, packet, generation))
        });
        if !accepted {
            health.fake_udp_drops.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub(crate) fn send_resolved(
    session: &crate::session_slot::ActiveSession,
    health: &HealthCounters,
    packet: &mut [u8],
    wire: DatagramFlow,
) -> bool {
    rewrite_datagram(packet, wire, false);
    send_tunnel_packet(session, health, packet)
}

fn send_tunnel_packet(
    session: &crate::session_slot::ActiveSession,
    health: &HealthCounters,
    packet: &[u8],
) -> bool {
    if session.udp_datagram && matches!(packet.get(9), Some(1 | 17)) {
        let conn = session.conn.as_ref().expect("datagram connection");
        match conn.send_ip_datagram(packet) {
            Ok(()) => {
                health.udp_datagram_tx.fetch_add(1, Ordering::Relaxed);
                session
                    .traffic
                    .up
                    .fetch_add(packet.len() as u64, Ordering::Relaxed);
                return true;
            }
            Err(dodo_transport::DatagramError::Blocked) => {
                health.udp_datagram_drops.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            Err(dodo_transport::DatagramError::TooLarge) => {
                health
                    .udp_datagram_too_large
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(dodo_transport::DatagramError::Disabled) => {}
        }
    }
    session.packet_sender(packet).try_send(packet) == packet_queue::SendOutcome::Queued
}

fn translate_inbound(packet: bytes::Bytes, map: Option<&FakeUdpMap>) -> bytes::Bytes {
    if let Some(map) = map
        && let Some(wire) = datagram_flow(&packet, true)
        && let Some(flow) = map.inbound(wire)
        && flow != wire
    {
        // Reuse uniquely owned datagrams. Framed replies can share storage.
        let mut packet = bytes::BytesMut::from(packet);
        rewrite_datagram(&mut packet, flow, true);
        packet.freeze()
    } else {
        packet
    }
}

async fn quic_to_tun_framed(
    tun: Arc<TunDevice>,
    mut recv: dodo_transport::RecvStream,
    mut recv_buf: bytes::BytesMut,
    bytes_down: Arc<AtomicU64>,
    capsules: bool,
    fake_udp: Option<Arc<FakeUdpMap>>,
) -> anyhow::Result<()> {
    loop {
        let (ty, body) = tunnel::read_one_frame_framed(&mut recv, &mut recv_buf, capsules).await?;
        if ty != FRAME_TYPE_IP {
            warn!(frame_type = ty, "tun pump: ignore non-IP frame");
            continue;
        }
        let body = translate_inbound(body, fake_udp.as_deref());
        tun.write_l3(&body).await?;
        bytes_down.fetch_add(body.len() as u64, Ordering::Relaxed);
    }
}

#[cfg(all(test, unix))]
mod proxy_tests {
    use super::*;
    use crate::proxy_test_support::{quic_pair, syn, tun_pair};
    use crate::tun_io::prefix_af_header;
    use dodo_transport::{Connection, Limits, StreamKind};
    use std::time::Duration;

    #[test]
    fn fake_ip_replies_preserve_domain_and_numeric_flows_sharing_a_udp_socket() {
        let map = FakeUdpMap::default();
        let a = "198.18.0.2".parse().unwrap();
        let b = "198.18.0.3".parse().unwrap();
        let real = "203.0.113.55".parse().unwrap();
        let local = "10.8.0.2".parse().unwrap();
        let mut replies = vec![];
        for (ip, port) in [(a, 40001), (b, 40001), (real, 40001), (a, 40002)] {
            let request = UdpV4Packet {
                src: local,
                dst: ip,
                src_port: port,
                dst_port: 443,
                payload: vec![7; 32],
            };
            let mut packet = build_udp_v4(&request).unwrap();
            if is_fake_ip(ip) {
                assert!(!translate_outbound(&mut packet, true, None));
                map.insert(ip, real);
            }
            assert!(translate_outbound(&mut packet, is_fake_ip(ip), Some(&map)));
            let wire = parse_udp_v4(&packet).unwrap();
            assert_eq!(wire.dst, real);
            assert_eq!(packet, build_udp_v4(&wire).unwrap(), "outgoing checksums");
            let reply = UdpV4Packet {
                src: real,
                dst: local,
                src_port: 443,
                dst_port: wire.src_port,
                payload: vec![8; 31],
            };
            replies.push((reply, ip, port));
        }
        for (reply, ip, port) in replies {
            let packet = build_udp_v4(&reply).unwrap();
            let restored = translate_inbound(packet.into(), Some(&map));
            let expected = build_udp_v4(&UdpV4Packet {
                src: ip,
                dst_port: port,
                ..reply
            })
            .unwrap();
            assert_eq!(restored, expected, "source, destination port and checksums");
        }
    }

    #[test]
    fn fake_ip_echo_identifier_collisions_round_trip() {
        use dodo_core::ipv4_icmp::{
            IcmpEchoV4Packet, build_icmp_echo_v4, echo_reply_v4, parse_icmp_echo_v4,
        };
        let map = FakeUdpMap::default();
        let real = Ipv4Addr::new(203, 0, 113, 55);
        let mut replies = Vec::new();
        for fake in [Ipv4Addr::new(198, 18, 0, 2), Ipv4Addr::new(198, 18, 0, 3)] {
            map.insert(fake, real);
            let mut req = build_icmp_echo_v4(&IcmpEchoV4Packet {
                src: Ipv4Addr::new(10, 8, 0, 2),
                dst: fake,
                icmp_type: 8,
                code: 0,
                identifier: 123,
                sequence: 4,
                payload: vec![7; 9],
            })
            .unwrap();
            assert!(translate_outbound(&mut req, true, Some(&map)));
            assert_eq!(parse_icmp_echo_v4(&req).unwrap().dst, real);
            replies.push((fake, echo_reply_v4(&req).unwrap().unwrap()));
        }
        for (fake, reply) in replies {
            let restored = translate_inbound(reply.into(), Some(&map));
            let pkt = parse_icmp_echo_v4(&restored).unwrap();
            assert_eq!((pkt.src, pkt.identifier), (fake, 123));
        }
    }

    #[tokio::test]
    async fn fake_ip_is_not_forwarded_to_a_legacy_tunnel() {
        let (tun, peer) = tun_pair();
        let cfg = dodo_core::Config::example();
        let engine = dodo_core::RuleEngine::from_config(&cfg).unwrap();
        let delivery = DeliveryHandle::from_parts(cfg, engine, None);
        delivery.set_mode(dodo_core::Mode::Global);
        let health = HealthCounters::default();
        let (tx, mut forwarded) = packet_queue::channel(4, health.main_budget.clone(), "test");
        let (direct, _rx) = mpsc::channel(4);
        let pump = tokio::spawn(tun_dispatch_loop(
            tun, tx, delivery, None, None, direct, None, health, None,
        ));
        for dst in ["198.18.0.2", "198.19.0.1", "203.0.113.55"] {
            let packet = build_udp_v4(&UdpV4Packet {
                src: "10.8.0.2".parse().unwrap(),
                dst: dst.parse().unwrap(),
                src_port: 40001,
                dst_port: 443,
                payload: vec![7],
            })
            .unwrap();
            send_tun(&peer, &packet).await;
        }
        let pkt = tokio::time::timeout(Duration::from_secs(2), forwarded.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            parse_udp_v4(&pkt.bytes).unwrap().dst,
            Ipv4Addr::new(203, 0, 113, 55)
        );
        pump.abort();
    }

    async fn h2_pair() -> (Connection, Connection) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let spec = dodo_core::TlsSpec::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        tokio::try_join!(
            dodo_transport::dial_h2(
                listener.local_addr().unwrap(),
                "localhost",
                dodo_transport::client_tls(&spec).unwrap(),
                Limits::default(),
            ),
            async {
                dodo_transport::accept_h2(
                    listener.accept().await.unwrap().0,
                    dodo_transport::server_tls(&spec).unwrap(),
                    Limits::default(),
                )
                .await
            },
        )
        .unwrap()
    }

    #[tokio::test]
    async fn h2_pool_keeps_udp_endpoints_affine_and_away_from_first_connect() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (
                (control, control_server),
                (preferred, preferred_server),
                (a, a_server),
                (b, b_server),
                (c, c_server),
            ) = tokio::join!(h2_pair(), h2_pair(), h2_pair(), h2_pair(), h2_pair());
            let conn = Connection::pooled(control, vec![preferred, a, b, c]).unwrap();
            let (streams, accepted) = tokio::try_join!(
                tunnel::open_tunnel_framed(&conn, true),
                control_server.accept_stream(StreamKind::IpCapsule),
            )
            .unwrap();
            let (control_send, mut control_recv) = accepted;
            let (raw_tun, raw_peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
            raw_peer.set_nonblocking(true).unwrap();
            let peer = tokio::net::UnixDatagram::from_std(raw_peer).unwrap();
            let cfg = dodo_core::Config::example();
            let engine = dodo_core::RuleEngine::from_config(&cfg).unwrap();
            let delivery = DeliveryHandle::from_parts(cfg, engine, None);
            delivery.set_mode(dodo_core::Mode::Global);
            let (pump, _session) = spawn_capture(
                raw_tun.into(),
                streams,
                PumpOpts {
                    tun_framing: Default::default(),
                    socket_protector: None,
                    virtual_dns: None,
                    traffic: Default::default(),
                    health: HealthCounters::default(),
                    delivery,
                    ifindex: None,
                    quic: Some(conn.clone()),
                    tcp_connect: true,
                    connect_host: false,
                    fake_zone: None,
                    fake_udp: None,
                    sni_peek: false,
                },
            )
            .unwrap();
            let connect = StreamKind::Connect("203.0.113.1:443".parse().unwrap());
            let active_tcp = tokio::try_join!(conn.open_stream(connect.clone()), async {
                let request = preferred_server.accept_pending(connect.clone()).await?;
                assert_eq!(request.kind(), connect);
                request.respond(200, None).await
            })
            .unwrap();

            for (src_port, dst, dst_port) in [
                (30000, "203.0.113.1", 5202),
                (30001, "203.0.113.1", 5202),
                (30000, "203.0.113.2", 5202),
                (30000, "203.0.113.1", 5203),
                (30000, "203.0.113.2", 53),
            ] {
                send_tun(
                    &peer,
                    &build_udp_v4(&UdpV4Packet {
                        src: "10.8.0.2".parse().unwrap(),
                        dst: dst.parse().unwrap(),
                        src_port,
                        dst_port,
                        payload: vec![7; 64],
                    })
                    .unwrap(),
                )
                .await;
            }
            let tun_src = std::env::var("DODO_TUN_LOCAL")
                .ok()
                .and_then(|s| s.parse::<Ipv4Addr>().ok())
                .unwrap_or(Ipv4Addr::new(10, 8, 0, 2));
            let servers = [a_server, b_server, c_server];
            let first = (tun_src.to_bits().wrapping_add(30000) % 3) as usize;
            let second = (tun_src.to_bits().wrapping_add(30001) % 3) as usize;
            let ((a_send, mut a_recv), (b_send, mut b_recv)) = tokio::try_join!(
                servers[first].accept_stream(StreamKind::IpCapsule),
                servers[second].accept_stream(StreamKind::IpCapsule),
            )
            .unwrap();
            for (recv, expected) in [
                (
                    &mut a_recv,
                    vec![(30000, 5202), (30000, 5202), (30000, 5203)],
                ),
                (&mut b_recv, vec![(30001, 5202)]),
                (&mut control_recv, vec![(30000, 53)]),
            ] {
                let mut buffer = bytes::BytesMut::new();
                for ports in expected {
                    let (_, packet) = tunnel::read_one_frame_framed(recv, &mut buffer, true)
                        .await
                        .unwrap();
                    let udp = dodo_core::view_udp_v4(&packet).unwrap();
                    assert_eq!((udp.src_port, udp.dst_port), ports);
                }
            }
            assert!(
                tokio::time::timeout(
                    Duration::from_millis(10),
                    preferred_server.accept_pending(StreamKind::IpCapsule),
                )
                .await
                .is_err()
            );
            drop((a_send, b_send, control_send, active_tcp));
            pump.abort();
            let _ = pump.await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn shared_udp_open_stall_leaves_packets_for_other_members() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let ((control, _control_server), (slow, slow_server), (ready, ready_server)) =
                tokio::join!(h2_pair(), h2_pair(), h2_pair());
            let Connection::Pool(pool) = Connection::pooled(control, vec![slow, ready]).unwrap()
            else {
                unreachable!();
            };
            let budget = Arc::new(Semaphore::new(1024));
            let (tx, mut rx) = packet_queue::channel(2, budget.clone(), "test");
            let tx = tx.with_packet_slots(2, None);
            let packets = [30000, 30001].map(|src_port| {
                build_udp_v4(&UdpV4Packet {
                    src: "10.8.0.2".parse().unwrap(),
                    dst: "203.0.113.1".parse().unwrap(),
                    src_port,
                    dst_port: 5202,
                    payload: vec![7; 64],
                })
                .unwrap()
            });
            for packet in &packets {
                assert_eq!(tx.try_send(packet), packet_queue::SendOutcome::Queued);
            }
            let first = rx.recv().await;
            let queue = Arc::new(tokio::sync::Mutex::new(SharedUdpQueue { first, rx }));
            let (tun, _peer) = tun_pair();
            let mut workers = tokio::task::JoinSet::new();
            for slot in 0..2 {
                workers.spawn(shared_udp_lane(
                    pool.clone(),
                    slot,
                    tun.clone(),
                    queue.clone(),
                    Default::default(),
                    None,
                ));
            }

            // This request is deliberately left without response headers.
            let held = slow_server
                .accept_pending(StreamKind::UdpLane)
                .await
                .unwrap();
            assert_eq!(held.kind(), StreamKind::UdpLane);
            let (_reply, mut recv) = ready_server
                .accept_stream(StreamKind::UdpLane)
                .await
                .unwrap();
            let mut buffer = bytes::BytesMut::new();
            for packet in &packets {
                let (_, body) = tunnel::read_one_frame_framed(&mut recv, &mut buffer, true)
                    .await
                    .unwrap();
                assert_eq!(body.as_ref(), packet.as_slice());
            }
            assert_eq!(budget.available_permits(), 1024);
            // Rotation must also wake a lane stalled on response headers
            // and a lane waiting for more datagrams on an open stream.
            let ((next_a, next_server_a), (next_b, next_server_b)) =
                tokio::join!(h2_pair(), h2_pair());
            pool.rotate_member(0, next_a);
            pool.rotate_member(1, next_b);
            let (_lane_a, _lane_b) = tokio::try_join!(
                next_server_a.accept_stream(StreamKind::UdpLane),
                next_server_b.accept_stream(StreamKind::UdpLane),
            )
            .unwrap();
            drop(held);
            workers.shutdown().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn legacy_h2_packet_worker_opens_on_a_healthy_pool_member() {
        let ((control, _control_server), (failed, _failed_server), (live, server)) =
            tokio::join!(h2_pair(), h2_pair(), h2_pair());
        failed.close(0u32.into(), b"before packet stream");
        let Connection::Pool(pool) = Connection::pooled(control, vec![failed, live]).unwrap()
        else {
            unreachable!();
        };
        let packet = build_udp_v4(&UdpV4Packet {
            src: "10.8.0.2".parse().unwrap(),
            dst: "203.0.113.1".parse().unwrap(),
            src_port: 30000,
            dst_port: 5202,
            payload: vec![7; 64],
        })
        .unwrap();
        let budget = Arc::new(Semaphore::new(packet.len()));
        let (tx, rx) = packet_queue::channel(1, budget, "test");
        assert_eq!(tx.try_send(&packet), packet_queue::SendOutcome::Queued);
        let (tun, _peer) = tun_pair();
        let receive = async {
            let (_send, mut recv) = server.accept_stream(StreamKind::Ip).await.unwrap();
            let (_, body) = tunnel::read_one_frame(&mut recv, &mut bytes::BytesMut::new())
                .await
                .unwrap();
            assert_eq!(body.as_ref(), packet.as_slice());
        };
        tokio::select! {
            r = tokio::time::timeout(Duration::from_secs(2), receive) => r.unwrap(),
            _ = data_packet_loop(pool, None, tun, rx, Default::default(), false, None) => {
                panic!("legacy packet worker exited without choosing a healthy member");
            }
        }
    }

    #[tokio::test]
    async fn h2_member_open_failure_retains_the_first_packet_until_repair() {
        let ((control, _control_server), (failed, _failed_server), (repair, server)) =
            tokio::join!(h2_pair(), h2_pair(), h2_pair());
        failed.close(0u32.into(), b"before packet stream");
        let Connection::Pool(pool) = Connection::pooled(control, vec![failed]).unwrap() else {
            unreachable!();
        };
        let packet = build_udp_v4(&UdpV4Packet {
            src: "10.8.0.2".parse().unwrap(),
            dst: "203.0.113.1".parse().unwrap(),
            src_port: 30000,
            dst_port: 5202,
            payload: vec![7; 64],
        })
        .unwrap();
        let budget = Arc::new(Semaphore::new(packet.len()));
        let (tx, rx) = packet_queue::channel(1, budget.clone(), "test");
        assert_eq!(tx.try_send(&packet), packet_queue::SendOutcome::Queued);

        let (tun, _peer) = tun_pair();
        let worker = data_packet_loop(
            pool.clone(),
            Some(0),
            tun,
            rx,
            Default::default(),
            true,
            None,
        );
        tokio::pin!(worker);
        tokio::time::pause();
        for _ in 0..2 {
            std::future::poll_fn(|cx| {
                assert!(worker.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            tokio::time::advance(Duration::from_millis(251)).await;
        }
        assert_eq!(budget.available_permits(), 0);
        pool.replace(0, repair);
        tokio::time::resume();

        let receive = async {
            let (_send, mut recv) = server.accept_stream(StreamKind::IpCapsule).await.unwrap();
            let (_, body) =
                tunnel::read_one_frame_framed(&mut recv, &mut bytes::BytesMut::new(), true)
                    .await
                    .unwrap();
            assert_eq!(body.as_ref(), packet.as_slice());
        };
        tokio::select! {
            r = tokio::time::timeout(Duration::from_secs(2), receive) => r.unwrap(),
            _ = &mut worker => panic!("packet worker exited during member repair"),
        }
        assert_eq!(budget.available_permits(), packet.len());
    }

    #[tokio::test]
    async fn mock_tun_h3_reliable_udp_443_round_trip_without_datagrams() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (_ce, _se, Connection::Quic(c), Connection::Quic(s)) = quic_pair(16).await else {
                unreachable!()
            };
            let (client, server) = tokio::try_join!(
                dodo_transport::connect_h3(c, "localhost".into()),
                dodo_transport::accept_h3(s, Limits::default())
            )
            .unwrap();
            let (streams, (mut send, mut recv)) = tokio::try_join!(
                tunnel::open_tunnel_framed(&client, false),
                server.accept_stream(StreamKind::Ip)
            )
            .unwrap();
            let (tun, peer) = tun_pair();
            let cfg = dodo_core::Config::example();
            let engine = dodo_core::RuleEngine::from_config(&cfg).unwrap();
            let delivery = DeliveryHandle::from_parts(cfg, engine, None);
            delivery.set_mode(dodo_core::Mode::Global);
            let health = HealthCounters::default();
            let (pump, _session) = start_capture(
                tun,
                Some(streams),
                PumpOpts {
                    tun_framing: Default::default(),
                    socket_protector: None,
                    virtual_dns: None,
                    traffic: Default::default(),
                    health: health.clone(),
                    delivery,
                    ifindex: Some(crate::direct_udp::tests::loopback_index()),
                    quic: Some(client.clone()),
                    tcp_connect: true,
                    connect_host: true,
                    fake_zone: None,
                    fake_udp: None,
                    sni_peek: false,
                },
            );

            // The mock server terminates both packets on this IP stream.
            // No outbound socket is needed for the simulated UDP/443 endpoint.
            let local = std::env::var("DODO_TUN_LOCAL")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(Ipv4Addr::new(10, 8, 0, 2));
            let mut buffered = bytes::BytesMut::new();
            let mut buf = [0; 2048];
            for size in [1200, 32] {
                let request = UdpV4Packet {
                    src: local,
                    dst: Ipv4Addr::new(203, 0, 113, 55),
                    src_port: 40001,
                    dst_port: 443,
                    payload: vec![7; size],
                };
                send_tun(&peer, &build_udp_v4(&request).unwrap()).await;
                let (ty, frame) = tunnel::read_one_frame(&mut recv, &mut buffered).await.unwrap();
                assert_eq!(ty, FRAME_TYPE_IP);
                let p = parse_udp_v4(&frame).unwrap();
                assert_eq!(p, request);
                let reply = build_udp_v4(&UdpV4Packet {
                    src: p.dst,
                    dst: p.src,
                    src_port: p.dst_port,
                    dst_port: p.src_port,
                    payload: p.payload,
                })
                .unwrap();
                tunnel::send_ip_frame(&mut send, &reply).await.unwrap();
                let n = peer.recv(&mut buf).await.unwrap();
                assert_eq!(&buf[4..n], reply.as_slice());
            }
            let stats = client.quic_stats().unwrap();
            assert_eq!((stats.frame_tx.datagram, stats.frame_rx.datagram), (0, 0));
            assert_eq!(client.h3_datagram_stats().unwrap().original_attempts, 0);
            let status = health.snapshot(true);
            assert_eq!((status.udp_datagram_tx, status.udp_datagram_rx), (0, 0));
            pump.abort();
            let _ = pump.await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn mock_tun_udp_datagram_and_oversize_capsule_fallback() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (_ce, _se, c, s) = quic_pair(16).await;
            let dodo_transport::Connection::Quic(c) = c else { unreachable!() };
            let dodo_transport::Connection::Quic(s) = s else { unreachable!() };
            let (client, server) = tokio::try_join!(dodo_transport::connect_h3(c, "localhost".into()), dodo_transport::accept_h3(s, Default::default())).unwrap();
            let (streams, accepted) = tokio::try_join!(tunnel::open_tunnel_framed(&client, true), server.accept_stream(dodo_transport::StreamKind::IpCapsule)).unwrap();
            let server_task = tokio::spawn(async move {
                let (mut send, mut recv) = accepted;
                let mut buffered = bytes::BytesMut::new();
                for _ in 0..4 {
                    let (packet, datagram) = tokio::select! {
                        p = server.recv_datagram() => (p.unwrap(), true),
                        p = tunnel::read_one_frame_framed(&mut recv, &mut buffered, true) => (p.unwrap().1, false),
                    };
                    let p = dodo_core::parse_udp_v4(&packet).unwrap();
                    assert_eq!(p.dst, Ipv4Addr::new(203,0,113,55));
                    let reply = dodo_core::build_udp_v4(&dodo_core::UdpV4Packet { src: p.dst, dst: p.src, src_port: p.dst_port, dst_port: p.src_port, payload: p.payload }).unwrap();
                    if datagram { server.send_datagram(reply.into()).unwrap(); }
                    else { tunnel::send_ip_frame_framed(&mut send, &reply, true, false).await.unwrap(); }
                }
                // Keep both IP stream directions alive until the pump is stopped.
                std::future::pending::<()>().await;
            });
            let (raw_tun, raw_peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
            raw_peer.set_nonblocking(true).unwrap();
            let peer = tokio::net::UnixDatagram::from_std(raw_peer).unwrap();
            let cfg = dodo_core::Config::example();
            let delivery = DeliveryHandle::from_parts(cfg.clone(), dodo_core::RuleEngine::from_config(&cfg).unwrap(), None);
            delivery.set_mode(dodo_core::Mode::Global);
            let health = HealthCounters::default();
            let zone = Arc::new(dodo_dns_stub::Zone::with_fake_ip_base("198.18.0.0".parse().unwrap()));
            let fake = zone.lookup_a("a.example").unwrap();
            let map = Arc::new(FakeUdpMap::default());

            let (pump, _session) = spawn_capture(raw_tun.into(), streams, PumpOpts {
                tun_framing: Default::default(), socket_protector: None, virtual_dns: None,
                traffic: Default::default(), health: health.clone(), delivery, ifindex: None,
                quic: Some(client), tcp_connect: true, connect_host: true, fake_zone: Some(zone), fake_udp: Some(map.clone()), sni_peek: false,
            }).unwrap();
            for (size, fragmented) in [(32, false), (1800, false), (1800, true)] {
                let packet = dodo_core::build_udp_v4(&dodo_core::UdpV4Packet {
                    src: "10.8.0.2".parse().unwrap(), dst: fake, src_port: 40001, dst_port: 5202, payload: vec![7; size],
                }).unwrap();
                if fragmented {
                    // Last fragment first: no transport header may be parsed yet.
                    for (offset, len, more) in [(800, 1008, false), (0, 800, true)] {
                        let mut fragment = packet[..20].to_vec();
                        fragment.extend_from_slice(&packet[20+offset..20+offset+len]);
                        fragment[2..4].copy_from_slice(&((20+len) as u16).to_be_bytes());
                        fragment[4..6].copy_from_slice(&42u16.to_be_bytes());
                        fragment[6..8].copy_from_slice(&((offset as u16/8) | if more {0x2000} else {0}).to_be_bytes());
                        fragment[10..12].fill(0);
                        let sum = dodo_core::ipv4_udp::internet_checksum(&fragment[..20]);
                        fragment[10..12].copy_from_slice(&sum.to_be_bytes());
                        send_tun(&peer, &fragment).await;
                    }
                } else { send_tun(&peer, &packet).await; }
                if size == 32 {
                    while health.fake_udp_queued.load(Ordering::Relaxed)==0 { tokio::task::yield_now().await; }
                    // An unrelated flow must still pass immediately, even
                    // though the first datagram is waiting for an answer.
                    let real=Ipv4Addr::new(203,0,113,55);
                    let unrelated=dodo_core::build_udp_v4(&dodo_core::UdpV4Packet{
                        src:"10.8.0.2".parse().unwrap(),dst:real,src_port:40004,dst_port:5202,payload:vec![5;32],
                    }).unwrap();
                    send_tun(&peer,&unrelated).await;
                    let mut bytes=[0;256];
                    let len=peer.recv(&mut bytes).await.unwrap();
                    let p=dodo_core::parse_udp_v4(&bytes[4..len]).unwrap();
                    assert_eq!((p.src,p.dst_port),(real,40004));
                    map.insert(fake, real);
                }
                let mut reply = [0; 8192];
                let n = peer.recv(&mut reply).await.unwrap();
                let response = dodo_core::parse_udp_v4(&reply[4..n]).unwrap();
                assert_eq!(response.src, fake);
                assert_eq!(response.payload, vec![7; size]);
            }
            let mut df = dodo_core::build_udp_v4(&dodo_core::UdpV4Packet {
                src: "10.8.0.2".parse().unwrap(), dst: fake, src_port: 40002, dst_port: 5202, payload: vec![9;1800],
            }).unwrap();
            df[6] = 0x40;
            send_tun(&peer, &df).await;
            let mut reply = [0;2048];
            let n = peer.recv(&mut reply).await.unwrap();
            assert!(n >= 32);
            assert_eq!(&reply[24..26], &[3,4]);
            let status = health.snapshot(true);
            assert_eq!(status.frag_reassembled, 1);
            assert_eq!(status.frag_dropped, 0);
            assert_eq!(status.udp_datagram_tx, 2);
            assert_eq!(status.udp_datagram_rx, 2);
            assert_eq!(status.udp_datagram_too_large, 2);
            assert_eq!(status.udp_datagram_drops, 0);
            pump.abort();
            let _ = pump.await;
            server_task.abort();
            let _ = server_task.await;
        }).await.unwrap();
    }

    async fn send_tun(peer: &tokio::net::UnixDatagram, packet: &[u8]) {
        let bytes = prefix_af_header(packet).unwrap();
        loop {
            match peer.send(&bytes).await {
                Ok(n) => {
                    assert_eq!(n, bytes.len());
                    return;
                }
                // A full Darwin datagram socket pair reports ENOBUFS. Keep
                // the simulated producer bounded while the dispatcher runs.
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                    tokio::task::yield_now().await;
                }
                Err(e) => panic!("simulated TUN send: {e}"),
            }
        }
    }

    #[tokio::test]
    async fn handover_resets_unowned_tcp_during_hold_and_after_reconnect() {
        use dodo_core::{TCP_ACK, TCP_RST, build_tcp_v4, parse_tcp_v4};
        tokio::time::timeout(Duration::from_secs(5), async {
            let (client, server) = h2_pair().await;
            let (streams, _server_streams) = tokio::try_join!(
                tunnel::open_tunnel_framed(&client, false),
                server.accept_stream(StreamKind::Ip)
            )
            .unwrap();
            let (tun, peer) = tun_pair();
            let cfg = dodo_core::Config::example();
            let engine = dodo_core::RuleEngine::from_config(&cfg).unwrap();
            let delivery = DeliveryHandle::from_parts(cfg, engine, None);
            delivery.set_mode(dodo_core::Mode::Global);
            let opts = PumpOpts {
                tun_framing: Default::default(),
                socket_protector: None,
                virtual_dns: None,
                traffic: Default::default(),
                health: Default::default(),
                delivery,
                ifindex: Some(crate::direct_udp::tests::loopback_index()),
                quic: Some(client),
                tcp_connect: true,
                connect_host: false,
                fake_zone: None,
                fake_udp: None,
                sni_peek: false,
            };
            // A physical handover starts a new reader with empty relay tables
            // on the retained descriptor. Applications still have old sockets.
            let (pump, session) = start_capture(tun, None, opts.clone());
            let mut stale = parse_tcp_v4(&syn(42000)).unwrap();
            stale.seq += 1;
            stale.ack = 42;
            stale.payload = b"retry".to_vec();
            for next in [None, Some(streams)] {
                if let Some(streams) = next {
                    session.install(streams, &opts);
                }
                for dst in ["8.8.8.8", "127.0.0.1", "198.18.0.2"] {
                    stale.dst = dst.parse().unwrap();
                    // An incoming reset must never elicit another reset.
                    stale.flags = TCP_RST;
                    send_tun(&peer, &build_tcp_v4(&stale).unwrap()).await;
                    stale.flags = TCP_ACK;
                    stale.ack += 1;
                    send_tun(&peer, &build_tcp_v4(&stale).unwrap()).await;
                    let mut reply = [0; 1500];
                    let n = peer.recv(&mut reply).await.unwrap();
                    let rst = parse_tcp_v4(&reply[4..n]).unwrap();
                    assert_eq!(
                        (rst.flags, rst.seq, rst.src),
                        (TCP_RST, stale.ack, stale.dst)
                    );
                }
            }
            pump.abort();
            let _ = pump.await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn tunnel_tcp_connect_waits_for_admission_and_holding_resets() {
        exercise_mock_connect(false).await;
    }
    #[tokio::test]
    async fn sni_pending_mock_tun_overrides_ip_direct_and_holding_never_leaks() {
        exercise_mock_connect(true).await;
    }
    async fn exercise_mock_connect(sni_peek: bool) {
        use dodo_core::{TCP_ACK, TCP_RST, TCP_SYN};
        tokio::time::timeout(Duration::from_secs(10), async {
            let (_ce, _se, client, server) = quic_pair(16).await;
            let dodo_transport::Connection::Quic(c) = client else {
                unreachable!()
            };
            let dodo_transport::Connection::Quic(s) = server else {
                unreachable!()
            };
            let (client, server) = tokio::try_join!(
                dodo_transport::connect_h3(c, "localhost".into()),
                dodo_transport::accept_h3(s, dodo_transport::Limits::default())
            )
            .unwrap();
            let (opened, accepted) =
                tokio::try_join!(client.open_bi(), server.accept_bi()).unwrap();
            let (_main_send, _main_recv) = accepted;
            let (raw_tun, raw_peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
            raw_peer.set_nonblocking(true).unwrap();
            let peer = tokio::net::UnixDatagram::from_std(raw_peer).unwrap();
            let mut cfg = dodo_core::Config::example();
            if sni_peek {
                cfg.default_outbound = Some("DIRECT".into());
                cfg.rules = vec![dodo_core::rule::RuleSpec::Domain {
                    domain: "example.com".into(),
                    outbound: "TUNNEL".into(),
                }];
            }
            let delivery = DeliveryHandle::from_parts(
                cfg.clone(),
                dodo_core::RuleEngine::from_config(&cfg).unwrap(),
                None,
            );
            delivery.set_mode(if sni_peek {
                dodo_core::Mode::Rule
            } else {
                dodo_core::Mode::Global
            });
            let (pump, session) = spawn_capture(
                raw_tun.into(),
                TunnelStreams {
                    send: opened.0,
                    recv: opened.1,
                    recv_buf: Default::default(),
                    capsules: false,
                },
                PumpOpts {
                    tun_framing: Default::default(),
                    socket_protector: None,
                    virtual_dns: None,
                    traffic: Default::default(),
                    health: Default::default(),
                    delivery,
                    ifindex: None,
                    quic: Some(client),
                    tcp_connect: true,
                    connect_host: false,
                    fake_zone: None,
                    fake_udp: None,
                    sni_peek,
                },
            )
            .unwrap();
            let syn = syn(42000);
            send_tun(&peer, &syn).await;
            let mut reply = [0; 2048];
            let mut request = dodo_core::parse_tcp_v4(&syn).unwrap();
            request.seq += 1;
            request.flags = TCP_ACK;
            request.payload = if sni_peek {
                crate::proxy_test_support::hello_example_com()
            } else {
                b"hello".to_vec()
            };
            if sni_peek {
                let n = peer.recv(&mut reply).await.unwrap();
                let synack = dodo_core::parse_tcp_v4(&reply[4..n]).unwrap();
                assert_eq!(synack.flags & (TCP_SYN | TCP_ACK), TCP_SYN | TCP_ACK);
                request.ack = synack.seq.wrapping_add(1);
                send_tun(&peer, &dodo_core::build_tcp_v4(&request).unwrap()).await;
            }
            let pending = server
                .accept_pending(dodo_transport::StreamKind::Ip)
                .await
                .unwrap();
            assert_eq!(
                pending.kind(),
                dodo_transport::StreamKind::Connect("8.8.8.8:443".parse().unwrap())
            );
            if !sni_peek {
                assert!(
                    tokio::time::timeout(Duration::from_millis(20), peer.recv(&mut reply))
                        .await
                        .is_err()
                );
            }
            let (mut send, mut recv) = pending.respond(200, None).await.unwrap();
            if !sni_peek {
                let n = peer.recv(&mut reply).await.unwrap();
                let synack = dodo_core::parse_tcp_v4(&reply[4..n]).unwrap();
                assert_eq!(synack.flags & (TCP_SYN | TCP_ACK), TCP_SYN | TCP_ACK);
                request.ack = synack.seq.wrapping_add(1);
                send_tun(&peer, &dodo_core::build_tcp_v4(&request).unwrap()).await;
            }
            let mut data = vec![0; request.payload.len()];
            recv.read_exact(&mut data).await.unwrap();
            assert_eq!(data, request.payload);
            send.write_all(b"world").await.unwrap();
            loop {
                let n = peer.recv(&mut reply).await.unwrap();
                let packet = dodo_core::parse_tcp_v4(&reply[4..n]).unwrap();
                if !packet.payload.is_empty() {
                    assert_eq!(packet.payload, b"world");
                    break;
                }
            }
            session.slot.clear();
            loop {
                let n = peer.recv(&mut reply).await.unwrap();
                if dodo_core::parse_tcp_v4(&reply[4..n]).unwrap().flags & TCP_RST != 0 {
                    break;
                }
            }
            assert!(recv.read(&mut [0; 1]).await.is_err());
            send_tun(&peer, &syn).await;
            let n = peer.recv(&mut reply).await.unwrap();
            let packet = dodo_core::parse_tcp_v4(&reply[4..n]).unwrap();
            if sni_peek {
                assert_eq!(packet.flags & (TCP_SYN | TCP_ACK), TCP_SYN | TCP_ACK);
                request.ack = packet.seq.wrapping_add(1);
                send_tun(&peer, &dodo_core::build_tcp_v4(&request).unwrap()).await;
                loop {
                    let n = peer.recv(&mut reply).await.unwrap();
                    if dodo_core::parse_tcp_v4(&reply[4..n]).unwrap().flags & TCP_RST != 0 {
                        break;
                    }
                }
            } else {
                assert_ne!(packet.flags & TCP_RST, 0);
            }
            pump.abort();
            let _ = pump.await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn pump_survives_session_drop_and_rebinds_with_direct_during_hold() {
        use dodo_core::{TCP_ACK, TCP_RST, TCP_SYN, TcpV4Packet, build_tcp_v4, parse_tcp_v4};
        let (_c1, _s1, conn1, server1) = quic_pair(4).await;
        let (_c2, _s2, conn2, server2) = quic_pair(4).await;
        let (raw_tun, raw_peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        raw_peer.set_nonblocking(true).unwrap();
        let peer = tokio::net::UnixDatagram::from_std(raw_peer).unwrap();
        let cfg = dodo_core::Config::example();
        let delivery = DeliveryHandle::from_parts(
            cfg.clone(),
            dodo_core::RuleEngine::from_config(&cfg).unwrap(),
            None,
        );
        delivery.set_mode(dodo_core::Mode::Global);
        let limits = dodo_core::capacity::ClientCapacity::default().resolve(
            &dodo_core::capacity::Resources {
                memory_bytes: 2 * 1024 * 1024 * 1024,
                fd_soft: 8192,
                fd_open: 20,
            },
            None,
        );
        let opts = PumpOpts {
            tun_framing: Default::default(),
            socket_protector: None,
            virtual_dns: None,
            traffic: Default::default(),
            health: HealthCounters::with_limits(limits),
            delivery,
            ifindex: Some(crate::direct_udp::tests::loopback_index()),
            quic: Some(conn1.clone()),
            tcp_connect: false,
            connect_host: false,
            fake_zone: None,
            fake_udp: None,
            sni_peek: false,
        };
        let (send, recv) = conn1.open_bi().await.unwrap();
        let (pump, session) = spawn_capture(
            raw_tun.into(),
            TunnelStreams {
                send,
                recv,
                recv_buf: Default::default(),
                capsules: false,
            },
            opts.clone(),
        )
        .unwrap();
        let input = build_udp_v4(&UdpV4Packet {
            src: "10.8.0.2".parse().unwrap(),
            dst: "8.8.8.8".parse().unwrap(),
            src_port: 33000,
            dst_port: 53,
            payload: b"DNS-test".to_vec(),
        })
        .unwrap();
        let stage = std::cell::Cell::new("start");
        let exercise = async {
            for (generation, server) in [server1, server2].into_iter().enumerate() {
                if generation == 1 {
                    session.slot.clear();
                    conn1.close(0u32.into(), b"test disconnect");
                    tokio::task::yield_now().await;
                    assert!(!pump.is_finished());
                    send_tun(&peer, &syn(33001)).await;
                    let mut reply = [0; 1500];
                    stage.set("holding receive");
                    let n = peer.recv(&mut reply).await.unwrap();
                    assert_eq!(parse_tcp_v4(&reply[4..n]).unwrap().flags, TCP_RST | TCP_ACK);
                    send_tun(&peer, &input).await;
                    assert!(
                        tokio::time::timeout(Duration::from_millis(50), peer.recv(&mut reply))
                            .await
                            .is_err()
                    );
                    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let direct = build_tcp_v4(&TcpV4Packet {
                        src: "10.8.0.2".parse().unwrap(),
                        dst: Ipv4Addr::LOCALHOST,
                        src_port: 33002,
                        dst_port: target.local_addr().unwrap().port(),
                        seq: 123,
                        ack: 0,
                        flags: TCP_SYN,
                        window: 65535,
                        payload: vec![],
                    })
                    .unwrap();
                    send_tun(&peer, &direct).await;
                    stage.set("holding receive");
                    let n = peer.recv(&mut reply).await.unwrap();
                    let synack = parse_tcp_v4(&reply[4..n]).unwrap();
                    assert_eq!(synack.flags, TCP_SYN | TCP_ACK);
                    let ack = build_tcp_v4(&TcpV4Packet {
                        src: "10.8.0.2".parse().unwrap(),
                        dst: Ipv4Addr::LOCALHOST,
                        src_port: 33002,
                        dst_port: target.local_addr().unwrap().port(),
                        seq: 124,
                        ack: synack.seq.wrapping_add(1),
                        flags: TCP_ACK,
                        window: 65535,
                        payload: vec![],
                    })
                    .unwrap();
                    send_tun(&peer, &ack).await;
                    stage.set("direct accept");
                    let (_accepted, _) = target.accept().await.unwrap();
                    let (send, recv) = conn2.open_bi().await.unwrap();
                    let mut opts = opts.clone();
                    opts.quic = Some(conn2.clone());
                    session.install(
                        TunnelStreams {
                            send,
                            recv,
                            recv_buf: Default::default(),
                            capsules: false,
                        },
                        &opts,
                    );
                }
                send_tun(&peer, &input).await;
                stage.set("server accept");
                let (mut send, mut recv) = server.accept_bi().await.unwrap();
                stage.set("server frame");
                let (_, body) = tunnel::read_one_frame(&mut recv, &mut Default::default())
                    .await
                    .unwrap();
                assert_eq!(body.as_ref(), input);
                tunnel::send_ip_frame(&mut send, &body).await.unwrap();
                let mut reply = [0; 1500];
                loop {
                    stage.set("holding receive");
                    let n = peer.recv(&mut reply).await.unwrap();
                    stage.set("compare echo");
                    if reply[4..n] == input {
                        break;
                    } // DIRECT teardown may also emit TCP FIN.
                }
                assert!(!pump.is_finished());
            }
        };
        let result = tokio::time::timeout(Duration::from_secs(5), exercise).await;
        pump.abort();
        let _ = pump.await;
        assert!(session.slot.snapshot().is_none());
        assert!(result.is_ok(), "timed out at {}", stage.get());
    }

    #[tokio::test]
    async fn ipv6_rejection_reaches_tun_without_transport_queues() {
        let (tun, peer) = tun_pair();
        let cfg = dodo_core::Config::example();
        let engine = dodo_core::RuleEngine::from_config(&cfg).unwrap();
        let delivery = DeliveryHandle::from_parts(cfg, engine, None);
        let health = HealthCounters::default();
        let (main_tx, mut main_rx) =
            packet_queue::channel(8, health.main_budget.clone(), "v6-test");
        let (reply_tx, reply_rx) = mpsc::channel(32);
        let writer = tokio::spawn(write_direct_replies(tun.clone(), reply_rx));
        let pump = tokio::spawn(tun_dispatch_loop(
            tun, main_tx, delivery, None, None, reply_tx, None, health, None,
        ));
        let fixtures: serde_json::Value =
            serde_json::from_str(include_str!("../../../fixtures/ipv6/rejections.json")).unwrap();
        let decode = |s: &str| {
            s.as_bytes()
                .chunks_exact(2)
                .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        for fixture in fixtures.as_array().unwrap() {
            let input = decode(fixture["input"].as_str().unwrap());
            send_tun(&peer, &input).await;
            let mut reply = [0; 1500];
            let n = tokio::time::timeout(Duration::from_secs(1), peer.recv(&mut reply))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&reply[..4], &30u32.to_be_bytes());
            assert_eq!(&reply[4..n], decode(fixture["output"].as_str().unwrap()));
        }
        assert!(main_rx.try_recv().is_err());
        pump.abort();
        let _ = pump.await;
        writer.abort();
        let _ = writer.await;
    }

    #[tokio::test]
    async fn slow_direct_tcp_does_not_block_main_proxy_or_other_direct_flows() {
        use dodo_core::ipv4_tcp::{TCP_ACK, TCP_SYN, TcpV4Packet, build_tcp_v4, parse_tcp_v4};
        use std::sync::atomic::{AtomicBool, AtomicU32};
        use tokio::net::{TcpListener, TcpSocket};

        // The target accepts a connection but never reads it. A small receive
        // buffer makes actual kernel write backpressure cheap to reproduce.
        let listener = TcpSocket::new_v4().unwrap();
        listener.set_recv_buffer_size(4096).unwrap();
        listener.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = listener.listen(4).unwrap();
        let slow_port = listener.local_addr().unwrap().port();
        let other_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let other_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_client, _server, conn, server_conn) = quic_pair(4).await;
        let (tun, peer) = tun_pair();
        let weak_tun = Arc::downgrade(&tun);
        let (direct_tx, mut direct_rx) = mpsc::channel(32);
        let ifindex = crate::direct_udp::tests::loopback_index();
        let slots = Arc::new(Semaphore::new(3));
        let (tcp, udp) = direct_relays(None, Some(ifindex), direct_tx.clone(), slots.clone());
        let cfg = dodo_core::Config::example();
        let engine = dodo_core::RuleEngine::from_config(&cfg).unwrap();
        let delivery = DeliveryHandle::from_parts(cfg, engine, None);
        delivery.set_mode(dodo_core::Mode::Global);
        let health = HealthCounters::default();
        let flows = Arc::new(FlowMux::with_health(
            conn,
            tun.clone(),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            direct_tx.clone(),
            health.clone(),
        ));
        let (main_tx, mut main_rx) = packet_queue::channel(8, health.main_budget.clone(), "test");
        let (data_tx, mut data_rx) = packet_queue::channel(8, health.proxy_budget.clone(), "data");
        let pump = tokio::spawn(tun_dispatch_loop(
            tun,
            main_tx,
            delivery,
            tcp,
            udp,
            direct_tx,
            Some(flows),
            health,
            Some(data_tx),
        ));
        let mut segment = TcpV4Packet {
            src: "10.8.0.2".parse().unwrap(),
            dst: Ipv4Addr::LOCALHOST,
            src_port: 40001,
            dst_port: slow_port,
            seq: 1000,
            ack: 0,
            flags: TCP_SYN,
            window: 65535,
            payload: vec![],
        };
        send_tun(&peer, &build_tcp_v4(&segment).unwrap()).await;
        let (slow_target, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let syn_ack = tokio::time::timeout(Duration::from_secs(2), direct_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let syn_ack = parse_tcp_v4(&syn_ack).unwrap();
        assert_eq!(syn_ack.flags & (TCP_SYN | TCP_ACK), TCP_SYN | TCP_ACK);
        segment.seq = 1001;
        segment.ack = syn_ack.seq.wrapping_add(1);
        segment.flags = TCP_ACK;
        send_tun(&peer, &build_tcp_v4(&segment).unwrap()).await;

        let zero_window = Arc::new(AtomicBool::new(false));
        let acknowledged = Arc::new(AtomicU32::new(segment.seq));
        let (other_tx, mut other_rx) = mpsc::channel(8);
        let replies = tokio::spawn({
            let zero_window = zero_window.clone();
            let acknowledged = acknowledged.clone();
            async move {
                while let Some(bytes) = direct_rx.recv().await {
                    if let Ok(packet) = parse_tcp_v4(&bytes)
                        && packet.dst_port == 40001
                    {
                        zero_window.fetch_or(packet.window == 0, Ordering::Relaxed);
                        acknowledged.store(packet.ack, Ordering::Relaxed);
                    } else {
                        other_tx.send(bytes).await.unwrap();
                    }
                }
            }
        });
        let result = tokio::time::timeout(Duration::from_secs(5), async {
            // Offer far more bytes than the target's TCP buffers. Retransmit
            // the first unacknowledged segment, so queue drops cannot leave a
            // hole that would keep this from exercising the real socket write.
            segment.payload = vec![7; 1024];
            for _ in 0..16_384 {
                segment.seq = acknowledged.load(Ordering::Relaxed);
                send_tun(&peer, &build_tcp_v4(&segment).unwrap()).await;
                tokio::task::yield_now().await;
            }
            assert!(
                zero_window.load(Ordering::Relaxed),
                "slow DIRECT target never reached backpressure"
            );

            for (dst, port, payload) in [
                (Ipv4Addr::new(8, 8, 8, 8), 53, b"dns".as_slice()),
                (Ipv4Addr::new(8, 8, 4, 4), 3478, b"proxy-udp".as_slice()),
                (
                    Ipv4Addr::LOCALHOST,
                    other_udp.local_addr().unwrap().port(),
                    b"direct-udp".as_slice(),
                ),
            ] {
                let packet = build_udp_v4(&UdpV4Packet {
                    src: segment.src,
                    dst,
                    src_port: 41000,
                    dst_port: port,
                    payload: payload.to_vec(),
                })
                .unwrap();
                send_tun(&peer, &packet).await;
            }
            send_tun(&peer, &syn(42000)).await;
            segment.src_port = 40002;
            segment.dst_port = other_tcp.local_addr().unwrap().port();
            segment.seq = 1000;
            segment.ack = 0;
            segment.flags = TCP_SYN;
            segment.payload.clear();
            send_tun(&peer, &build_tcp_v4(&segment).unwrap()).await;

            assert_eq!(
                parse_udp_v4(&main_rx.recv().await.unwrap().bytes)
                    .unwrap()
                    .payload,
                b"dns"
            );
            assert_eq!(
                parse_udp_v4(&data_rx.recv().await.unwrap().bytes)
                    .unwrap()
                    .payload,
                b"proxy-udp"
            );
            let mut bytes = [0; 64];
            let (n, _) = other_udp.recv_from(&mut bytes).await.unwrap();
            assert_eq!(&bytes[..n], b"direct-udp");
            let (_send, mut recv) = server_conn.accept_bi().await.unwrap();
            let (_, packet) = tunnel::read_one_frame(&mut recv, &mut bytes::BytesMut::new())
                .await
                .unwrap();
            assert_eq!(parse_tcp_v4(&packet).unwrap().src_port, 42000);
            let (_other_target, _) = other_tcp.accept().await.unwrap();
            let packet = parse_tcp_v4(&other_rx.recv().await.unwrap()).unwrap();
            assert_eq!(packet.dst_port, 40002);
            assert_eq!(packet.flags & (TCP_SYN | TCP_ACK), TCP_SYN | TCP_ACK);
        })
        .await;
        pump.abort();
        let _ = pump.await;
        replies.abort();
        let _ = replies.await;
        drop(slow_target);
        result.expect("slow DIRECT TCP stopped unrelated TUN dispatch");
        tokio::time::timeout(Duration::from_secs(1), async {
            while weak_tun.upgrade().is_some() || slots.available_permits() != 3 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cancelled dispatcher retained TUN through a flow worker");
    }

    #[tokio::test]
    async fn ordinary_datagrams_use_data_queue_while_dns_keeps_reserved_stream() {
        let (_client, _server, conn, server_conn) = quic_pair(4).await;
        let (mut send, _recv) = conn.open_bi().await.unwrap();
        tunnel::send_ip_frame(&mut send, b"prime").await.unwrap();
        let (_server_send, mut server_recv) = server_conn.accept_bi().await.unwrap();
        let mut buf = bytes::BytesMut::new();
        tunnel::read_one_frame(&mut server_recv, &mut buf)
            .await
            .unwrap();
        let (tun, peer) = tun_pair();
        let cfg = dodo_core::Config::example();
        let engine = dodo_core::RuleEngine::from_config(&cfg).unwrap();
        let delivery = DeliveryHandle::from_parts(cfg, engine, None);
        delivery.set_mode(dodo_core::Mode::Global);
        let (direct, _rx) = mpsc::channel(4);
        let health = HealthCounters::default();
        let (data, mut packets) =
            packet_queue::channel(8, health.proxy_budget.clone(), "test-data");
        let task = tokio::spawn(tun_to_delivery(
            tun,
            send,
            Arc::new(AtomicU64::new(0)),
            delivery,
            None,
            None,
            direct,
            None,
            health,
            Some(data),
        ));
        for port in [3478, 53] {
            let packet = build_udp_v4(&UdpV4Packet {
                src: "10.8.0.2".parse().unwrap(),
                dst: "8.8.8.8".parse().unwrap(),
                src_port: 41000,
                dst_port: port,
                payload: b"probe".to_vec(),
            })
            .unwrap();
            peer.send(&prefix_af_header(&packet).unwrap())
                .await
                .unwrap();
        }
        let packet = tokio::time::timeout(Duration::from_secs(1), packets.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_udp_v4(&packet.bytes).unwrap().dst_port, 3478);
        let (_, dns) = tokio::time::timeout(
            Duration::from_secs(1),
            tunnel::read_one_frame(&mut server_recv, &mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(parse_udp_v4(&dns).unwrap().dst_port, 53);
        assert!(packets.try_recv().is_err());
        task.abort();
        let _ = task.await;
    }

    #[tokio::test]
    async fn proxy_main_write_stall_does_not_stop_tun_reads() {
        let (_client, _server, conn, server_conn) = quic_pair(4).await;
        let (mut main_send, _main_recv) = conn.open_bi().await.unwrap();
        tunnel::send_ip_frame(&mut main_send, b"prime")
            .await
            .unwrap();
        let (_server_send, _server_recv) = server_conn.accept_bi().await.unwrap();
        // Peer keeps the stream alive but never reads: a large frame must block.
        let (tun, peer) = tun_pair();
        let cfg = dodo_core::Config::example();
        let engine = dodo_core::RuleEngine::from_config(&cfg).unwrap();
        let delivery = DeliveryHandle::from_parts(cfg, engine, None);
        delivery.set_mode(dodo_core::Mode::Global);
        let (direct_tx, mut direct_rx) = mpsc::channel(4);
        let task = tokio::spawn(tun_to_delivery(
            tun,
            main_send,
            Arc::new(AtomicU64::new(0)),
            delivery,
            None,
            None,
            direct_tx,
            None,
            HealthCounters::default(),
            None,
        ));
        let udp = build_udp_v4(&UdpV4Packet {
            src: "10.8.0.2".parse().unwrap(),
            dst: "8.8.8.8".parse().unwrap(),
            src_port: 41000,
            dst_port: 53,
            payload: vec![7; 1500],
        })
        .unwrap();
        let icmp =
            dodo_core::ipv4_icmp::build_icmp_echo_v4(&dodo_core::ipv4_icmp::IcmpEchoV4Packet {
                src: "10.8.0.2".parse().unwrap(),
                dst: "10.1.2.3".parse().unwrap(),
                icmp_type: 8,
                code: 0,
                identifier: 7,
                sequence: 1,
                payload: b"still-reading".to_vec(),
            })
            .unwrap();
        let result = tokio::time::timeout(Duration::from_secs(1), async {
            // Fill the main queue behind the blocked writer, then prove the
            // real TUN dispatcher still handles a packet for another destination.
            for _ in 0..MAIN_Q + 4 {
                peer.send(&prefix_af_header(&udp).unwrap()).await.unwrap();
                // Darwin's socket-pair buffer reports ENOBUFS rather than
                // WouldBlock when the producer monopolizes the current thread.
                tokio::task::yield_now().await;
            }
            peer.send(&prefix_af_header(&icmp).unwrap()).await.unwrap();
            direct_rx.recv().await
        })
        .await;
        task.abort();
        let _ = task.await;
        let reply = result
            .expect("main stream write blocked the TUN reader")
            .unwrap();
        assert_eq!(
            dodo_core::ipv4_icmp::parse_icmp_echo_v4(&reply)
                .unwrap()
                .payload,
            b"still-reading"
        );
    }

    #[tokio::test]
    async fn proxy_open_credit_wait_does_not_block_captured_dns() {
        let (_client, _server, conn, server_conn) = quic_pair(1).await;
        // Keep the sole stream open: every per-flow open_bi must remain pending.
        let (mut main_send, _main_recv) = conn.open_bi().await.unwrap();
        tunnel::send_ip_frame(&mut main_send, b"prime")
            .await
            .unwrap();
        let (_server_send, mut server_recv) = server_conn.accept_bi().await.unwrap();
        let mut recv_buf = bytes::BytesMut::new();
        tunnel::read_one_frame(&mut server_recv, &mut recv_buf)
            .await
            .unwrap();
        let (tun, peer) = tun_pair();
        let (direct_tx, _direct_rx) = mpsc::channel(4);
        let weak_tun = Arc::downgrade(&tun);
        let flows = Arc::new(FlowMux::new(
            conn,
            tun.clone(),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            direct_tx.clone(),
        ));
        let cfg = dodo_core::Config::example();
        let engine = dodo_core::RuleEngine::from_config(&cfg).unwrap();
        let delivery = DeliveryHandle::from_parts(cfg, engine, None);
        delivery.set_mode(dodo_core::Mode::Global);
        let task = tokio::spawn(tun_to_delivery(
            tun,
            main_send,
            Arc::new(AtomicU64::new(0)),
            delivery,
            None,
            None,
            direct_tx,
            Some(flows),
            HealthCounters::default(),
            None,
        ));
        peer.send(&prefix_af_header(&syn(40000)).unwrap())
            .await
            .unwrap();
        let dns = build_udp_v4(&UdpV4Packet {
            src: "10.8.0.2".parse().unwrap(),
            dst: "8.8.8.8".parse().unwrap(),
            src_port: 41000,
            dst_port: 53,
            payload: b"captured-dns".to_vec(),
        })
        .unwrap();
        peer.send(&prefix_af_header(&dns).unwrap()).await.unwrap();
        let result = tokio::time::timeout(
            Duration::from_millis(500),
            tunnel::read_one_frame(&mut server_recv, &mut recv_buf),
        )
        .await;
        task.abort();
        let _ = task.await;
        let (_, packet) = result
            .expect("pending PROXY open_bi blocked captured DNS")
            .unwrap();
        assert_eq!(parse_udp_v4(&packet).unwrap().payload, b"captured-dns");
        tokio::time::timeout(Duration::from_millis(500), async {
            while weak_tun.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("aborted pump retained TUN through its pending flow worker");
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::time::Duration;
    use tokio::io::unix::AsyncFd;

    #[tokio::test]
    async fn direct_tcp_and_udp_share_admission_across_pump_generations() {
        use dodo_core::ipv4_tcp::{TCP_RST, TCP_SYN, TcpV4Packet, build_tcp_v4, parse_tcp_v4};

        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let slots = Arc::new(Semaphore::new(1));
        let ifindex = crate::direct_udp::tests::loopback_index();
        let (tcp, udp) = direct_relays(None, Some(ifindex), tx.clone(), slots.clone());
        let tcp = tcp.unwrap();
        let mut udp = udp.unwrap();
        let syn = TcpV4Packet {
            src: Ipv4Addr::new(10, 8, 0, 2),
            dst: Ipv4Addr::LOCALHOST,
            src_port: 40001,
            dst_port: target.local_addr().unwrap().port(),
            seq: 1000,
            ack: 0,
            flags: TCP_SYN,
            window: 65535,
            payload: vec![],
        };
        let datagram = UdpV4Packet {
            src: syn.src,
            dst: syn.dst,
            src_port: 41000,
            dst_port: remote.local_addr().unwrap().port(),
            payload: b"probe".to_vec(),
        };
        tcp.handle_ip(&build_tcp_v4(&syn).unwrap()).await.unwrap();
        // Even a connect that has not had a scheduler turn owns its socket slot.
        assert_eq!(slots.available_permits(), 0);
        assert_eq!(
            udp.try_send(&datagram).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let (_accepted, _) = tokio::time::timeout(Duration::from_secs(2), target.accept())
            .await
            .unwrap()
            .unwrap();
        let packet = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_tcp_v4(&packet).unwrap().flags & TCP_RST, 0);
        drop(tcp);
        tokio::time::timeout(Duration::from_secs(2), async {
            while slots.available_permits() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cancelled pending TCP retained its socket permit");

        udp.try_send(&datagram).unwrap();
        let mut bytes = [0; 64];
        tokio::time::timeout(Duration::from_secs(2), remote.recv_from(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        // A replacement pump must count the previous pump's UDP socket too.
        let (replacement_tcp, _) = direct_relays(None, Some(ifindex), tx, slots.clone());
        let replacement_tcp = replacement_tcp.unwrap();
        replacement_tcp
            .handle_ip(&build_tcp_v4(&syn).unwrap())
            .await
            .unwrap();
        let packet = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_ne!(parse_tcp_v4(&packet).unwrap().flags & TCP_RST, 0);
        assert_eq!(slots.available_permits(), 0);
        drop(udp);
        tokio::time::timeout(Duration::from_secs(2), async {
            while slots.available_permits() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cancelled UDP retained its socket permit across pumps");
        replacement_tcp
            .handle_ip(&build_tcp_v4(&syn).unwrap())
            .await
            .unwrap();
        assert_eq!(slots.available_permits(), 0);
        let (_accepted, _) = tokio::time::timeout(Duration::from_secs(2), target.accept())
            .await
            .unwrap()
            .unwrap();
        let packet = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_tcp_v4(&packet).unwrap().flags & TCP_RST, 0);
        drop(replacement_tcp);
        tokio::time::timeout(Duration::from_secs(2), async {
            while slots.available_permits() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("replacement TCP retained its socket permit");
    }

    #[tokio::test]
    async fn direct_udp_two_sources_receive_their_own_replies() {
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, rx) = mpsc::channel(8);
        let relay = DirectUdp::new(crate::direct_udp::tests::loopback_index(), tx.clone());
        let (tun, peer) = crate::proxy_test_support::tun_pair();
        let weak_tun = Arc::downgrade(&tun);
        let health = HealthCounters::default();
        let (main_tx, _main_rx) = packet_queue::channel(8, health.main_budget.clone(), "test");
        let cfg = dodo_core::Config::example();
        let engine = dodo_core::RuleEngine::from_config(&cfg).unwrap();
        let delivery = DeliveryHandle::from_parts(cfg, engine, None);
        delivery.set_mode(dodo_core::Mode::Rule);
        let pump = tokio::spawn(async move {
            tokio::select! {
                r = tun_dispatch_loop(tun.clone(), main_tx, delivery, None, Some(relay), tx, None, health, None) => r,
                r = write_direct_replies(tun, rx) => r,
            }
        });
        let mut endpoints = Vec::new();
        let result = tokio::time::timeout(Duration::from_secs(2), async {
            let mut buf = [0; 256];
            for port in [40001u16, 40002] {
                let packet = build_udp_v4(&UdpV4Packet {
                    src: Ipv4Addr::new(10, 8, 0, 2),
                    dst: Ipv4Addr::LOCALHOST,
                    src_port: port,
                    dst_port: target.local_addr().unwrap().port(),
                    payload: port.to_be_bytes().to_vec(),
                })
                .unwrap();
                peer.send(&crate::tun_io::prefix_af_header(&packet).unwrap())
                    .await
                    .unwrap();
                let (n, from) = target.recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], &port.to_be_bytes());
                endpoints.push((port, from));
            }
            // Both mappings exist before either response. Interleave twice.
            for _ in 0..2 {
                for &(port, endpoint) in &endpoints {
                    target.send_to(&port.to_be_bytes(), endpoint).await.unwrap();
                    let n = peer.recv(&mut buf).await.unwrap();
                    let packet =
                        parse_udp_v4(crate::tun_io::strip_af_header(&buf[..n]).unwrap()).unwrap();
                    assert_eq!(packet.dst, Ipv4Addr::new(10, 8, 0, 2));
                    assert_eq!(packet.dst_port, port, "reply delivered to another source");
                    assert_eq!(packet.payload, port.to_be_bytes());
                }
            }
        })
        .await;
        pump.abort();
        let _ = pump.await;
        result.unwrap();
        assert!(weak_tun.upgrade().is_none(), "UDP receiver retained TUN");
        assert_ne!(endpoints[0].1, endpoints[1].1);
        for (_, endpoint) in endpoints {
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if let Ok(socket) =
                        std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, endpoint.port()))
                    {
                        drop(socket);
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("aborting pump did not release UDP socket");
        }
    }

    fn pipe_nonblocking() -> (OwnedFd, OwnedFd) {
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        for fd in [&r, &w] {
            let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
            unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) };
        }
        (r, w)
    }

    async fn hang_readable(fd: Arc<AsyncFd<OwnedFd>>) {
        loop {
            let mut guard = fd.readable().await.expect("readable");
            let _ = guard.try_io(|_| -> std::io::Result<()> {
                Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
            });
        }
    }

    /// Regression: abort + await of a select!-based pump must close the FD.
    /// Nested tokio::spawn children used to detach on abort and leak utuns.
    #[tokio::test]
    async fn select_abort_awaits_close_fd() {
        let (r, w) = pipe_nonblocking();
        // Keep write end open so the read end is not always-ready (EOF busy-loop).
        let raw = r.as_raw_fd();
        let afd = Arc::new(AsyncFd::new(r).expect("AsyncFd"));

        let handle = tokio::spawn({
            let a = hang_readable(Arc::clone(&afd));
            let b = hang_readable(Arc::clone(&afd));
            async move {
                tokio::select! {
                    _ = a => {},
                    _ = b => {},
                }
            }
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        handle.abort();
        let _ = handle.await;
        drop(afd);
        drop(w);

        let rc = unsafe { libc::fcntl(raw, libc::F_GETFD) };
        assert!(
            rc < 0,
            "expected FD closed after select abort+await, fcntl={rc}"
        );
    }

    #[test]
    fn traffic_counters_start_at_zero() {
        let t = TrafficCounters::default();
        assert_eq!(t.snapshot(), (0, 0));
        t.up.fetch_add(42, Ordering::Relaxed);
        t.down.fetch_add(7, Ordering::Relaxed);
        assert_eq!(t.snapshot(), (42, 7));
    }
}
