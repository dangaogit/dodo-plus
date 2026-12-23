//! Bounded per-flow QUIC streams for PROXY TCP. Admission never awaits I/O.
//! Pending opens count toward the cap. Capacity rejects new flows rather than
//! evicting live TCP connections; TCP never falls back to the shared main stream.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use dodo_core::ipv4_tcp::{TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN, TcpV4Packet, build_tcp_v4};
use dodo_core::tunnel_frame::FRAME_TYPE_IP;
use dodo_transport::{Connection, RecvStream, SendStream};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{debug, warn};

use crate::health::HealthCounters;
use crate::packet_queue::{self, Packet, PacketSender, SendOutcome};
use crate::tun_io::TunDevice;
use crate::tunnel;

#[cfg(all(test, unix))]
const FLOW_Q: usize = 64;
#[cfg(all(test, unix))]
const FLOW_BUDGET: usize = crate::health::PROXY_BUDGET_TOTAL;
const OPEN_WAIT: Duration = Duration::from_secs(10);
const HALF_CLOSE_IDLE: Duration = Duration::from_secs(120);
const SWEEP_INTERVAL: Duration = Duration::from_secs(8);

pub fn per_flow_enabled() -> bool {
    !matches!(std::env::var("DODO_PER_FLOW_STREAM"), Ok(v) if v == "0" || v.eq_ignore_ascii_case("false") || v.eq_ignore_ascii_case("off"))
}

#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq)]
pub struct TcpFlowKey {
    pub src: Ipv4Addr,
    pub sport: u16,
    pub dst: Ipv4Addr,
    pub dport: u16,
}

// Normalized fields used by the atomic lifetime/reset bookkeeping.
#[derive(Clone, Copy)]
struct TcpHeader {
    key: TcpFlowKey,
    seq: u32,
    ack: u32,
    flags: u8,
    payload_len: u32,
}

impl TcpHeader {
    fn parse(packet: &[u8]) -> Option<Self> {
        let p = dodo_core::ipv4_tcp::view_tcp_v4(packet).ok()?;
        Some(Self {
            key: TcpFlowKey {
                src: p.src,
                dst: p.dst,
                sport: p.src_port,
                dport: p.dst_port,
            },
            seq: p.seq,
            ack: p.ack,
            flags: p.flags,
            payload_len: p.payload.len() as u32,
        })
    }
}

pub fn tcp_flow_key(packet: &[u8]) -> Option<TcpFlowKey> {
    TcpHeader::parse(packet).map(|p| p.key)
}

pub fn ipv4_is_tcp(packet: &[u8]) -> bool {
    packet.len() >= 20 && packet[0] >> 4 == 4 && packet[9] == 6
}

/// A reset acceptable to the application: ACK-bearing segments supply RCV.NXT.
/// Never answer a reset with another reset.
pub fn reset_for(packet: &[u8]) -> Option<Vec<u8>> {
    let p = TcpHeader::parse(packet)?;
    ResetSeed::from_header(p).build(p.key)
}

/// The normalized RST needs one 32-bit sequence and a two-bit kind. Packing both
/// into one atomic prevents a worker from observing fields from different packets.
#[derive(Clone, Copy)]
struct ResetSeed(u64);
impl ResetSeed {
    fn from_header(p: TcpHeader) -> Self {
        if p.flags & TCP_RST != 0 {
            return Self(0);
        }
        if p.flags & TCP_ACK != 0 {
            return Self((1u64 << 32) | u64::from(p.ack));
        }
        let ack = p
            .seq
            .wrapping_add(p.payload_len)
            .wrapping_add(u32::from(p.flags & TCP_SYN != 0))
            .wrapping_add(u32::from(p.flags & TCP_FIN != 0));
        Self((2u64 << 32) | u64::from(ack))
    }
    fn build(self, key: TcpFlowKey) -> Option<Vec<u8>> {
        let (seq, ack, flags) = match self.0 >> 32 {
            1 => (self.0 as u32, 0, TCP_RST),
            2 => (0, self.0 as u32, TCP_RST | TCP_ACK),
            _ => return None,
        };
        build_tcp_v4(&TcpV4Packet {
            src: key.dst,
            dst: key.src,
            src_port: key.dport,
            dst_port: key.sport,
            seq,
            ack,
            flags,
            window: 0,
            payload: vec![],
        })
        .ok()
    }
}

struct FlowState {
    key: TcpFlowKey,
    clock: Instant,
    last_activity_ns: AtomicU64,
    pending_packets: AtomicUsize,
    reset_seed: AtomicU64,
    lifetime: Mutex<TcpLifetime>,
}
impl FlowState {
    fn new(p: TcpHeader) -> Self {
        Self {
            key: p.key,
            clock: Instant::now(),
            last_activity_ns: AtomicU64::new(0),
            pending_packets: AtomicUsize::new(1),
            reset_seed: AtomicU64::new(ResetSeed::from_header(p).0),
            lifetime: Mutex::new(TcpLifetime::default()),
        }
    }
    fn touch(&self) {
        let nanos = self.clock.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        self.last_activity_ns.fetch_max(nanos, Ordering::Relaxed);
    }
    fn silent(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.clock)
            .as_nanos()
            .saturating_sub(u128::from(self.last_activity_ns.load(Ordering::Relaxed)))
            >= HALF_CLOSE_IDLE.as_nanos()
    }
    fn reset(&self) -> Option<Vec<u8>> {
        ResetSeed(self.reset_seed.load(Ordering::Acquire)).build(self.key)
    }
}

struct FlowSlot {
    tx: PacketSender,
    state: Arc<FlowState>,
    task: JoinHandle<()>,
}

impl Drop for FlowSlot {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Track FIN acknowledgement in each direction, not just the first FIN.
#[derive(Default)]
struct TcpLifetime {
    pending_reply: bool,
    local_fin: Option<u32>,
    remote_fin: Option<u32>,
    local_ack: Option<u32>,
    remote_ack: Option<u32>,
    reset: bool,
}

impl TcpLifetime {
    fn observe(&mut self, packet: &[u8], upstream: bool) {
        let Some(p) = TcpHeader::parse(packet) else {
            return;
        };
        if p.flags & TCP_RST != 0 {
            self.reset = true;
        }
        let end = p.seq.wrapping_add(p.payload_len).wrapping_add(1);
        if p.flags & TCP_FIN != 0 {
            if upstream {
                self.local_fin = Some(end);
            } else {
                self.remote_fin = Some(end);
            }
        }
        if p.flags & TCP_ACK != 0 {
            let ack = if upstream {
                &mut self.local_ack
            } else {
                &mut self.remote_ack
            };
            if ack.is_none_or(|old| (p.ack.wrapping_sub(old) as i32) >= 0) {
                *ack = Some(p.ack);
            }
        }
    }

    fn complete(&self) -> bool {
        let acknowledged = |fin: Option<u32>, ack: Option<u32>| {
            fin.zip(ack)
                .is_some_and(|(fin, ack)| (ack.wrapping_sub(fin) as i32) >= 0)
        };
        self.reset
            || (acknowledged(self.local_fin, self.remote_ack)
                && acknowledged(self.remote_fin, self.local_ack))
    }
}

pub struct FlowMux {
    conn: Connection,
    tun: Arc<TunDevice>,
    bytes_down: Arc<AtomicU64>,
    bytes_up: Arc<AtomicU64>,
    replies: mpsc::Sender<Vec<u8>>,
    inner: Mutex<HashMap<TcpFlowKey, FlowSlot>>,
    budget: Arc<Semaphore>,
    cap_drops: Arc<AtomicU64>,
    max_flows: usize,
    open_wait: Duration,
    health: HealthCounters,
}

impl FlowMux {
    pub fn contains(&self, key: &TcpFlowKey) -> bool {
        self.inner
            .lock()
            .expect("flow mux")
            .get(key)
            .is_some_and(|slot| !slot.task.is_finished())
    }

    pub fn new(
        conn: Connection,
        tun: Arc<TunDevice>,
        bytes_down: Arc<AtomicU64>,
        bytes_up: Arc<AtomicU64>,
        replies: mpsc::Sender<Vec<u8>>,
    ) -> Self {
        Self::with_health(
            conn,
            tun,
            bytes_down,
            bytes_up,
            replies,
            HealthCounters::default(),
        )
    }

    pub fn with_health(
        conn: Connection,
        tun: Arc<TunDevice>,
        bytes_down: Arc<AtomicU64>,
        bytes_up: Arc<AtomicU64>,
        replies: mpsc::Sender<Vec<u8>>,
        health: HealthCounters,
    ) -> Self {
        Self {
            conn,
            tun,
            bytes_down,
            bytes_up,
            replies,
            inner: Mutex::new(HashMap::new()),
            budget: health.proxy_budget.clone(),
            cap_drops: health.proxy_flow_cap_drops.clone(),
            max_flows: health.limits.proxy_flows as usize,
            open_wait: OPEN_WAIT,
            health,
        }
    }

    /// Reap finished workers and silent FIN-bearing flows. An established flow
    /// without a FIN is never eligible solely because it has been idle.
    pub fn sweep(&self) {
        let mut flows = self.inner.lock().expect("flow mux");
        let now = Instant::now();
        let before = flows.len();
        flows.retain(|_, slot| {
            if slot.task.is_finished() {
                return false;
            }
            let state = slot.state.lifetime.lock().expect("TCP lifetime");
            if slot.state.pending_packets.load(Ordering::Acquire) != 0 || state.pending_reply {
                return true;
            }
            let silent_fin = (state.local_fin.is_some() || state.remote_fin.is_some())
                && !state.complete()
                && slot.state.silent(now);
            if !silent_fin {
                return true;
            }
            // Queue the application RST before FlowSlot::drop aborts the worker.
            // Backpressure must defer collection, never silently kill the flow.
            let Some(rst) = slot.state.reset() else {
                return true;
            };
            self.replies.try_send(rst).is_err()
        });
        self.health
            .proxy_flows
            .fetch_sub((before - flows.len()) as u64, Ordering::Relaxed);
    }

    fn reap_finished(&self, flows: &mut HashMap<TcpFlowKey, FlowSlot>) {
        let before = flows.len();
        flows.retain(|_, slot| !slot.task.is_finished());
        self.health
            .proxy_flows
            .fetch_sub((before - flows.len()) as u64, Ordering::Relaxed);
    }

    pub async fn sweep_loop(&self) {
        let mut tick = tokio::time::interval(SWEEP_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            self.sweep();
        }
    }

    pub fn try_send_tcp(&self, packet: &[u8]) -> SendOutcome {
        let Some(header) = TcpHeader::parse(packet) else {
            return SendOutcome::Closed;
        };
        let key = header.key;
        let mut flows = self.inner.lock().expect("flow mux");
        if flows.get(&key).is_some_and(|slot| slot.task.is_finished()) {
            flows.remove(&key);
            self.health.proxy_flows.fetch_sub(1, Ordering::Relaxed);
        }
        if let Some(slot) = flows.get(&key) {
            // Save the latest application receive sequence even on queue overflow,
            // and count ACKs/retransmits as liveness even before the worker runs.
            // Never advance FIN/ACK completion for an unforwarded packet.
            slot.state
                .reset_seed
                .store(ResetSeed::from_header(header).0, Ordering::Release);
            slot.state.touch();
            // Reserve before publishing: a worker on another runtime thread may
            // consume the packet as soon as try_send succeeds.
            slot.state.pending_packets.fetch_add(1, Ordering::AcqRel);
            let outcome = slot.tx.try_send(packet);
            if outcome != SendOutcome::Queued {
                slot.state.pending_packets.fetch_sub(1, Ordering::Release);
            }
            return outcome;
        }
        if header.flags & (TCP_SYN | TCP_ACK | TCP_RST) != TCP_SYN {
            if let Some(rst) = reset_for(packet) {
                let _ = self.replies.try_send(rst);
            }
            return SendOutcome::Closed;
        }
        if flows.len() >= self.max_flows {
            // Only new SYN admission at capacity pays for a full scan.
            self.reap_finished(&mut flows);
        }
        if flows.len() >= self.max_flows {
            let dropped = self.cap_drops.fetch_add(1, Ordering::Relaxed) + 1;
            if dropped.is_power_of_two() {
                let stats = self.conn.quic_stats();
                warn!(
                    dropped,
                    connection_id = self.conn.stable_id(),
                    flows = flows.len(),
                    max_flows = self.max_flows,
                    budget_available = self.budget.available_permits(),
                    transport = %self.conn.mode(),
                    udp_tx = ?stats.as_ref().map(|s| s.udp_tx.datagrams),
                    udp_rx = ?stats.as_ref().map(|s| s.udp_rx.datagrams),
                    lost_packets = ?stats.as_ref().map(|s| s.path.lost_packets),
                    streams_blocked_bidi = ?stats.as_ref().map(|s| s.frame_tx.streams_blocked_bidi),
                    "[DODO-DIAG] PROXY flow cap; new SYN dropped"
                );
            }
            return SendOutcome::Full;
        }
        let (tx, rx) = packet_queue::channel_with_dropped(
            self.health.limits.proxy_queue_packets as usize,
            self.budget.clone(),
            "per-flow",
            self.health.proxy_packet_drops.clone(),
            None,
        );
        let outcome = tx.try_send(packet);
        if outcome != SendOutcome::Queued {
            return outcome;
        }
        let state = Arc::new(FlowState::new(header));
        let task = tokio::spawn(run_flow(
            if key.dport == 53 {
                self.conn.control_connection().clone()
            } else {
                self.conn.clone()
            },
            self.tun.clone(),
            rx,
            state.clone(),
            self.bytes_up.clone(),
            self.bytes_down.clone(),
            self.replies.clone(),
            self.open_wait,
        ));
        flows.insert(key, FlowSlot { tx, state, task });
        self.health.proxy_flows.fetch_add(1, Ordering::Relaxed);
        outcome
    }
}

impl Drop for FlowMux {
    fn drop(&mut self) {
        if let Ok(flows) = self.inner.get_mut() {
            self.health
                .proxy_flows
                .fetch_sub(flows.len() as u64, Ordering::Relaxed);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_flow(
    conn: Connection,
    tun: Arc<TunDevice>,
    rx: mpsc::Receiver<Packet>,
    state: Arc<FlowState>,
    bytes_up: Arc<AtomicU64>,
    bytes_down: Arc<AtomicU64>,
    replies: mpsc::Sender<Vec<u8>>,
    open_wait: Duration,
) {
    let started = Instant::now();
    let mut stage = "open_bi";
    let result = async {
        let (send, recv) = tokio::time::timeout(open_wait, conn.open_bi())
            .await
            .context("PROXY open_bi credit wait timed out")?
            .context("PROXY open_bi failed")?;
        stage = "relay";
        // Sibling futures: either failure closes both halves. No detached children.
        tokio::select! {
            r = flow_send_loop(send, rx, state.clone(), bytes_up) => r.context("PROXY send"),
            r = flow_recv_loop(tun, recv, state.clone(), bytes_down) => r.context("PROXY receive"),
        }
    }
    .await;
    if let Err(e) = result {
        // One connection close can terminate many workers; the session watcher
        // records its reason once, so don't bury it under identical warnings.
        if conn.close_reason().is_none() {
            warn!(connection_id = conn.stable_id(), stage,
                lifetime_ms = started.elapsed().as_millis() as u64,
                error = %format!("{e:#}"), "[DODO-DIAG] PROXY flow closed");
        }
        let rst = state.reset();
        if let Some(rst) = rst {
            let _ = replies.try_send(rst);
        }
    }
}

async fn flow_send_loop(
    mut send: SendStream,
    mut rx: mpsc::Receiver<Packet>,
    state: Arc<FlowState>,
    bytes_up: Arc<AtomicU64>,
) -> anyhow::Result<()> {
    while let Some(pkt) = rx.recv().await {
        tunnel::send_ip_bytes_framed(&mut send, pkt.bytes.clone(), false, false).await?;
        bytes_up.fetch_add(pkt.bytes.len() as u64, Ordering::Relaxed);
        let mut lifetime = state.lifetime.lock().expect("TCP lifetime");
        lifetime.observe(&pkt.bytes, true);
        state.touch();
        // Release this packet's budget before exposing the flow as idle to GC.
        drop(pkt);
        state.pending_packets.fetch_sub(1, Ordering::Release);
        if lifetime.complete() {
            break;
        }
    }
    send.finish()?;
    Ok(())
}

async fn flow_recv_loop(
    tun: Arc<TunDevice>,
    mut recv: RecvStream,
    state: Arc<FlowState>,
    bytes_down: Arc<AtomicU64>,
) -> anyhow::Result<()> {
    let mut recv_buf = bytes::BytesMut::new();
    loop {
        let (ty, body) = tunnel::read_one_frame(&mut recv, &mut recv_buf).await?;
        if ty != FRAME_TYPE_IP {
            debug!(ty, "per-flow: ignore non-IP frame");
            continue;
        }
        {
            let mut lifetime = state.lifetime.lock().expect("TCP lifetime");
            state.touch();
            lifetime.pending_reply = true;
        }
        tun.write_l3(&body).await?;
        bytes_down.fetch_add(body.len() as u64, Ordering::Relaxed);
        let mut lifetime = state.lifetime.lock().expect("TCP lifetime");
        lifetime.observe(&body, false);
        state.touch();
        lifetime.pending_reply = false;
        if lifetime.complete() {
            return Ok(());
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::proxy_test_support::{quic_pair, syn, tun_pair};
    use dodo_core::ipv4_tcp::parse_tcp_v4;

    /// Exercise admission and real QUIC/TUN packets, with only the clock faked.
    struct TestFlow {
        _client: quinn::Endpoint,
        _server: quinn::Endpoint,
        mux: Arc<FlowMux>,
        peer: tokio::net::UnixDatagram,
        reply_tx: mpsc::Sender<Vec<u8>>,
        resets: mpsc::Receiver<Vec<u8>>,
        send: SendStream,
        recv: RecvStream,
        up: TcpV4Packet,
        down: TcpV4Packet,
    }

    impl TestFlow {
        async fn new() -> Self {
            let (client, server, conn, server_conn) = quic_pair(4).await;
            let (tun, peer) = tun_pair();
            let (replies, resets) = mpsc::channel(1);
            let reply_tx = replies.clone();
            let mut mux = FlowMux::new(
                conn,
                tun,
                Arc::new(AtomicU64::new(0)),
                Arc::new(AtomicU64::new(0)),
                replies,
            );
            mux.max_flows = 1;
            assert_eq!(mux.try_send_tcp(&syn(40000)), SendOutcome::Queued);
            let (send, mut recv) = server_conn.accept_bi().await.unwrap();
            tunnel::read_one_frame(&mut recv, &mut bytes::BytesMut::new())
                .await
                .unwrap();
            let mut up = parse_tcp_v4(&syn(40000)).unwrap();
            up.seq = 124;
            up.ack = 901;
            up.flags = TCP_ACK;
            let down = TcpV4Packet {
                src: up.dst,
                dst: up.src,
                src_port: up.dst_port,
                dst_port: up.src_port,
                seq: 900,
                ack: 124,
                flags: TCP_SYN | TCP_ACK,
                window: 65535,
                payload: vec![],
            };
            let mut flow = Self {
                _client: client,
                _server: server,
                mux: Arc::new(mux),
                peer,
                reply_tx,
                resets,
                send,
                recv,
                up,
                down,
            };
            flow.receive().await;
            flow.transmit().await;
            flow.down.seq = 901;
            flow.down.flags = TCP_ACK;
            flow
        }

        async fn transmit(&mut self) {
            let packet = build_tcp_v4(&self.up).unwrap();
            assert_eq!(self.mux.try_send_tcp(&packet), SendOutcome::Queued);
            let (_, forwarded) =
                tunnel::read_one_frame(&mut self.recv, &mut bytes::BytesMut::new())
                    .await
                    .unwrap();
            assert_eq!(forwarded, packet);
            tokio::task::yield_now().await;
        }

        async fn receive(&mut self) {
            let packet = build_tcp_v4(&self.down).unwrap();
            tunnel::send_ip_frame(&mut self.send, &packet)
                .await
                .unwrap();
            let mut raw = [0u8; 2048];
            let n = self.peer.recv(&mut raw).await.unwrap();
            assert_eq!(&raw[4..n], packet.as_slice());
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn finished_slot_on_hot_path_is_replaced_by_new_syn() {
        let mut flow = TestFlow::new().await;
        flow.send.reset(0u32.into()).unwrap();
        flow.resets.recv().await.unwrap();
        tokio::task::yield_now().await;
        assert_eq!(flow.mux.try_send_tcp(&syn(40000)), SendOutcome::Queued);
        assert_eq!(flow.mux.health.snapshot(true).proxy_flows, 1);
    }

    #[tokio::test]
    async fn finished_slot_non_syn_gets_rst() {
        let mut flow = TestFlow::new().await;
        flow.send.reset(0u32.into()).unwrap();
        flow.resets.recv().await.unwrap();
        tokio::task::yield_now().await;
        assert_eq!(
            flow.mux.try_send_tcp(&build_tcp_v4(&flow.up).unwrap()),
            SendOutcome::Closed
        );
        let rst = parse_tcp_v4(&flow.resets.try_recv().unwrap()).unwrap();
        assert_eq!((rst.seq, rst.flags), (flow.up.ack, TCP_RST));
        assert_eq!(flow.mux.health.snapshot(true).proxy_flows, 0);
    }

    #[tokio::test]
    async fn capacity_reaps_finished_before_rejecting_syn() {
        let mut flow = TestFlow::new().await;
        flow.send.reset(0u32.into()).unwrap();
        flow.resets.recv().await.unwrap();
        tokio::task::yield_now().await;
        assert_eq!(flow.mux.try_send_tcp(&syn(40001)), SendOutcome::Queued);
        assert_eq!(flow.mux.health.snapshot(true).proxy_flows, 1);
    }

    #[tokio::test]
    async fn silent_half_close_resets_after_120_seconds_and_releases_capacity() {
        let mut flow = TestFlow::new().await;
        flow.up.flags |= TCP_FIN;
        flow.transmit().await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(119)).await;
        flow.mux.sweep();
        assert!(flow.resets.try_recv().is_err());
        assert_eq!(flow.mux.try_send_tcp(&syn(40001)), SendOutcome::Full);

        tokio::time::advance(Duration::from_secs(1)).await;
        flow.mux.sweep();
        let rst = parse_tcp_v4(&flow.resets.try_recv().expect("silent FIN must reset")).unwrap();
        assert_eq!(
            (rst.src_port, rst.dst_port, rst.seq, rst.flags),
            (443, 40000, 901, TCP_RST)
        );
        assert_eq!(flow.mux.health.snapshot(true).proxy_flows, 0);
        tokio::task::yield_now().await;
        assert_eq!(flow.mux.budget.available_permits(), FLOW_BUDGET);
        assert_eq!(flow.mux.try_send_tcp(&syn(40001)), SendOutcome::Queued);
    }

    #[tokio::test]
    async fn admitted_ack_keeps_half_close_alive_before_worker_runs() {
        let mut flow = TestFlow::new().await;
        flow.up.flags |= TCP_FIN;
        flow.transmit().await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(120)).await;
        flow.up.flags = TCP_ACK;
        flow.up.seq += 1;
        let ack = build_tcp_v4(&flow.up).unwrap();
        assert_eq!(flow.mux.try_send_tcp(&ack), SendOutcome::Queued);
        // No await: the worker has not had a chance to forward this live ACK.
        flow.mux.sweep();
        assert!(flow.resets.try_recv().is_err(), "admitted ACK is activity");
        let (_, forwarded) = tunnel::read_one_frame(&mut flow.recv, &mut bytes::BytesMut::new())
            .await
            .unwrap();
        assert_eq!(forwarded, ack);
    }

    #[tokio::test]
    async fn periodic_sweep_reaps_finished_workers_without_new_packets() {
        let mut flow = TestFlow::new().await;
        tokio::time::pause();
        let mux = flow.mux.clone();
        let sweeper = tokio::spawn(async move { mux.sweep_loop().await });
        tokio::task::yield_now().await;
        flow.send.reset(0u32.into()).unwrap();
        flow.resets
            .recv()
            .await
            .expect("failed stream resets the app");
        tokio::time::advance(Duration::from_secs(8)).await;
        tokio::task::yield_now().await;
        assert_eq!(flow.mux.health.snapshot(true).proxy_flows, 0);
        sweeper.abort();
        let _ = sweeper.await;
    }

    #[tokio::test]
    async fn half_close_ack_and_payload_in_either_direction_restart_silence_window() {
        for upstream in [true, false] {
            for payload in [vec![], b"still alive".to_vec()] {
                let mut flow = TestFlow::new().await;
                // FIN the opposite direction so payload remains legal TCP.
                if upstream {
                    flow.down.flags |= TCP_FIN;
                    flow.receive().await;
                    flow.up.ack = 902;
                } else {
                    flow.up.flags |= TCP_FIN;
                    flow.transmit().await;
                    flow.down.ack = 125;
                }
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(119)).await;
                // The packet crosses real loopback sockets. While waiting for
                // readiness a paused runtime can auto-advance to QUIC timers,
                // consuming the one-second margin before the sweep below.
                tokio::time::resume();
                if upstream {
                    flow.up.payload = payload;
                    flow.transmit().await;
                } else {
                    flow.down.payload = payload;
                    flow.receive().await;
                }
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(119)).await;
                flow.mux.sweep();
                assert!(
                    flow.resets.try_recv().is_err(),
                    "live direction must survive"
                );
                assert_eq!(flow.mux.try_send_tcp(&syn(40001)), SendOutcome::Full);
                tokio::time::advance(Duration::from_secs(1)).await;
                flow.mux.sweep();
                let reset = flow
                    .resets
                    .try_recv()
                    .expect("120s silence must collect either FIN direction");
                assert_eq!(parse_tcp_v4(&reset).unwrap().flags, TCP_RST);
                tokio::time::resume();
            }
        }
    }

    #[tokio::test]
    async fn established_idle_flow_is_not_collected_and_can_resume_payload() {
        let mut flow = TestFlow::new().await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(3600)).await;
        flow.mux.sweep();
        assert!(flow.resets.try_recv().is_err());
        assert_eq!(flow.mux.try_send_tcp(&syn(40001)), SendOutcome::Full);
        flow.up.payload = b"resume upload".to_vec();
        flow.transmit().await;
        flow.down.payload = b"resume download".to_vec();
        flow.receive().await;
    }

    #[tokio::test]
    async fn full_reset_queue_defers_half_close_collection() {
        let mut flow = TestFlow::new().await;
        flow.up.flags |= TCP_FIN;
        flow.transmit().await;
        let queued_reply = syn(55555);
        flow.reply_tx.try_send(queued_reply.clone()).unwrap();
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(120)).await;
        flow.mux.sweep();
        assert_eq!(flow.mux.health.snapshot(true).proxy_flows, 1);
        assert_eq!(flow.mux.try_send_tcp(&syn(40001)), SendOutcome::Full);
        assert_eq!(flow.resets.try_recv().unwrap(), queued_reply);
        flow.mux.sweep();
        let reset = flow
            .resets
            .try_recv()
            .expect("retry must enqueue RST before reclaiming");
        assert_eq!(parse_tcp_v4(&reset).unwrap().flags, TCP_RST);
        assert_eq!(flow.mux.health.snapshot(true).proxy_flows, 0);
    }

    #[tokio::test]
    async fn queued_and_inflight_payload_prevents_half_close_collection() {
        for packets in [1, 2] {
            let mut flow = TestFlow::new().await;
            flow.down.flags |= TCP_FIN;
            flow.receive().await;
            flow.up.ack = 902;
            // Exceeds the test peer's 1 KiB stream window; its send must stall.
            flow.up.payload = vec![7; 8192];
            let packet = build_tcp_v4(&flow.up).unwrap();
            for _ in 0..packets {
                assert_eq!(flow.mux.try_send_tcp(&packet), SendOutcome::Queued);
            }
            // Observe the first byte on the wire: the first packet is in flight,
            // while the optional second packet is still queued behind it.
            let mut first = [0u8; 1];
            flow.recv.read_exact(&mut first).await.unwrap();
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(120)).await;
            flow.mux.sweep();
            assert!(
                flow.resets.try_recv().is_err(),
                "pending bytes must protect the flow"
            );
            let mut buf = bytes::BytesMut::from(first.as_slice());
            for _ in 0..packets {
                let (_, forwarded) = tunnel::read_one_frame(&mut flow.recv, &mut buf)
                    .await
                    .unwrap();
                assert_eq!(forwarded, packet);
            }
            tokio::task::yield_now().await;
            assert_eq!(flow.mux.health.snapshot(true).proxy_budget_used, 0);
            tokio::time::resume();
        }
    }

    #[tokio::test]
    async fn downstream_waiting_for_tun_is_not_collected() {
        use tokio::io::AsyncReadExt;
        let (_client, _server, conn, server_conn) = quic_pair(4).await;
        // A stream pair supplies portable WouldBlock backpressure. Darwin's
        // Unix datagram pair returns ENOBUFS instead, which ends the worker.
        let (tun_fd, peer_fd) = std::os::unix::net::UnixStream::pair().unwrap();
        peer_fd.set_nonblocking(true).unwrap();
        let tun = Arc::new(TunDevice::new(tun_fd.into()).unwrap());
        let mut peer = tokio::net::UnixStream::from_std(peer_fd).unwrap();
        let (replies, mut resets) = mpsc::channel(1);
        let mux = FlowMux::new(
            conn,
            tun.clone(),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            replies,
        );
        assert_eq!(mux.try_send_tcp(&syn(40000)), SendOutcome::Queued);
        let (mut send, mut recv) = server_conn.accept_bi().await.unwrap();
        tunnel::read_one_frame(&mut recv, &mut bytes::BytesMut::new())
            .await
            .unwrap();
        let mut up = parse_tcp_v4(&syn(40000)).unwrap();
        up.seq = 124;
        up.ack = 901;
        up.flags = TCP_FIN | TCP_ACK;
        assert_eq!(
            mux.try_send_tcp(&build_tcp_v4(&up).unwrap()),
            SendOutcome::Queued
        );
        tunnel::read_one_frame(&mut recv, &mut bytes::BytesMut::new())
            .await
            .unwrap();
        let filler = syn(55555);
        let mut filled = 0;
        // Fill the simulated TUN so a genuine downstream packet must wait.
        while let Ok(result) =
            tokio::time::timeout(Duration::from_millis(10), tun.write_l3(&filler)).await
        {
            result.unwrap();
            filled += 1;
            assert!(filled < 10000, "test TUN did not apply backpressure");
        }
        let down = TcpV4Packet {
            src: up.dst,
            dst: up.src,
            src_port: up.dst_port,
            dst_port: up.src_port,
            seq: 901,
            ack: 125,
            flags: TCP_ACK,
            window: 65535,
            payload: b"pending download".to_vec(),
        };
        let packet = build_tcp_v4(&down).unwrap();
        tunnel::send_ip_frame(&mut send, &packet).await.unwrap();
        send.finish().unwrap();
        if let dodo_transport::SendStream::Quic(send) = &send {
            send.stopped().await.unwrap();
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(120)).await;
        mux.sweep();
        assert!(
            resets.try_recv().is_err(),
            "TUN backpressure is not silence"
        );
        tokio::time::timeout(Duration::from_secs(1), async {
            let mut received = Vec::new();
            while !received.ends_with(&packet) {
                let mut raw = [0u8; 4096];
                let n = peer.read(&mut raw).await.unwrap();
                assert_ne!(n, 0);
                received.extend_from_slice(&raw[..n]);
            }
        })
        .await
        .expect("pending downstream packet must reach TUN");
    }

    #[test]
    fn tcp_flow_key_from_syn() {
        let packet = syn(40000);
        assert!(ipv4_is_tcp(&packet));
        let key = tcp_flow_key(&packet).unwrap();
        assert_eq!(key.src, Ipv4Addr::new(10, 8, 0, 2));
        assert_eq!(key.sport, 40000);
        assert_eq!(key.dst, Ipv4Addr::new(8, 8, 8, 8));
        assert_eq!(key.dport, 443);
    }

    #[test]
    fn udp_is_not_tcp() {
        let mut packet = syn(40000);
        packet[9] = 17;
        assert!(!ipv4_is_tcp(&packet));
    }

    #[test]
    fn per_flow_on_by_default() {
        if std::env::var("DODO_PER_FLOW_STREAM").is_err() {
            assert!(per_flow_enabled());
        }
    }

    #[tokio::test]
    async fn full_flow_queue_does_not_block_another_flow_and_drop_releases_budget() {
        let (_client, _server, conn, _server_conn) = quic_pair(0).await;
        let (tun, _peer) = tun_pair();
        let (replies, _rx) = mpsc::channel(8);
        let mux = FlowMux::new(
            conn,
            tun.clone(),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            replies,
        );
        let budget = mux.budget.clone();
        let packet = syn(40000);
        let key = tcp_flow_key(&packet).unwrap();
        assert!(!mux.contains(&key));
        for _ in 0..FLOW_Q {
            assert_eq!(mux.try_send_tcp(&packet), SendOutcome::Queued);
        }
        assert!(mux.contains(&key));
        assert_eq!(mux.try_send_tcp(&packet), SendOutcome::Full);
        assert_eq!(mux.try_send_tcp(&syn(40001)), SendOutcome::Queued);
        assert_eq!(
            budget.available_permits(),
            FLOW_BUDGET - (FLOW_Q + 1) * packet.len()
        );
        let weak = Arc::downgrade(&tun);
        drop(tun);
        drop(mux);
        tokio::time::timeout(Duration::from_millis(500), async {
            while weak.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("workers retained the TUN after mux drop");
        assert_eq!(budget.available_permits(), FLOW_BUDGET);
    }

    #[tokio::test]
    async fn capacity_preserves_existing_flows_instead_of_evicting() {
        let (_client, _server, conn, _server_conn) = quic_pair(0).await;
        let (tun, _peer) = tun_pair();
        let (replies, mut rx) = mpsc::channel(8);
        let mux = FlowMux::new(
            conn,
            tun,
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            replies,
        );
        // Product limit, independent of the implementation constant.
        for port in 1..=240 {
            assert_eq!(mux.try_send_tcp(&syn(port as u16)), SendOutcome::Queued);
        }
        assert_eq!(mux.try_send_tcp(&syn(300)), SendOutcome::Full);
        assert_eq!(mux.try_send_tcp(&syn(1)), SendOutcome::Queued);
        assert!(
            rx.try_recv().is_err(),
            "capacity must not reset an existing flow"
        );
    }

    #[tokio::test]
    async fn negotiated_capacity_accepts_1008_flows_and_keeps_existing_flows_when_full() {
        let (_client, _server, conn, _server_conn) = quic_pair(1024).await;
        let (tun, _peer) = tun_pair();
        let (replies, mut resets) = mpsc::channel(8);
        let limits = dodo_core::capacity::ClientCapacity::default().resolve(
            &dodo_core::capacity::Resources {
                memory_bytes: 8 * 1024 * 1024 * 1024,
                fd_soft: 256,
                fd_open: 32,
            },
            Some(&dodo_core::capacity::ServerCapabilities {
                max_tcp_channels: 0,
                features: Vec::new(),
                version: 1,
                max_bidi_streams: 1024,
                max_proxy_flows: 1008,
            }),
        );
        let health = HealthCounters::with_limits(limits);
        let mux = FlowMux::with_health(
            conn,
            tun,
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            replies,
            health.clone(),
        );
        for port in 1..=1008 {
            assert_eq!(mux.try_send_tcp(&syn(port)), SendOutcome::Queued);
        }
        assert_eq!(mux.try_send_tcp(&syn(1009)), SendOutcome::Full);
        assert_eq!(mux.try_send_tcp(&syn(1)), SendOutcome::Queued);
        assert!(resets.try_recv().is_err());
        assert_eq!(health.snapshot(true).proxy_flows, 1008);
        assert_eq!(health.snapshot(true).proxy_flows_max, 1008);
    }

    #[tokio::test]
    async fn open_timeout_resets_syn_and_frees_slot_for_retry() {
        let (_client, _server, conn, _server_conn) = quic_pair(0).await;
        let (tun, _peer) = tun_pair();
        let (replies, mut rx) = mpsc::channel(8);
        let mut mux = FlowMux::new(
            conn,
            tun,
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            replies,
        );
        mux.open_wait = Duration::from_millis(20);
        mux.max_flows = 1;
        assert_eq!(mux.try_send_tcp(&syn(40000)), SendOutcome::Queued);
        let reset = tokio::time::timeout(Duration::from_millis(500), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let p = parse_tcp_v4(&reset).unwrap();
        assert_eq!((p.seq, p.ack, p.flags), (0, 124, TCP_RST | TCP_ACK));
        assert_eq!((p.src_port, p.dst_port), (443, 40000));
        assert_eq!(mux.budget.available_permits(), FLOW_BUDGET);
        assert_eq!(mux.try_send_tcp(&syn(40001)), SendOutcome::Queued);
    }

    #[tokio::test]
    async fn unknown_established_segment_is_reset_not_reopened() {
        let (_client, _server, conn, _server_conn) = quic_pair(4).await;
        let (tun, _peer) = tun_pair();
        let (replies, mut rx) = mpsc::channel(8);
        let mux = FlowMux::new(
            conn,
            tun,
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            replies,
        );
        let mut p = parse_tcp_v4(&syn(40000)).unwrap();
        p.flags = TCP_ACK;
        p.ack = 9876;
        let packet = build_tcp_v4(&p).unwrap();
        assert_eq!(mux.try_send_tcp(&packet), SendOutcome::Closed);
        let reset = rx.try_recv().unwrap();
        let rst = parse_tcp_v4(&reset).unwrap();
        assert_eq!((rst.seq, rst.ack, rst.flags), (9876, 0, TCP_RST));
        p.flags = TCP_RST;
        assert_eq!(
            mux.try_send_tcp(&build_tcp_v4(&p).unwrap()),
            SendOutcome::Closed
        );
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn fin_tracking_tolerates_ack_observed_before_other_worker_records_fin() {
        let mut state = TcpLifetime::default();
        let mut p = parse_tcp_v4(&syn(40000)).unwrap();
        p.flags = TCP_FIN | TCP_ACK;
        p.seq = 100;
        p.ack = 501;
        // Receive task can observe the peer's FIN+ACK before the send task
        // resumes from write_all and records its FIN.
        state.observe(&build_tcp_v4(&p).unwrap(), false);
        p.seq = 500;
        p.ack = 101;
        state.observe(&build_tcp_v4(&p).unwrap(), true);
        assert!(
            state.complete(),
            "FIN acknowledgements must survive task scheduling order"
        );
    }

    #[tokio::test]
    async fn fin_exchange_finishes_stream_and_reclaims_capacity() {
        let (_client, _server, conn, server_conn) = quic_pair(4).await;
        let (tun, peer) = tun_pair();
        let (replies, mut resets) = mpsc::channel(8);
        let mut mux = FlowMux::new(
            conn,
            tun,
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            replies,
        );
        mux.max_flows = 1;
        assert_eq!(mux.try_send_tcp(&syn(40000)), SendOutcome::Queued);
        tokio::time::timeout(Duration::from_secs(1), async {
            let (mut send, mut recv) = server_conn.accept_bi().await.unwrap();
            let mut buf = bytes::BytesMut::new();
            let (_, syn_packet) = tunnel::read_one_frame(&mut recv, &mut buf).await.unwrap();
            let mut up = parse_tcp_v4(&syn_packet).unwrap();
            up.seq = 124;
            up.ack = 901;
            up.flags = TCP_FIN | TCP_ACK;
            assert_eq!(
                mux.try_send_tcp(&build_tcp_v4(&up).unwrap()),
                SendOutcome::Queued
            );
            tunnel::read_one_frame(&mut recv, &mut buf).await.unwrap();
            let down = TcpV4Packet {
                src: up.dst,
                dst: up.src,
                src_port: up.dst_port,
                dst_port: up.src_port,
                seq: 901,
                ack: 125,
                flags: TCP_FIN | TCP_ACK,
                window: 65535,
                payload: vec![],
            };
            tunnel::send_ip_frame(&mut send, &build_tcp_v4(&down).unwrap())
                .await
                .unwrap();
            let mut raw = [0u8; 2048];
            let n = peer.recv(&mut raw).await.unwrap();
            assert_eq!(parse_tcp_v4(&raw[4..n]).unwrap().flags, TCP_FIN | TCP_ACK);
            // A full cap still protects the closing flow until its final ACK.
            assert_eq!(mux.try_send_tcp(&syn(40001)), SendOutcome::Full);
            up.seq = 125;
            up.ack = 902;
            up.flags = TCP_ACK;
            assert_eq!(
                mux.try_send_tcp(&build_tcp_v4(&up).unwrap()),
                SendOutcome::Queued
            );
            let (_, ack) = tunnel::read_one_frame(&mut recv, &mut buf).await.unwrap();
            assert_eq!(parse_tcp_v4(&ack).unwrap().ack, 902);
            assert_eq!(
                recv.read(&mut raw).await.unwrap(),
                None,
                "closed TCP must finish QUIC send half"
            );
            assert_eq!(mux.try_send_tcp(&syn(40001)), SendOutcome::Queued);
            assert!(
                resets.try_recv().is_err(),
                "normal FIN completion must not synthesize RST"
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn peer_stream_reset_closes_both_workers_and_resets_application() {
        let (_client, _server, conn, server_conn) = quic_pair(4).await;
        let (tun, _peer) = tun_pair();
        let (replies, mut resets) = mpsc::channel(8);
        let mux = FlowMux::new(
            conn,
            tun,
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            replies,
        );
        assert_eq!(mux.try_send_tcp(&syn(40000)), SendOutcome::Queued);
        tokio::time::timeout(Duration::from_secs(1), async {
            let (mut send, mut recv) = server_conn.accept_bi().await.unwrap();
            tunnel::read_one_frame(&mut recv, &mut bytes::BytesMut::new())
                .await
                .unwrap();
            send.reset(0u32.into()).unwrap();
            let reset = resets.recv().await.unwrap();
            assert_eq!(parse_tcp_v4(&reset).unwrap().flags, TCP_RST | TCP_ACK);
            assert_eq!(mux.try_send_tcp(&syn(40000)), SendOutcome::Queued);
            assert_eq!(
                mux.budget.available_permits(),
                FLOW_BUDGET - syn(40000).len()
            );
        })
        .await
        .unwrap();
    }
}
