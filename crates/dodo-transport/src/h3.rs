//! Version-pinned HTTP/3 adapter. No h3 crate types escape this module.
mod burst;
mod recovery;
use super::*;
use crate::protected_datagram;
use ::h3::{ConnectionState, client, error::Code, server};
use h3_datagram::datagram_handler::HandleDatagramsExt;
use std::{
    future::Future,
    sync::atomic::AtomicU64,
    task::{Context as TaskContext, Poll, Waker},
};

type ServerStream = server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
type Accepted = (http::Request<()>, ServerStream);
pub struct H3Session {
    pub(crate) quic: quinn::Connection,
    sender: Option<Mutex<client::SendRequest<h3_quinn::OpenStreams, Bytes>>>,
    incoming: Mutex<mpsc::Receiver<Accepted>>,
    driver: tokio::task::AbortHandle,
    authority: String,
    datagrams: Arc<Datagrams>,
    pub(crate) authenticated: Arc<AtomicBool>,
    preauth_unmatched: Arc<AtomicUsize>,
}
type SettingsObserver =
    h3_datagram::datagram_handler::DatagramSender<h3_quinn::datagram::SendDatagramHandler, Bytes>;
struct Binding {
    id: u64,
    protected: bool,
    recovery: recovery::Recovery,
    pending: burst::Queue,
    committed: bool,
    send_open: bool,
    recv_open: bool,
}
struct Datagrams {
    settings: SettingsObserver,
    binding: std::sync::Mutex<Option<Binding>>,
    send_capacity: usize,
    runtime: tokio::runtime::Handle,
    stats: DatagramCounters,
}

/// Cumulative HTTP Datagram counters for one H3 connection, including after close.
/// Transmit counters measure acceptance by Quinn's send queue.
#[derive(Clone, Copy, Debug, Default)]
pub struct H3DatagramStats {
    pub original_attempts: u64,
    pub originals_admitted: u64,
    /// Final backpressure losses (unbuffered rejection, overflow or expiry).
    pub originals_blocked: u64,
    pub burst_queued: u64,
    pub burst_recovered: u64,
    pub burst_expired: u64,
    pub burst_cancelled: u64,
    pub burst_full: u64,
    pub pressure_buffer: u64,
    pub pressure_pacing: u64,
    pub last_pressure_unix_ms: u64,
    pub last_pressure_bytes: u64,
    pub originals_too_large: u64,
    pub protected_originals: u64,
    pub primary_fragments: u64,
    pub copy_frames: u64,
    pub logical_received: u64,
}

#[derive(Default)]
struct DatagramCounters {
    original_attempts: AtomicU64,
    originals_admitted: AtomicU64,
    originals_blocked: AtomicU64,
    burst_queued: AtomicU64,
    burst_recovered: AtomicU64,
    burst_expired: AtomicU64,
    burst_cancelled: AtomicU64,
    burst_full: AtomicU64,
    pressure_buffer: AtomicU64,
    pressure_pacing: AtomicU64,
    last_pressure_unix_ms: AtomicU64,
    last_pressure_bytes: AtomicU64,
    originals_too_large: AtomicU64,
    protected_originals: AtomicU64,
    primary_fragments: AtomicU64,
    copy_frames: AtomicU64,
    logical_received: AtomicU64,
}

impl DatagramCounters {
    fn snapshot(&self) -> H3DatagramStats {
        H3DatagramStats {
            original_attempts: self.original_attempts.load(Ordering::Relaxed),
            originals_admitted: self.originals_admitted.load(Ordering::Relaxed),
            originals_blocked: self.originals_blocked.load(Ordering::Relaxed),
            burst_queued: self.burst_queued.load(Ordering::Relaxed),
            burst_recovered: self.burst_recovered.load(Ordering::Relaxed),
            burst_expired: self.burst_expired.load(Ordering::Relaxed),
            burst_cancelled: self.burst_cancelled.load(Ordering::Relaxed),
            burst_full: self.burst_full.load(Ordering::Relaxed),
            pressure_buffer: self.pressure_buffer.load(Ordering::Relaxed),
            pressure_pacing: self.pressure_pacing.load(Ordering::Relaxed),
            last_pressure_unix_ms: self.last_pressure_unix_ms.load(Ordering::Relaxed),
            last_pressure_bytes: self.last_pressure_bytes.load(Ordering::Relaxed),
            originals_too_large: self.originals_too_large.load(Ordering::Relaxed),
            protected_originals: self.protected_originals.load(Ordering::Relaxed),
            primary_fragments: self.primary_fragments.load(Ordering::Relaxed),
            copy_frames: self.copy_frames.load(Ordering::Relaxed),
            logical_received: self.logical_received.load(Ordering::Relaxed),
        }
    }
}

// Admit at most roughly five milliseconds of paced datagrams, with room for
// one full packet. A fixed multi-MiB buffer otherwise adds seconds of latency
// when loss collapses cwnd. Fast local paths retain the physical buffer budget.
fn datagram_queue_budget(capacity: usize, packet: usize, cwnd: u64, rtt: Duration) -> usize {
    ((u128::from(cwnd) * 5_000 / rtt.as_micros().max(1))
        .max(packet as u128)
        .min(capacity as u128)) as usize
}

#[cfg(test)]
#[test]
fn datagram_admission_tracks_path_rate_without_exceeding_storage() {
    assert_eq!(
        datagram_queue_budget(2 * 1024 * 1024, 1200, 12000, Duration::from_millis(180)),
        1200
    );
    assert_eq!(
        datagram_queue_budget(2 * 1024 * 1024, 1200, 64000, Duration::from_millis(1)),
        320000
    );
    assert_eq!(
        datagram_queue_budget(65536, 1200, u64::MAX, Duration::ZERO),
        65536
    );
}
impl Datagrams {
    fn bind(
        self: &Arc<Self>,
        id: u64,
        protected: bool,
        committed: bool,
    ) -> Result<(Direction, Direction)> {
        let mut binding = self.binding.lock().unwrap();
        ensure!(
            binding.is_none(),
            "only one HTTP Datagram context per session"
        );
        *binding = Some(Binding {
            id,
            protected,
            recovery: recovery::Recovery::default(),
            pending: burst::Queue::default(),
            committed,
            send_open: true,
            recv_open: true,
        });
        Ok((
            Direction(self.clone(), true),
            Direction(self.clone(), false),
        ))
    }
}
struct Direction(Arc<Datagrams>, bool);
impl Direction {
    fn commit(&self) {
        if let Some(binding) = self.0.binding.lock().unwrap().as_mut() {
            binding.committed = true;
        }
    }
}
impl Drop for Direction {
    fn drop(&mut self) {
        let mut binding = self.0.binding.lock().unwrap();
        if let Some(active) = binding.as_mut() {
            if self.1 {
                active.send_open = false;
                active.pending.cancel(&self.0.stats);
                active.recovery.stop_sending();
            } else {
                active.recv_open = false;
            }
            if !active.committed && !active.send_open && !active.recv_open {
                *binding = None;
            }
        }
    }
}

impl Drop for H3Session {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

/// Future website fallback seam; request validation and unmatched stages share it.
pub fn on_unmatched_request(request: &http::Request<()>) -> (http::Response<()>, Bytes) {
    super::not_found_response(request)
}

const UDP_PROTECTION: http::HeaderName = http::HeaderName::from_static("dodo-udp-protection");

fn opted_into_udp_protection(headers: &http::HeaderMap) -> bool {
    let mut values = headers.get_all(UDP_PROTECTION).iter();
    values.next().is_some_and(|value| value == "?1") && values.next().is_none()
}

#[cfg(test)]
#[test]
fn udp_protection_requires_one_affirmative_header() {
    let mut headers = http::HeaderMap::new();
    assert!(!opted_into_udp_protection(&headers));
    for value in ["?0", "?1, ?1"] {
        headers.insert(UDP_PROTECTION, http::HeaderValue::from_static(value));
        assert!(!opted_into_udp_protection(&headers));
    }
    headers.insert(UDP_PROTECTION, http::HeaderValue::from_static("?1"));
    assert!(opted_into_udp_protection(&headers));
    headers.append(UDP_PROTECTION, http::HeaderValue::from_static("?1"));
    assert!(!opted_into_udp_protection(&headers));
}

fn request_kind(request: &http::Request<()>) -> Option<StreamKind> {
    if request.method() == http::Method::POST
        && request.uri().path() == "/dodo/v1/tcp"
        && request
            .headers()
            .get("content-type")
            .and_then(|h| h.to_str().ok())
            == Some("application/octet-stream")
        && request
            .headers()
            .get("x-dodo-close")
            .and_then(|h| h.to_str().ok())
            == Some("reason-v1")
    {
        let query = request.uri().query()?;
        if let Some(dst) = query.strip_prefix("dst=") {
            return dst.parse::<SocketAddrV4>().ok().map(StreamKind::Connect);
        }
        return parse_connect_host_query(query).map(StreamKind::ConnectHost);
    }
    StreamKind::from_request(request).filter(|kind| *kind != StreamKind::UdpLane)
}

pub async fn connect_h3(quic: quinn::Connection, authority: String) -> Result<Connection> {
    let (mut driver, sender) = client::builder()
        .enable_datagram(true)
        .max_field_section_size(8192)
        .send_grease(false)
        .build(h3_quinn::Connection::new(quic.clone()))
        .await?;
    let datagrams = Arc::new(Datagrams {
        settings: driver
            .get_datagram_sender(::h3::quic::StreamId::try_from(0u64).expect("stream zero")),
        binding: std::sync::Mutex::new(None),
        send_capacity: quic.datagram_send_buffer_space(),
        runtime: tokio::runtime::Handle::current(),
        stats: DatagramCounters::default(),
    });
    let task = tokio::spawn(async move {
        std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let (_, incoming) = mpsc::channel(1);
    Ok(Connection::H3(Arc::new(H3Session {
        quic,
        sender: Some(Mutex::new(sender)),
        incoming: Mutex::new(incoming),
        driver: task.abort_handle(),
        authority,
        datagrams,
        authenticated: Arc::new(AtomicBool::new(false)),
        preauth_unmatched: Arc::new(AtomicUsize::new(0)),
    })))
}

pub async fn accept_h3(quic: quinn::Connection, limits: Limits) -> Result<Connection> {
    let mut driver = server::builder()
        .enable_datagram(true)
        .max_field_section_size(8192)
        .send_grease(false)
        .build(h3_quinn::Connection::new(quic.clone()))
        .await?;
    let capacity = limits.max_streams.max(1) as usize;
    let (tx, incoming) = mpsc::channel(capacity);
    let datagrams = Arc::new(Datagrams {
        settings: driver
            .get_datagram_sender(::h3::quic::StreamId::try_from(0u64).expect("stream zero")),
        binding: std::sync::Mutex::new(None),
        send_capacity: quic.datagram_send_buffer_space(),
        runtime: tokio::runtime::Handle::current(),
        stats: DatagramCounters::default(),
    });
    let authenticated = Arc::new(AtomicBool::new(false));
    let preauth_unmatched = Arc::new(AtomicUsize::new(0));
    let driver_authenticated = authenticated.clone();
    let driver_preauth_unmatched = preauth_unmatched.clone();
    let driver_quic = quic.clone();
    let task = tokio::spawn(async move {
        // Header resolution is independent of the control/QPACK driver. Slow
        // request headers cannot stop SETTINGS or other requests from progressing.
        let mut requests = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = requests.join_next(), if !requests.is_empty() => {},
                request = driver.accept() => {
                    let Ok(Some(resolver)) = request else { break };
                    if requests.len() >= capacity { drop(resolver); continue; }
                    let tx = tx.clone();
                    let authenticated = driver_authenticated.clone();
                    let preauth_unmatched = driver_preauth_unmatched.clone();
                    let quic = driver_quic.clone();
                    requests.spawn(async move {
                        let _ = tokio::time::timeout(Duration::from_secs(8), async {
                            let Ok((request, mut stream)) = resolver.resolve_request().await else { return };
                            if let Some((headers, body)) = super::home_response(&request) {
                                if !authenticated.load(Ordering::Acquire)
                                    && preauth_unmatched.fetch_add(1, Ordering::Relaxed)
                                        >= super::MAX_PREAUTH_UNMATCHED_REQUESTS
                                {
                                    quic.close(0x100u32.into(), b"");
                                    return;
                                }
                                if stream.send_response(headers).await.is_ok() {
                                    if !body.is_empty() {
                                        let _ = stream.send_data(body).await;
                                    }
                                    let _ = stream.finish().await;
                                }
                                return;
                            }
                            let kind = request_kind(&request);
                            if kind.is_none() || kind == Some(StreamKind::Pool) {
                                if !authenticated.load(Ordering::Acquire)
                                    && preauth_unmatched.fetch_add(1, Ordering::Relaxed)
                                        >= super::MAX_PREAUTH_UNMATCHED_REQUESTS
                                {
                                    quic.close(0x100u32.into(), b"");
                                    return;
                                }
                                let (headers, body) = on_unmatched_request(&request);
                                if stream.send_response(headers).await.is_ok() {
                                    if !body.is_empty() {
                                        let _ = stream.send_data(body).await;
                                    }
                                    let _ = stream.finish().await;
                                }
                                return;
                            }
                            if let Err(e) = tx.try_send((request, stream)) {
                                let (_, mut stream) = e.into_inner();
                                stream.stop_stream(Code::H3_REQUEST_REJECTED);
                            }
                        }).await;
                    });
                }
            }
        }
    });
    Ok(Connection::H3(Arc::new(H3Session {
        quic,
        sender: None,
        incoming: Mutex::new(incoming),
        driver: task.abort_handle(),
        authority: String::new(),
        datagrams,
        authenticated,
        preauth_unmatched,
    })))
}

impl H3Session {
    pub(crate) fn datagram_stats(&self) -> H3DatagramStats {
        self.datagrams.stats.snapshot()
    }

    fn datagram_header(&self, id: u64) -> ([u8; 9], usize) {
        let (encoded, len) = dodo_core::capsule::varint_bytes(id / 4).expect("valid request ID");
        let mut header = [0; 9];
        header[..len].copy_from_slice(&encoded[8 - len..]);
        (header, len + 1) // tunnel context zero
    }
    pub(crate) fn max_datagram_size(&self) -> Option<usize> {
        let binding = self.datagrams.binding.lock().unwrap();
        let binding = binding.as_ref()?;
        if !binding.committed
            || !binding.send_open
            || !self.datagrams.settings.settings().enable_datagram()
        {
            return None;
        }
        self.payload_limit(binding)
    }

    fn payload_limit(&self, binding: &Binding) -> Option<usize> {
        let max_wire = self.quic.max_datagram_size()?;
        let prefix = self.datagram_header(binding.id).1;
        let capacity = self.datagrams.send_capacity;
        let raw = max_wire.min(capacity).checked_sub(prefix)?;
        if !binding.protected || raw >= recovery::IP_MTU {
            return Some(raw);
        }
        Some(recovery::payload_limit(raw, prefix, max_wire, capacity))
    }
    // A Blocked result always precedes emission of any fragment. The burst
    // queue retries only this case, never a possibly partial wire send.
    fn send_original(
        &self,
        binding: &mut Binding,
        packet: &[u8],
    ) -> std::result::Result<(), DatagramError> {
        // h3-datagram 0.0.2 Datagram::encode computes the ID then constructs
        // EncodedDatagram with an all-zero stream_id array. Use the approved
        // Quinn fallback so nonzero request IDs are preserved on the wire.
        let (mut header, header_len) = self.datagram_header(binding.id);
        let size = header_len
            .checked_add(packet.len())
            .ok_or(DatagramError::TooLarge)?;
        let max_wire = self
            .quic
            .max_datagram_size()
            .ok_or(DatagramError::Disabled)?;
        let path = self.quic.stats().path;
        let now = std::time::Instant::now();
        let repeat = binding.protected && binding.recovery.recently_lossy(&path, now);
        // Serialize all tunnel datagram sends under binding. Quinn's default
        // send would otherwise evict older queued packets when its buffer fills.
        let space = self.quic.datagram_send_buffer_space();
        if binding.protected
            && !packet.is_empty()
            && packet.len() <= recovery::IP_MTU
            && (repeat || size > max_wire)
        {
            header[header_len - 1] = 1;
            let cost = protected_datagram::wire_cost(header_len, packet.len(), max_wire);
            if let Some(cost) = cost
                && recovery::admits(self.datagrams.send_capacity, space, cost, &path, false)
            {
                let seq = binding
                    .recovery
                    .sender
                    .take_sequence()
                    .ok_or(DatagramError::Disabled)?;
                let frames =
                    protected_datagram::encode(&header[..header_len], seq, packet, max_wire)
                        .ok_or(DatagramError::TooLarge)?;
                let stats = &self.datagrams.stats;
                let fragmented = frames.iter().nth(1).is_some();
                let send_primary = |frame| -> std::result::Result<(), DatagramError> {
                    self.send_wire(frame)?;
                    if fragmented {
                        stats.primary_fragments.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(())
                };
                if repeat {
                    for frame in frames.iter() {
                        send_primary(frame.clone())?;
                    }
                    binding.recovery.schedule_copy(
                        &self.quic,
                        &self.datagrams,
                        binding.id,
                        frames,
                        cost,
                        now,
                    );
                } else {
                    for frame in frames {
                        send_primary(frame)?;
                    }
                }
                stats.protected_originals.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
            if size > max_wire {
                return Err(
                    if let Some(bytes) = cost.filter(|&bytes| bytes <= self.datagrams.send_capacity)
                    {
                        self.datagrams.stats.pressure(space < bytes, packet.len());
                        DatagramError::Blocked
                    } else {
                        DatagramError::TooLarge
                    },
                );
            }
            // No protected fragment has been sent. A context-zero original
            // can still fit when the optional protection overhead cannot.
            header[header_len - 1] = 0;
        }
        if size > max_wire.min(self.datagrams.send_capacity) {
            return Err(DatagramError::TooLarge);
        }
        let capacity = self.datagrams.send_capacity;
        let admitted = if binding.protected {
            recovery::admits(capacity, space, size, &path, false)
        } else {
            let queued = capacity.saturating_sub(space);
            let budget = datagram_queue_budget(capacity, size, path.cwnd, path.rtt);
            size <= space && queued.saturating_add(size) <= budget
        };
        if !admitted {
            self.datagrams.stats.pressure(space < size, packet.len());
            return Err(DatagramError::Blocked);
        }
        let mut wire = bytes::BytesMut::with_capacity(size);
        wire.extend_from_slice(&header[..header_len]);
        wire.extend_from_slice(packet);
        self.send_wire(wire.freeze())
    }
    fn send_wire(&self, wire: Bytes) -> std::result::Result<(), DatagramError> {
        self.quic.send_datagram(wire).map_err(|e| match e {
            quinn::SendDatagramError::TooLarge => DatagramError::TooLarge,
            _ => DatagramError::Disabled,
        })
    }
    pub(crate) async fn recv_datagram(&self) -> Result<Bytes> {
        loop {
            let wire = self.quic.read_datagram().await?;
            let (quarter, prefix) = match dodo_core::capsule::decode_varint(&wire) {
                Ok((id, len)) if id < (1 << 60) => (id, len),
                _ => {
                    self.quic.close(0x33u32.into(), b"invalid HTTP Datagram ID");
                    bail!("invalid HTTP Datagram ID");
                }
            };
            let mut binding = self.datagrams.binding.lock().unwrap();
            let Some(active) = binding
                .as_mut()
                .filter(|b| b.committed && b.recv_open && b.id / 4 == quarter)
            else {
                continue;
            };
            let Ok((context, len)) = dodo_core::capsule::decode_varint(&wire[prefix..]) else {
                continue;
            };
            let payload = wire.slice(prefix + len..);
            let packet = match context {
                0 => Some(payload),
                1 if active.protected => active.recovery.receiver.receive(payload),
                _ => None,
            };
            if let Some(packet) = packet {
                self.datagrams
                    .stats
                    .logical_received
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(packet);
            }
        }
    }
    pub(crate) async fn open(
        &self,
        kind: StreamKind,
        pipelined: bool,
    ) -> Result<(SendStream, RecvStream)> {
        let sender = self
            .sender
            .as_ref()
            .context("server cannot initiate H3 request")?;
        // h3 0.0.8 Pseudo::request inserts :scheme/:path even for CONNECT.
        // Use the explicitly supported P9 fallback until that upstream bug is fixed.
        let mut request = match &kind {
            StreamKind::Connect(dst) => http::Request::builder()
                .method("POST")
                .uri(format!("https://{}/dodo/v1/tcp?dst={dst}", self.authority))
                .header("content-type", "application/octet-stream")
                .header("x-dodo-close", "reason-v1")
                .body(())?,
            _ => kind.request(&self.authority)?,
        };
        if kind == StreamKind::IpCapsule {
            request
                .headers_mut()
                .insert(UDP_PROTECTION, http::HeaderValue::from_static("?1"));
        }
        let offered_protection = opted_into_udp_protection(request.headers());
        let mut sender = sender.lock().await.clone();
        let stream = sender.send_request(request).await?;
        let id = stream.id().into_inner();
        let (mut send, mut recv) = stream.split();
        if pipelined {
            return Ok((
                SendStream::H3(H3Send(SendInner::Client(send), None)),
                RecvStream::H3 {
                    stream: H3Recv::new_pending_response(RecvInner::Client(recv), kind),
                    pending: Bytes::new(),
                },
            ));
        }
        let response = recv.recv_response().await?;
        if response.status() != http::StatusCode::OK {
            send.stop_stream(Code::H3_REQUEST_CANCELLED);
            return Err(response_error(&kind, &response));
        }
        let (send_guard, recv_guard) = if kind == StreamKind::IpCapsule {
            ensure!(
                response
                    .headers()
                    .get("capsule-protocol")
                    .is_some_and(|v| v == "?1"),
                "Capsule negotiation rejected"
            );
            let protected = offered_protection && opted_into_udp_protection(response.headers());
            let (s, r) = self.datagrams.bind(id, protected, true)?;
            (Some(s), Some(r))
        } else {
            (None, None)
        };
        Ok((
            SendStream::H3(H3Send(SendInner::Client(send), send_guard)),
            RecvStream::H3 {
                stream: H3Recv::new(RecvInner::Client(recv), recv_guard),
                pending: Bytes::new(),
            },
        ))
    }

    pub(crate) async fn accept_pending(&self, expected: StreamKind) -> Result<PendingStream> {
        let mut incoming = self.incoming.lock().await;
        loop {
            let (request, mut stream) = tokio::select! {
                r = incoming.recv() => r.context("H3 accept closed")?,
                reason = self.quic.closed() => bail!(reason),
            };
            let kind = request_kind(&request).context("invalid request")?;
            if !kind.allowed_at(&expected) {
                if !self.authenticated.load(Ordering::Acquire)
                    && self.preauth_unmatched.fetch_add(1, Ordering::Relaxed)
                        >= super::MAX_PREAUTH_UNMATCHED_REQUESTS
                {
                    self.quic.close(0x100u32.into(), b"");
                    bail!("too many unmatched pre-auth requests");
                }
                let (headers, body) = on_unmatched_request(&request);
                let _ = tokio::time::timeout(Duration::from_secs(8), async {
                    if stream.send_response(headers).await.is_ok() {
                        if !body.is_empty() {
                            let _ = stream.send_data(body).await;
                        }
                        let _ = stream.finish().await;
                    }
                })
                .await;
                continue;
            }
            let is_ip_capsule = kind == StreamKind::IpCapsule;
            return Ok(PendingStream {
                kind,
                inner: PendingInner::H3(PendingH3 {
                    stream,
                    datagrams: is_ip_capsule.then(|| self.datagrams.clone()),
                    offered_protection: is_ip_capsule
                        && opted_into_udp_protection(request.headers()),
                }),
            });
        }
    }
}

pub(crate) struct PendingH3 {
    stream: ServerStream,
    datagrams: Option<Arc<Datagrams>>,
    offered_protection: bool,
}
impl PendingH3 {
    pub(crate) async fn respond(
        mut self,
        mut response: http::Response<()>,
    ) -> Result<(SendStream, RecvStream)> {
        let rejected = response.status() != http::StatusCode::OK;
        let guards = if !rejected {
            let guards = self
                .datagrams
                .map(|d| {
                    d.bind(
                        self.stream.id().into_inner(),
                        self.offered_protection,
                        false,
                    )
                })
                .transpose()?;
            if self.offered_protection {
                response
                    .headers_mut()
                    .insert(UDP_PROTECTION, http::HeaderValue::from_static("?1"));
            }
            guards
        } else {
            None
        };
        self.stream.send_response(response).await?;
        if rejected {
            self.stream.finish().await?;
        }
        if let Some((send, _)) = &guards {
            send.commit();
        }
        let (send_guard, recv_guard) = guards
            .map(|(s, r)| (Some(s), Some(r)))
            .unwrap_or((None, None));
        let (send, recv) = self.stream.split();
        Ok((
            SendStream::H3(H3Send(SendInner::Server(send), send_guard)),
            RecvStream::H3 {
                stream: H3Recv::new(RecvInner::Server(recv), recv_guard),
                pending: Bytes::new(),
            },
        ))
    }
}

pub struct H3Send(SendInner, Option<Direction>);
impl fmt::Debug for H3Send {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("H3Send")
    }
}
enum SendInner {
    Client(client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>),
    Server(server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>),
}
impl H3Send {
    pub(crate) async fn write_all(&mut self, data: &[u8]) -> Result<()> {
        for chunk in data.chunks(16 * 1024) {
            let bytes = Bytes::copy_from_slice(chunk);
            match &mut self.0 {
                SendInner::Client(s) => s.send_data(bytes).await?,
                SendInner::Server(s) => s.send_data(bytes).await?,
            }
        }
        Ok(())
    }
    pub(crate) async fn write_bytes(&mut self, mut data: Bytes) -> Result<()> {
        while !data.is_empty() {
            let bytes = data.split_to(data.len().min(16 * 1024));
            match &mut self.0 {
                SendInner::Client(s) => s.send_data(bytes).await?,
                SendInner::Server(s) => s.send_data(bytes).await?,
            }
        }
        Ok(())
    }
    pub(crate) fn finish(&mut self) -> Result<()> {
        self.1.take();
        // With grease disabled and send_data fully awaited, pinned h3-quinn
        // finishes synchronously. Preserve the common transport's sync FIN API
        // without spawning unowned flush tasks. A dependency change must satisfy
        // this explicit check and the bidirectional FIN tests.
        fn finish_now(
            future: impl Future<Output = std::result::Result<(), ::h3::error::StreamError>>,
        ) -> Result<()> {
            let mut future = std::pin::pin!(future);
            match future
                .as_mut()
                .poll(&mut TaskContext::from_waker(Waker::noop()))
            {
                Poll::Ready(result) => Ok(result?),
                Poll::Pending => bail!("H3 FIN unexpectedly requires asynchronous flush"),
            }
        }
        match &mut self.0 {
            SendInner::Client(s) => finish_now(s.finish()),
            SendInner::Server(s) => finish_now(s.finish()),
        }
    }
    pub(crate) fn reset(&mut self) {
        self.1.take();
        match &mut self.0 {
            SendInner::Client(s) => s.stop_stream(Code::H3_REQUEST_CANCELLED),
            SendInner::Server(s) => s.stop_stream(Code::H3_REQUEST_CANCELLED),
        }
    }
}

pub struct H3Recv {
    inner: RecvInner,
    pending_response: Option<StreamKind>,
    ended: bool,
    error: Option<anyhow::Error>,
    datagram_guard: Option<Direction>,
}
impl fmt::Debug for H3Recv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("H3Recv")
    }
}
enum RecvInner {
    Client(client::RequestStream<h3_quinn::RecvStream, Bytes>),
    Server(server::RequestStream<h3_quinn::RecvStream, Bytes>),
    Stopped,
}
impl H3Recv {
    pub(crate) fn stop(&mut self) {
        self.datagram_guard.take();
        // h3-quinn 0.0.10 moves the QUIC stream into a future while reading
        // headers or DATA. Calling stop_sending there unwraps an empty slot.
        // Drop the owner instead: Quinn stops unread streams even when the
        // in-flight read owns them. The paired send half is reset separately.
        self.inner = RecvInner::Stopped;
        self.pending_response = None;
        self.error = None;
    }
    fn new(inner: RecvInner, datagram_guard: Option<Direction>) -> Self {
        Self {
            inner,
            pending_response: None,
            ended: false,
            error: None,
            datagram_guard,
        }
    }
    fn new_pending_response(inner: RecvInner, kind: StreamKind) -> Self {
        Self {
            inner,
            pending_response: Some(kind),
            ended: false,
            error: None,
            datagram_guard: None,
        }
    }
    fn poll_data(&mut self, cx: &mut TaskContext<'_>) -> Poll<Result<Option<Bytes>>> {
        let bytes = match &mut self.inner {
            RecvInner::Client(s) => std::task::ready!(s.poll_recv_data(cx))?.map(|mut b| {
                let len = b.remaining();
                b.copy_to_bytes(len)
            }),
            RecvInner::Server(s) => std::task::ready!(s.poll_recv_data(cx))?.map(|mut b| {
                let len = b.remaining();
                b.copy_to_bytes(len)
            }),
            RecvInner::Stopped => None,
        };
        Poll::Ready(Ok(bytes))
    }
    pub(crate) async fn read(
        &mut self,
        out: &mut [u8],
        pending: &mut Bytes,
    ) -> Result<Option<usize>> {
        if matches!(self.inner, RecvInner::Stopped) {
            return Ok(None);
        }
        // A cancelled first read must leave the response check pending.
        if let Some(kind) = self.pending_response.as_ref()
            && let RecvInner::Client(ref mut s) = self.inner
        {
            let response = s.recv_response().await?;
            if response.status() != http::StatusCode::OK {
                return Err(response_error(kind, &response));
            }
            self.pending_response = None;
        }
        std::future::poll_fn(|cx| {
            if let Some(error) = self.error.take() {
                return Poll::Ready(Err(error));
            }
            let mut written = 0;
            let mut frames = 0;
            while written < out.len() {
                if pending.is_empty() {
                    if self.ended {
                        break;
                    }
                    // Coalesce already-ready DATA without waiting for another
                    // frame or FIN after producing bytes. Bound empty-frame work.
                    if frames == 64 {
                        if written == 0 {
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                        break;
                    }
                    frames += 1;
                    match self.poll_data(cx) {
                        Poll::Ready(Ok(Some(bytes))) => *pending = bytes,
                        Poll::Ready(Ok(None)) => {
                            self.datagram_guard.take();
                            self.ended = true;
                            break;
                        }
                        Poll::Ready(Err(error)) => {
                            if written == 0 {
                                return Poll::Ready(Err(error));
                            }
                            self.error = Some(error);
                            break;
                        }
                        Poll::Pending if written == 0 => return Poll::Pending,
                        Poll::Pending => break,
                    }
                    if pending.is_empty() {
                        continue;
                    }
                }
                let len = (out.len() - written).min(pending.len());
                out[written..written + len].copy_from_slice(&pending[..len]);
                pending.advance(len);
                written += len;
            }
            Poll::Ready(Ok((written != 0).then_some(written)))
        })
        .await
    }
}

pub(crate) fn close(quic: &quinn::Connection, code: quinn::VarInt, reason: &[u8]) {
    let reason = match code.into_inner() {
        2 => b"dodo:kick".as_slice(),
        3 => b"dodo:replace".as_slice(),
        _ => reason,
    };
    quic.close(0x100u32.into(), reason);
}
pub(crate) fn close_reason(error: quinn::ConnectionError) -> CloseReason {
    let application_code = match &error {
        quinn::ConnectionError::ApplicationClosed(c) if c.error_code.into_inner() == 0x100 => {
            match c.reason.as_ref() {
                b"dodo:kick" => Some(2),
                b"dodo:replace" => Some(3),
                _ => Some(0),
            }
        }
        _ => None,
    };
    CloseReason {
        message: error.to_string(),
        application_code,
    }
}
