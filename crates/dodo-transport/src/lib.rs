//! Bounded QUIC and HTTP/2 over TLS sessions. Sessions own their drivers and allow bounded shutdown flushing.
#[cfg(target_os = "linux")]
mod h2_tcp;
mod h2_writer;
use h2_writer::{Data as H2Data, H2Writer};
mod h3;
mod protected_datagram;
use anyhow::{Context, Result, bail, ensure};
use bytes::{Buf, Bytes};
use dodo_core::profile::{TlsSpec, TransportMode};
use dodo_core::protect::AsNativeSocket;
pub use h3::{H3DatagramStats, accept_h3, connect_h3};
use std::{
    fmt,
    net::{SocketAddr, SocketAddrV4},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Mutex, mpsc, watch};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectHost {
    pub host: String,
    pub port: u16,
}

impl ConnectHost {
    pub fn new(host: impl Into<String>, port: u16) -> Result<Self> {
        let host = host.into().trim_end_matches('.').to_ascii_lowercase();
        ensure!(
            is_valid_connect_host(&host) && port != 0,
            "invalid connect-host target"
        );
        Ok(Self { host, port })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamKind {
    Ping,
    Auth,
    CloudRules,
    Pool,
    Ip,
    IpCapsule,
    UdpLane,
    Connect(SocketAddrV4),
    ConnectHost(ConnectHost),
}

/// Best-effort UDP socket receive/send buffer expansion for QUIC/H3.
/// Never call on TCP sockets — setting SO_RCVBUF/SO_SNDBUF on Linux disables
/// kernel TCP window autotuning.
pub fn tune_udp_socket_buffers(sock: &std::net::UdpSocket) {
    let sock_ref = socket2::SockRef::from(sock);
    for &size in &[
        8 * 1024 * 1024,
        4 * 1024 * 1024,
        2 * 1024 * 1024,
        1024 * 1024,
    ] {
        if sock_ref.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }
    for &size in &[
        8 * 1024 * 1024,
        4 * 1024 * 1024,
        2 * 1024 * 1024,
        1024 * 1024,
    ] {
        if sock_ref.set_send_buffer_size(size).is_ok() {
            break;
        }
    }
}

/// Session peers advertising this feature accept a fresh, empty Ping request
/// after authentication. Its HTTP response proves both directions still work.
pub const PATH_PROBE_FEATURE: &str = "path_probe_v1";
pub const CLOUD_RULES_FEATURE: &str = "cloud_rules_v1";
pub const CONNECT_HOST_FEATURE: &str = "connect_host_v1";
pub const POOL_FAIR_FEATURE: &str = "pool_fair_v1";
pub const POOL_ROTATE_FEATURE: &str = "pool_rotate_v1";

pub(crate) fn is_valid_connect_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
}

pub(crate) fn parse_connect_host_query(query: &str) -> Option<ConnectHost> {
    let mut host = None;
    let mut port = None;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=')?;
        match k {
            "host" if host.is_none() && is_valid_connect_host(v) => {
                host = Some(v.to_ascii_lowercase());
            }
            "port" if port.is_none() => {
                let p = v.parse::<u16>().ok()?;
                if p == 0 {
                    return None;
                }
                port = Some(p);
            }
            _ => return None,
        }
    }
    Some(ConnectHost {
        host: host?,
        port: port?,
    })
}

impl StreamKind {
    fn path(&self) -> &'static str {
        match self {
            Self::Ping => "/dodo/v1/ping",
            Self::Auth => "/dodo/v1/auth",
            Self::CloudRules => "/dodo/v1/cloud-rules",
            Self::Pool => "/dodo/v1/pool",
            Self::Ip | Self::IpCapsule => "/dodo/v1/ip",
            Self::UdpLane => "/dodo/v1/udp-pool",
            Self::ConnectHost(_) => "/dodo/v1/connect-host",
            Self::Connect(_) => unreachable!("CONNECT uses authority form"),
        }
    }
    fn requires_capsules(&self) -> bool {
        matches!(self, Self::IpCapsule | Self::UdpLane)
    }
    fn capsule_header(&self, headers: &http::HeaderMap) -> bool {
        let mut values = headers.get_all("capsule-protocol").iter();
        values.next().is_some_and(|value| value == "?1")
            && (*self != Self::UdpLane || values.next().is_none())
    }
    fn request(&self, authority: &str) -> Result<http::Request<()>> {
        let request = http::Request::builder();
        let request = if self.requires_capsules() {
            request.header("capsule-protocol", "?1")
        } else {
            request
        };
        Ok(match self {
            Self::Connect(dst) => request.method("CONNECT").uri(dst.to_string()),
            Self::ConnectHost(target) => {
                ensure!(
                    is_valid_connect_host(&target.host) && target.port != 0,
                    "invalid connect-host target"
                );
                request
                    .method("POST")
                    .uri(format!(
                        "https://{authority}/dodo/v1/connect-host?host={}&port={}",
                        target.host, target.port
                    ))
                    .header("content-type", "application/octet-stream")
            }
            _ => request
                .method("POST")
                .uri(format!("https://{authority}{}", self.path()))
                .header("content-type", "application/octet-stream"),
        }
        .header("x-dodo-close", "reason-v1")
        .body(())?)
    }
    fn from_request<B>(request: &http::Request<B>) -> Option<Self> {
        if request.method() == http::Method::CONNECT {
            if request.uri().scheme().is_some() || request.uri().path_and_query().is_some() {
                return None;
            }
            return request
                .uri()
                .authority()?
                .as_str()
                .parse::<SocketAddrV4>()
                .ok()
                .map(Self::Connect);
        }
        if request.method() != http::Method::POST
            || request
                .headers()
                .get("content-type")
                .and_then(|h| h.to_str().ok())
                != Some("application/octet-stream")
            || request
                .headers()
                .get("x-dodo-close")
                .and_then(|h| h.to_str().ok())
                != Some("reason-v1")
        {
            return None;
        }
        if request.uri().path() == "/dodo/v1/connect-host" {
            let target = parse_connect_host_query(request.uri().query()?)?;
            return Some(Self::ConnectHost(target));
        }
        let kind = Self::parse(request.uri().path())?;
        match kind {
            Self::Ip if kind.capsule_header(request.headers()) => Some(Self::IpCapsule),
            Self::UdpLane
                if !kind.capsule_header(request.headers()) || request.uri().query().is_some() =>
            {
                None
            }
            _ => Some(kind),
        }
    }
    fn allowed_at(&self, expected: &Self) -> bool {
        self == expected
            || (*expected == Self::Ip
                && matches!(
                    self,
                    Self::Ping
                        | Self::CloudRules
                        | Self::Pool
                        | Self::Connect(_)
                        | Self::ConnectHost(_)
                        | Self::IpCapsule
                        | Self::UdpLane
                ))
    }

    fn parse(path: &str) -> Option<Self> {
        match path {
            "/dodo/v1/ping" => Some(Self::Ping),
            "/dodo/v1/auth" => Some(Self::Auth),
            "/dodo/v1/cloud-rules" => Some(Self::CloudRules),
            "/dodo/v1/pool" => Some(Self::Pool),
            "/dodo/v1/ip" => Some(Self::Ip),
            "/dodo/v1/udp-pool" => Some(Self::UdpLane),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatagramError {
    Disabled,
    TooLarge,
    Blocked,
}
impl fmt::Display for DatagramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "datagram {self:?}")
    }
}
impl std::error::Error for DatagramError {}
impl Connection {
    pub fn h3_datagram_stats(&self) -> Option<H3DatagramStats> {
        match self {
            Self::H3(connection) => Some(connection.datagram_stats()),
            _ => None,
        }
    }

    /// Maximum IP payload after HTTP Datagram and context headers.
    pub fn max_datagram_size(&self) -> Option<usize> {
        match self {
            Self::H3(c) => c.max_datagram_size(),
            _ => None,
        }
    }
    pub fn send_datagram(&self, packet: Bytes) -> std::result::Result<(), DatagramError> {
        self.send_datagram_ref(&packet)
    }
    /// Copy a borrowed IP packet once, directly into its owned wire datagram.
    pub fn send_datagram_ref(&self, packet: &[u8]) -> std::result::Result<(), DatagramError> {
        match self {
            Self::H3(c) => c.send_datagram(packet, false),
            _ => Err(DatagramError::Disabled),
        }
    }
    /// Nonblocking IP path. Success transfers ownership to Quinn or to the
    /// bounded per-association burst queue. Never replay accepted packets.
    pub fn send_ip_datagram(&self, packet: &[u8]) -> std::result::Result<(), DatagramError> {
        match self {
            Self::H3(c) => c.send_datagram(packet, true),
            _ => Err(DatagramError::Disabled),
        }
    }
    pub async fn recv_datagram(&self) -> Result<Bytes> {
        match self {
            Self::H3(c) => c.recv_datagram().await,
            _ => Err(DatagramError::Disabled.into()),
        }
    }
}

/// HTTP admission failure, preserving the status and bounded peer reason.
#[derive(Debug)]
pub struct ConnectError {
    pub status: u16,
    pub reason: Option<String>,
}
impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CONNECT HTTP status {} ({})",
            self.status,
            self.reason.as_deref().unwrap_or("unspecified")
        )
    }
}
impl std::error::Error for ConnectError {}
fn response_error<B>(kind: &StreamKind, response: &http::Response<B>) -> anyhow::Error {
    if matches!(kind, StreamKind::Connect(_) | StreamKind::ConnectHost(_)) {
        ConnectError {
            status: response.status().as_u16(),
            reason: response
                .headers()
                .get("dodo-error")
                .and_then(|h| h.to_str().ok())
                .map(|s| s.chars().take(64).collect()),
        }
        .into()
    } else {
        anyhow::anyhow!("transport HTTP status {}", response.status())
    }
}

/// An accepted request whose response is withheld until application admission.
pub struct PendingStream {
    kind: StreamKind,
    inner: PendingInner,
}
enum PendingInner {
    Quic(quinn::SendStream, quinn::RecvStream),
    H2(h2::server::SendResponse<H2Data>, h2::RecvStream),
    H3(h3::PendingH3),
}
impl PendingStream {
    pub fn kind(&self) -> StreamKind {
        self.kind.clone()
    }
    pub async fn respond(
        self,
        status: u16,
        reason: Option<&str>,
    ) -> Result<(SendStream, RecvStream)> {
        let mut response = http::Response::builder().status(status);
        if self.kind.requires_capsules() && status == 200 {
            response = response.header("capsule-protocol", "?1");
        }
        if let Some(reason) = reason {
            response = response.header("dodo-error", reason);
        }
        let response = response.body(())?;
        match self.inner {
            PendingInner::Quic(s, r) => {
                ensure!(status == 200, "legacy QUIC has no HTTP response");
                Ok((SendStream::Quic(s), RecvStream::Quic(r)))
            }
            PendingInner::H2(mut s, r) => Ok((
                SendStream::H2(H2Writer::new(
                    s.send_response(response, status != 200)?,
                    status == 200
                        && matches!(
                            self.kind,
                            StreamKind::Connect(_) | StreamKind::ConnectHost(_)
                        ),
                )),
                RecvStream::H2 {
                    stream: r,
                    pending: Bytes::new(),
                },
            )),
            PendingInner::H3(s) => s.respond(response).await,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CloseReason {
    pub message: String,
    pub application_code: Option<u64>,
}
impl fmt::Display for CloseReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for CloseReason {}
impl From<quinn::ConnectionError> for CloseReason {
    fn from(e: quinn::ConnectionError) -> Self {
        let application_code = match &e {
            quinn::ConnectionError::ApplicationClosed(c) => Some(c.error_code.into_inner()),
            _ => None,
        };
        Self {
            message: e.to_string(),
            application_code,
        }
    }
}

#[derive(Clone)]
pub enum Connection {
    Quic(quinn::Connection),
    H3(Arc<h3::H3Session>),
    H2(Arc<H2Session>),
    Pool(Arc<ConnectionPool>),
}

pub struct ConnectionPool {
    control: Connection,
    // The prefix has stable slot numbers for UDP lanes and REPLACE. Only
    // CONNECT uses the elastic tail, which can drain independently.
    base_count: usize,
    data: std::sync::RwLock<Vec<Connection>>,
    next: AtomicUsize,
    shared_udp: AtomicBool,
}
impl Drop for ConnectionPool {
    fn drop(&mut self) {
        for c in self.data.read().unwrap().iter() {
            c.close(0u32.into(), b"pool closed");
        }
        self.control.close(0u32.into(), b"pool closed");
    }
}
impl ConnectionPool {
    /// Enable UDP lanes after the authenticated pool peer advertises support.
    pub fn enable_shared_udp(&self) {
        self.shared_udp.store(true, Ordering::Relaxed);
    }

    pub fn shared_udp(&self) -> bool {
        self.shared_udp.load(Ordering::Relaxed)
    }

    pub fn replace(&self, slot: usize, conn: Connection) {
        let old = std::mem::replace(&mut self.data.write().unwrap()[slot], conn);
        old.close(0u32.into(), b"member replaced");
    }
    /// Publish only after ATTACHED. Existing requests keep the old h2 driver
    /// alive until their streams finish, even after the last pool handle drops.
    pub fn rotate_member(&self, slot: usize, conn: Connection) {
        let old = std::mem::replace(&mut self.data.write().unwrap()[slot], conn);
        self.retire(old);
    }

    fn retire(&self, old: Connection) {
        if let Connection::H2(session) = old {
            session.retired.send_replace(true);
            // The old driver still belongs to the session. Observe its
            // completion without keeping its SendRequest alive ourselves.
            let close = session.close.clone();
            let mut done = close.subscribe();
            let control = self.control.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = done.wait_for(Option::is_some) => {}
                    reason = control.closed() => {
                        close.send_if_modified(|value| {
                            if value.is_some() {
                                return false;
                            }
                            *value = Some(reason);
                            true
                        });
                    }
                }
            });
        }
    }
    pub fn extra_count(&self) -> usize {
        self.data.read().unwrap().len() - self.base_count
    }

    pub fn push_extra(&self, conn: Connection) {
        self.data.write().unwrap().push(conn);
    }

    pub fn trim_extras(&self, keep: usize) {
        let mut data = self.data.write().unwrap();
        let first = self.base_count.saturating_add(keep);
        if first < data.len() {
            for old in data.drain(first..) {
                self.retire(old);
            }
        }
    }

    pub fn retire_oldest_extra(&self) {
        let mut data = self.data.write().unwrap();
        if data.len() > self.base_count {
            self.retire(data.remove(self.base_count));
        }
    }

    pub fn prune_extras(&self) {
        let mut data = self.data.write().unwrap();
        for i in (self.base_count..data.len()).rev() {
            if data[i].close_reason().is_some() {
                data.remove(i);
            }
        }
    }

    pub fn members(&self) -> Vec<Connection> {
        self.data.read().unwrap()[..self.base_count].to_vec()
    }
    pub fn member(&self, slot: usize) -> Option<Connection> {
        self.data.read().unwrap()[..self.base_count]
            .get(slot)
            .cloned()
    }
    fn next_member(&self, connect: bool) -> Result<Connection> {
        let start = self.next.fetch_add(1, Ordering::Relaxed);
        let data = self.data.read().unwrap();
        let data = if connect {
            &data[..]
        } else {
            &data[..self.base_count]
        };
        // A stalled request must not hold references to unrelated retiring
        // members, which would keep their SendRequests alive.
        (0..data.len())
            .map(|n| &data[start.wrapping_add(n) % data.len()])
            .find(|c| c.close_reason().is_none())
            .cloned()
            .context("no healthy TCP data channels")
    }
}
impl From<quinn::Connection> for Connection {
    fn from(c: quinn::Connection) -> Self {
        Self::Quic(c)
    }
}
impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("transport", &self.mode())
            .field("id", &self.stable_id())
            .finish()
    }
}

type Accepted = (StreamKind, h2::server::SendResponse<H2Data>, h2::RecvStream);
pub struct H2Session {
    id: usize,
    peer: SocketAddr,
    authority: String,
    sender: Option<Mutex<h2::client::SendRequest<H2Data>>>,
    incoming: Mutex<mpsc::Receiver<Accepted>>,
    close: watch::Sender<Option<CloseReason>>,
    retired: watch::Sender<bool>,
    driver: tokio::task::AbortHandle,
    receive_window: watch::Sender<u32>,
    resource_permits: Arc<std::sync::Mutex<Vec<tokio::sync::OwnedSemaphorePermit>>>,
    authenticated: Arc<AtomicBool>,
    preauth_unmatched: Arc<AtomicUsize>,
}
// Field order makes socket/driver destruction precede permit release on normal
// completion and task abort, including before any explicit close can run.
struct H2DriverResources<T> {
    connection: T,
    _permits: Arc<std::sync::Mutex<Vec<tokio::sync::OwnedSemaphorePermit>>>,
}

impl Drop for H2Session {
    fn drop(&mut self) {
        // An explicit close gives the driver a bounded chance to flush GOAWAY.
        // On rotation, dropping our SendRequest lets h2 gracefully close
        // itself once all outstanding request handles and streams are gone.
        if self.close.borrow().is_none() && !*self.retired.borrow() {
            self.driver.abort();
        }
    }
}
impl Connection {
    /// Shared UDP lanes can move to a new physical member without losing
    /// their group NAT. Ordinary byte streams stay on their original member.
    pub async fn retired(&self) {
        if let Self::H2(session) = self {
            let mut rx = session.retired.subscribe();
            let _ = rx.wait_for(|retired| *retired).await;
        } else {
            std::future::pending().await
        }
    }

    /// Retain a physical socket/memory slot until both the session and its H2
    /// driver have gone away, including the bounded GOAWAY flush on close.
    pub fn retain_resource_permit(&self, permit: tokio::sync::OwnedSemaphorePermit) -> Result<()> {
        match self {
            Self::H2(c) => {
                c.resource_permits.lock().unwrap().push(permit);
                Ok(())
            }
            _ => bail!("physical lifetime permit requires an H2 connection"),
        }
    }

    /// Reclassify a preauthenticated H2 socket after an elastic ATTACH.
    /// Acquire the new FD and memory reservations before releasing the old
    /// ones. The driver keeps both replacements until its final shutdown.
    pub fn reassign_h2_budget(
        &self,
        permits: [tokio::sync::OwnedSemaphorePermit; 2],
    ) -> Result<()> {
        let Self::H2(c) = self else {
            bail!("H2 connection required")
        };
        let mut held = c.resource_permits.lock().unwrap();
        ensure!(held.len() == 2, "expected physical and memory permits");
        *held = Vec::from(permits);
        Ok(())
    }

    pub fn pooled(control: Connection, data: Vec<Connection>) -> Result<Self> {
        ensure!(
            !data.is_empty()
                && matches!(control, Self::H2(_))
                && data.iter().all(|c| matches!(c, Self::H2(_))),
            "invalid TCP pool"
        );
        Ok(Self::Pool(Arc::new(ConnectionPool {
            control,
            base_count: data.len(),
            data: std::sync::RwLock::new(data),
            next: AtomicUsize::new(0),
            shared_udp: AtomicBool::new(false),
        })))
    }
    pub fn data_channels(&self) -> usize {
        match self {
            Self::Pool(p) => p
                .data
                .read()
                .unwrap()
                .iter()
                .filter(|c| c.close_reason().is_none())
                .count(),
            _ => 0,
        }
    }
    pub fn is_pool(&self) -> bool {
        matches!(self, Self::Pool(_))
    }
    pub fn control_connection(&self) -> &Connection {
        match self {
            Self::Pool(p) => &p.control,
            _ => self,
        }
    }
    /// The connection driver applies this bounded target; no extra receive queue.
    pub fn set_receive_window(&self, bytes: u32) {
        if let Self::H2(c) = self {
            c.receive_window.send_replace(bytes);
        }
    }
    pub fn protocol(&self) -> &'static str {
        match self {
            Self::H3(_) => "h3",
            Self::Quic(_) => "dodo/0",
            Self::H2(_) | Self::Pool(_) => "h2",
        }
    }
    pub fn mode(&self) -> TransportMode {
        match self {
            Self::Quic(_) | Self::H3(_) => TransportMode::Quic,
            Self::H2(_) => TransportMode::TlsTcp,
            Self::Pool(_) => TransportMode::TlsTcp,
        }
    }
    pub fn stable_id(&self) -> usize {
        match self {
            Self::Quic(c) => c.stable_id(),
            Self::H3(c) => c.quic.stable_id(),
            Self::H2(c) => c.id,
            Self::Pool(p) => p.control.stable_id(),
        }
    }
    pub fn remote_address(&self) -> SocketAddr {
        match self {
            Self::Quic(c) => c.remote_address(),
            Self::H3(c) => c.quic.remote_address(),
            Self::H2(c) => c.peer,
            Self::Pool(p) => p.control.remote_address(),
        }
    }
    pub fn quic_stats(&self) -> Option<quinn::ConnectionStats> {
        match self {
            Self::Quic(c) => Some(c.stats()),
            Self::H3(c) => Some(c.quic.stats()),
            Self::H2(_) => None,
            Self::Pool(_) => None,
        }
    }
    pub fn close_reason(&self) -> Option<CloseReason> {
        match self {
            Self::Quic(c) => c.close_reason().map(Into::into),
            Self::H3(c) => c.quic.close_reason().map(h3::close_reason),
            Self::H2(c) => c.close.borrow().clone(),
            Self::Pool(p) => p.control.close_reason(),
        }
    }
    pub fn mark_authenticated(&self) {
        match self {
            Self::Quic(_) => {}
            Self::H3(c) => c.authenticated.store(true, Ordering::Release),
            Self::H2(c) => c.authenticated.store(true, Ordering::Release),
            Self::Pool(p) => {
                p.control.mark_authenticated();
                for c in p.data.read().unwrap().iter() {
                    c.mark_authenticated();
                }
            }
        }
    }
    pub fn is_authenticated(&self) -> bool {
        match self {
            Self::Quic(_) => false,
            Self::H3(c) => c.authenticated.load(Ordering::Acquire),
            Self::H2(c) => c.authenticated.load(Ordering::Acquire),
            Self::Pool(p) => p.control.is_authenticated(),
        }
    }
    pub fn close(&self, code: quinn::VarInt, reason: &[u8]) {
        match self {
            Self::Pool(p) => {
                for c in p.data.read().unwrap().iter() {
                    c.close(code, reason);
                }
                p.control.close(code, reason);
            }
            // Quinn changes the recorded error to LocallyClosed on close().
            // A worker unwinding after a remote kick must preserve that reason.
            Self::Quic(c) => {
                if c.close_reason().is_none() {
                    c.close(code, reason);
                }
            }
            Self::H3(c) => {
                if c.quic.close_reason().is_none() {
                    if c.authenticated.load(Ordering::Acquire) {
                        h3::close(&c.quic, code, reason);
                    } else {
                        h3::close(&c.quic, 0u32.into(), b"");
                    }
                }
            }
            Self::H2(c) => {
                let (code, reason) = if c.authenticated.load(Ordering::Acquire) {
                    (
                        Some(code.into_inner()),
                        String::from_utf8_lossy(reason).into_owned(),
                    )
                } else {
                    (None, String::new())
                };
                c.close.send_if_modified(|v| {
                    if v.is_some() {
                        return false;
                    }
                    *v = Some(CloseReason {
                        message: reason,
                        application_code: code,
                    });
                    true
                });
            }
        }
    }
    pub async fn closed(&self) -> CloseReason {
        match self {
            Self::Pool(p) => Box::pin(p.control.closed()).await,
            Self::Quic(c) => c.closed().await.into(),
            Self::H3(c) => h3::close_reason(c.quic.closed().await),
            Self::H2(c) => {
                let mut rx = c.close.subscribe();
                loop {
                    if let Some(reason) = rx.borrow().clone() {
                        return reason;
                    }
                    if rx.changed().await.is_err() {
                        return CloseReason {
                            message: "driver stopped".into(),
                            application_code: None,
                        };
                    }
                }
            }
        }
    }
    pub async fn open_bi(&self) -> Result<(SendStream, RecvStream)> {
        self.open_packet_stream(false).await
    }
    pub async fn open_packet_stream(&self, capsules: bool) -> Result<(SendStream, RecvStream)> {
        let kind = if capsules {
            StreamKind::IpCapsule
        } else {
            StreamKind::Ip
        };
        if let Self::Pool(p) = self {
            return p.next_member(false)?.open_stream(kind).await;
        }
        self.open_stream(kind).await
    }
    pub async fn open_stream(&self, kind: StreamKind) -> Result<(SendStream, RecvStream)> {
        match self {
            Self::Pool(p) => {
                ensure!(
                    kind != StreamKind::UdpLane,
                    "UDP lane requires an attached H2 member"
                );
                if matches!(kind, StreamKind::Connect(_) | StreamKind::ConnectHost(_)) {
                    Box::pin(p.next_member(true)?.open_stream(kind)).await
                } else {
                    Box::pin(p.control.open_stream(kind)).await
                }
            }
            Self::H3(c) => {
                ensure!(kind != StreamKind::UdpLane, "UDP lane requires H2");
                c.open(kind, false).await
            }
            Self::Quic(c) => {
                ensure!(kind != StreamKind::UdpLane, "UDP lane requires H2");
                ensure!(
                    !matches!(
                        kind,
                        StreamKind::Connect(_)
                            | StreamKind::ConnectHost(_)
                            | StreamKind::IpCapsule
                            | StreamKind::CloudRules
                    ),
                    "legacy QUIC does not support CONNECT, IP capsules or cloud rules"
                );
                let (s, r) = c.open_bi().await?;
                Ok((SendStream::Quic(s), RecvStream::Quic(r)))
            }
            Self::H2(c) => {
                ensure!(self.close_reason().is_none(), "session closed");
                let sender = c
                    .sender
                    .as_ref()
                    .context("server cannot initiate H2 requests")?;
                let request = kind.request(&c.authority)?;
                // Clone the request handle, then release the mutex before waiting for peer credit.
                let handle = sender.lock().await.clone();
                let mut sender = handle.ready().await?;
                let (response, send) = sender.send_request(request, false)?;
                let mut send = SendStream::H2(H2Writer::new(
                    send,
                    matches!(kind, StreamKind::Connect(_) | StreamKind::ConnectHost(_)),
                ));
                // The server responds with headers immediately, before reading the streaming body.
                let response =
                    tokio::select! { r = response => r?, reason = self.closed() => bail!(reason) };
                if response.status() != http::StatusCode::OK {
                    let _ = send.reset(0u32.into());
                    return Err(response_error(&kind, &response));
                }
                if kind.requires_capsules() {
                    ensure!(
                        kind.capsule_header(response.headers()),
                        "Capsule negotiation rejected"
                    );
                }
                Ok((
                    send,
                    RecvStream::H2 {
                        stream: response.into_body(),
                        pending: Bytes::new(),
                    },
                ))
            }
        }
    }
    /// Open a CONNECT / ConnectHost stream without waiting for the server's
    /// 200 OK headers, allowing the client to pipeline initial TLS ClientHello
    /// or HTTP request bytes in the same RTT.
    pub async fn open_connect_pipelined(
        &self,
        kind: StreamKind,
    ) -> Result<(SendStream, RecvStream)> {
        ensure!(
            matches!(kind, StreamKind::Connect(_) | StreamKind::ConnectHost(_)),
            "pipelined open requires Connect or ConnectHost"
        );
        match self {
            Self::Pool(p) => Box::pin(p.next_member(true)?.open_connect_pipelined(kind)).await,
            Self::H3(c) => c.open(kind, true).await,
            Self::Quic(_) => bail!("legacy QUIC does not support CONNECT"),
            Self::H2(c) => {
                ensure!(self.close_reason().is_none(), "session closed");
                let sender = c
                    .sender
                    .as_ref()
                    .context("server cannot initiate H2 requests")?;
                let request = kind.request(&c.authority)?;
                let handle = sender.lock().await.clone();
                let mut sender = handle.ready().await?;
                let (response, send) = sender.send_request(request, false)?;
                Ok((
                    SendStream::H2(H2Writer::new(send, true)),
                    RecvStream::H2Pending {
                        response: Box::pin(response),
                        kind,
                    },
                ))
            }
        }
    }
    pub async fn accept_bi(&self) -> Result<(SendStream, RecvStream)> {
        self.accept_stream(StreamKind::Ip).await
    }
    pub async fn accept_stream(&self, expected: StreamKind) -> Result<(SendStream, RecvStream)> {
        let (kind, send, recv) = self.accept_any(expected.clone()).await?;
        if kind != expected {
            self.close(1u32.into(), b"invalid stream order");
            bail!("unexpected stream kind");
        }
        Ok((send, recv))
    }
    pub async fn accept_any(
        &self,
        quic_kind: StreamKind,
    ) -> Result<(StreamKind, SendStream, RecvStream)> {
        loop {
            let pending = self.accept_pending(quic_kind.clone()).await?;
            let kind = pending.kind();
            // Compatibility callers cannot accidentally acknowledge an outbound
            // CONNECT before the server has acquired permits and connected.
            if matches!(kind, StreamKind::Connect(_) | StreamKind::ConnectHost(_))
                || (kind == StreamKind::Ping && quic_kind != StreamKind::Ping)
                || (kind == StreamKind::UdpLane && quic_kind != StreamKind::UdpLane)
            {
                let _ = pending.respond(404, None).await?;
                continue;
            }
            let (send, recv) = pending.respond(200, None).await?;
            return Ok((kind, send, recv));
        }
    }
    pub async fn accept_pending(&self, expected: StreamKind) -> Result<PendingStream> {
        match self {
            Self::Pool(_) => bail!("client pool cannot accept streams"),
            Self::H3(c) => {
                ensure!(expected != StreamKind::UdpLane, "UDP lane requires H2");
                c.accept_pending(expected).await
            }
            Self::Quic(c) => {
                ensure!(expected != StreamKind::UdpLane, "UDP lane requires H2");
                ensure!(
                    !matches!(
                        expected,
                        StreamKind::Connect(_)
                            | StreamKind::ConnectHost(_)
                            | StreamKind::IpCapsule
                            | StreamKind::CloudRules
                    ),
                    "legacy QUIC does not support CONNECT, IP capsules or cloud rules"
                );
                let (s, r) = c.accept_bi().await?;
                Ok(PendingStream {
                    kind: expected,
                    inner: PendingInner::Quic(s, r),
                })
            }
            Self::H2(c) => {
                let mut incoming = c.incoming.lock().await;
                loop {
                    let (kind, mut response, recv) = tokio::select! { r = incoming.recv() => r.context("H2 accept closed")?, reason = self.closed() => bail!(reason) };
                    if kind.allowed_at(&expected) {
                        return Ok(PendingStream {
                            kind,
                            inner: PendingInner::H2(response, recv),
                        });
                    }
                    if !c.authenticated.load(Ordering::Acquire)
                        && c.preauth_unmatched.fetch_add(1, Ordering::Relaxed)
                            >= MAX_PREAUTH_UNMATCHED_REQUESTS
                    {
                        self.close(0u32.into(), b"");
                        bail!("too many unmatched pre-auth requests");
                    }
                    let (headers, body) = not_found_response_static(false);
                    if let Ok(mut stream) = response.send_response(headers, body.is_empty())
                        && !body.is_empty()
                    {
                        let _ = stream.send_data(H2Data::Owned(body), true);
                    }
                }
            }
        }
    }
}

#[derive(Debug)]
pub enum SendStream {
    Quic(quinn::SendStream),
    H3(h3::H3Send),
    H2(H2Writer),
}

const H2_WRITE_CHUNK: usize = 16 * 1024;
pub const H2_STREAM_WRITE_CHUNK: usize = 64 * 1024;
pub const H2_PACKET_BATCH_LIMIT: usize = 16;

/// Already-framed IP capsules for one bounded H2 write. A single large capsule
/// can span multiple DATA frames and is always accepted by an empty batch.
#[derive(Default)]
pub struct H2PacketBatch {
    wire: bytes::BytesMut,
    packets: usize,
}

impl H2PacketBatch {
    pub fn try_push(&mut self, body: &[u8], datagram: bool) -> Result<bool> {
        let header = dodo_core::capsule::encode_ip_header(body.len(), datagram)?;
        let len = header.len() + body.len();
        if self.packets >= H2_PACKET_BATCH_LIMIT
            || (!self.wire.is_empty() && self.wire.len() + len > H2_WRITE_CHUNK)
        {
            return Ok(false);
        }
        self.wire.reserve(len);
        self.wire.extend_from_slice(&header);
        self.wire.extend_from_slice(body);
        self.packets += 1;
        Ok(true)
    }

    pub async fn write(self, send: &mut SendStream) -> Result<()> {
        debug_assert!(matches!(send, SendStream::H2(_)));
        send.write_bytes(self.wire.freeze()).await
    }
}

impl SendStream {
    /// Write framing and an already-owned body, coalescing H2 capsules.
    pub async fn write_ip_packet(
        &mut self,
        body: Bytes,
        capsules: bool,
        datagram: bool,
    ) -> Result<()> {
        if capsules && matches!(self, Self::H2(_)) {
            let mut batch = H2PacketBatch::default();
            batch.try_push(&body, datagram)?;
            return batch.write(self).await;
        }
        let header = if capsules {
            dodo_core::capsule::encode_ip_header(body.len(), datagram)?
        } else {
            Bytes::copy_from_slice(&dodo_core::tunnel_frame::encode_header(
                dodo_core::tunnel_frame::FRAME_TYPE_IP,
                body.len(),
            )?)
        };
        if let Self::Quic(stream) = self {
            stream.write_all_chunks(&mut [header, body]).await?;
        } else {
            self.write_bytes(header).await?;
            self.write_bytes(body).await?;
        }
        Ok(())
    }
    pub async fn write_all(&mut self, mut data: &[u8]) -> Result<()> {
        match self {
            Self::H3(s) => s.write_all(data).await?,
            Self::Quic(s) => {
                s.write_all(data).await?;
            }
            Self::H2(s) => {
                while !data.is_empty() {
                    let n = std::future::poll_fn(|cx| s.poll_write(cx, data)).await?;
                    data = &data[n..];
                }
            }
        }
        Ok(())
    }
    /// Transfer frame ownership to the transport instead of copying its payload.
    pub async fn write_bytes(&mut self, mut data: Bytes) -> Result<()> {
        match self {
            Self::Quic(s) => s.write_chunk(data).await?,
            Self::H3(s) => s.write_bytes(data).await?,
            Self::H2(writer) => {
                let s = &mut writer.stream;
                while !data.is_empty() {
                    s.reserve_capacity(data.len().min(H2_STREAM_WRITE_CHUNK));
                    let capacity = std::future::poll_fn(|cx| s.poll_capacity(cx))
                        .await
                        .context("H2 send closed")??;
                    let len = capacity.min(data.len()).min(H2_STREAM_WRITE_CHUNK);
                    if len != 0 {
                        s.send_data(H2Data::Owned(data.split_to(len)), false)?;
                    }
                }
            }
        }
        Ok(())
    }
    /// CONNECT streams recycle two DATA buffers and poll without a boxed future.
    pub fn poll_write_h2(
        &mut self,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> Option<std::task::Poll<Result<usize>>> {
        match self {
            Self::H2(writer) => Some(writer.poll_write(cx, data)),
            _ => None,
        }
    }
    pub fn finish(&mut self) -> Result<()> {
        match self {
            Self::Quic(s) => s.finish()?,
            Self::H3(s) => s.finish()?,
            Self::H2(s) => s.stream.send_data(H2Data::Owned(Bytes::new()), true)?,
        };
        Ok(())
    }
    pub fn reset(&mut self, code: quinn::VarInt) -> Result<()> {
        match self {
            Self::Quic(s) => s.reset(code)?,
            Self::H3(s) => s.reset(),
            Self::H2(s) => s.stream.send_reset(h2::Reason::CANCEL),
        };
        Ok(())
    }
}
pub enum RecvStream {
    Quic(quinn::RecvStream),
    H3 {
        stream: h3::H3Recv,
        pending: Bytes,
    },
    H2 {
        stream: h2::RecvStream,
        pending: Bytes,
    },
    H2Pending {
        response: std::pin::Pin<Box<h2::client::ResponseFuture>>,
        kind: StreamKind,
    },
}
impl fmt::Debug for RecvStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Quic(s) => f.debug_tuple("Quic").field(s).finish(),
            Self::H3 { pending, .. } => f
                .debug_struct("H3")
                .field("pending", &pending.len())
                .finish(),
            Self::H2 { pending, .. } => f
                .debug_struct("H2")
                .field("pending", &pending.len())
                .finish(),
            Self::H2Pending { kind, .. } => {
                f.debug_struct("H2Pending").field("kind", kind).finish()
            }
        }
    }
}
impl RecvStream {
    /// Cancel unread bytes. H2 cancellation is connection-wide for both stream
    /// halves and is issued through the paired SendStream reset guard.
    pub fn stop(&mut self) {
        match self {
            Self::Quic(s) => {
                let _ = s.stop(0u32.into());
            }
            Self::H3 { stream, .. } => stream.stop(),
            Self::H2 { .. } | Self::H2Pending { .. } => {}
        }
    }
    /// Direct non-allocating poll read fast-path for H2 streams (including pipelined
    /// `H2Pending`). Returns `None` for non-H2 transports.
    pub fn poll_read_h2(
        &mut self,
        cx: &mut std::task::Context<'_>,
        out: &mut [u8],
    ) -> Option<std::task::Poll<Result<Option<usize>>>> {
        use std::future::Future;
        if !matches!(self, Self::H2 { .. } | Self::H2Pending { .. }) {
            return None;
        }
        if out.is_empty() {
            return Some(std::task::Poll::Ready(Ok(Some(0))));
        }
        if let Self::H2Pending { response, kind } = self {
            match response.as_mut().poll(cx) {
                std::task::Poll::Pending => return Some(std::task::Poll::Pending),
                std::task::Poll::Ready(Err(e)) => {
                    return Some(std::task::Poll::Ready(Err(e.into())));
                }
                std::task::Poll::Ready(Ok(resp)) => {
                    if resp.status() != http::StatusCode::OK {
                        return Some(std::task::Poll::Ready(Err(response_error(kind, &resp))));
                    }
                    *self = Self::H2 {
                        stream: resp.into_body(),
                        pending: Bytes::new(),
                    };
                }
            }
        }
        let Self::H2 { stream, pending } = self else {
            unreachable!();
        };
        while pending.is_empty() {
            match stream.poll_data(cx) {
                std::task::Poll::Pending => return Some(std::task::Poll::Pending),
                std::task::Poll::Ready(None) => return Some(std::task::Poll::Ready(Ok(None))),
                std::task::Poll::Ready(Some(Err(e))) => {
                    return Some(std::task::Poll::Ready(Err(e.into())));
                }
                std::task::Poll::Ready(Some(Ok(data))) => *pending = data,
            }
        }
        let n = out.len().min(pending.len());
        out[..n].copy_from_slice(&pending[..n]);
        pending.advance(n);
        if let Err(e) = stream.flow_control().release_capacity(n) {
            return Some(std::task::Poll::Ready(Err(e.into())));
        }
        Some(std::task::Poll::Ready(Ok(Some(n))))
    }
    pub async fn read(&mut self, out: &mut [u8]) -> Result<Option<usize>> {
        if out.is_empty() {
            return Ok(Some(0));
        }
        if let Self::H2Pending { response, kind } = self {
            let resp = response.as_mut().await?;
            if resp.status() != http::StatusCode::OK {
                return Err(response_error(kind, &resp));
            }
            *self = Self::H2 {
                stream: resp.into_body(),
                pending: Bytes::new(),
            };
        }
        match self {
            Self::Quic(s) => Ok(s.read(out).await?),
            Self::H3 { stream, pending } => stream.read(out, pending).await,
            Self::H2 { stream, pending } => {
                while pending.is_empty() {
                    match stream.data().await {
                        Some(data) => *pending = data?,
                        None => return Ok(None),
                    }
                }
                let n = out.len().min(pending.len());
                out[..n].copy_from_slice(&pending[..n]);
                pending.advance(n);
                stream.flow_control().release_capacity(n)?;
                Ok(Some(n))
            }
            Self::H2Pending { .. } => unreachable!(),
        }
    }
    pub async fn read_exact(&mut self, mut out: &mut [u8]) -> Result<()> {
        while !out.is_empty() {
            let n = self.read(out).await?.context("unexpected stream EOF")?;
            out = &mut out[n..];
        }
        Ok(())
    }
    pub async fn read_to_end(&mut self, limit: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut chunk = [0; 8192];
        while let Some(n) = self.read(&mut chunk).await? {
            ensure!(out.len() + n <= limit, "stream body exceeds limit");
            out.extend_from_slice(&chunk[..n]);
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_streams: u32,
    pub stream_window: u32,
    /// Initial byte credit. Keep this small until the connection role is authenticated.
    pub connection_window: u32,
    /// Lifetime connection budget for buffered short-DATA framing overhead.
    /// Unlike byte credit, h2 cannot resize this after its handshake. Size it for
    /// the largest receive window this physical connection can use.
    pub data_frame_budget: usize,
}
impl Limits {
    pub const MIN_DATA_FRAME_BUDGET: usize = 32 * 1024;
    /// Caps h2's overhead allowance per physical connection, including pending
    /// authentication: roughly 8192 consecutive unread one-byte frames. Consumed
    /// frames and larger DATA replenish this allowance; this is separate from
    /// payload credit, not an allocation or an RSS guarantee.
    pub const MAX_DATA_FRAME_BUDGET: usize = 2 * 1024 * 1024;

    pub fn data_frame_budget_for_window(max_receive_window: u32) -> usize {
        // Match h2's window-based policy, but use the final role window instead
        // of the preauth window and cap overhead even for large byte windows.
        (max_receive_window as usize / 2)
            .clamp(Self::MIN_DATA_FRAME_BUDGET, Self::MAX_DATA_FRAME_BUDGET)
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            (Self::MIN_DATA_FRAME_BUDGET..=Self::MAX_DATA_FRAME_BUDGET)
                .contains(&self.data_frame_budget),
            "H2 DATA frame budget outside bounded range"
        );
        Ok(())
    }
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_streams: 1024,
            stream_window: 4 * 1024 * 1024,
            connection_window: 16 * 1024 * 1024,
            data_frame_budget: Self::data_frame_budget_for_window(16 * 1024 * 1024),
        }
    }
}
static NEXT_ID: AtomicUsize = AtomicUsize::new(1);
const H2_ID_TAG: usize = 1usize << (usize::BITS - 1);
const APPLICATION_GOAWAY: u32 = 0xd0d0_0000;
const MAX_PREAUTH_UNMATCHED_REQUESTS: usize = 16;

fn next_h2_id() -> usize {
    H2_ID_TAG | (NEXT_ID.fetch_add(1, Ordering::Relaxed) & !H2_ID_TAG)
}

fn format_h2_error(err: &h2::Error) -> String {
    let preview = err.debug_data().filter(|d| !d.is_empty()).map(|data| {
        let len = data.len();
        let shown = &data[..len.min(64)];
        let escaped: String = String::from_utf8_lossy(shown).escape_debug().collect();
        if len > 64 {
            format!("\"{escaped}\"..(+{} bytes)", len - 64)
        } else {
            format!("\"{escaped}\"")
        }
    });
    match (err.reason(), preview) {
        (Some(reason), Some(data)) => {
            let role = if err.is_remote() {
                "Remote"
            } else if err.is_library() {
                "Library"
            } else {
                "User"
            };
            format!("{reason:?}, {role} ({reason}), data={data}")
        }
        (Some(reason), None) => {
            let role = if err.is_remote() {
                "Remote"
            } else if err.is_library() {
                "Library"
            } else {
                "User"
            };
            format!("{reason:?}, {role} ({reason})")
        }
        (None, _) => err.to_string(),
    }
}

fn driver_result(result: std::result::Result<(), h2::Error>) -> Option<CloseReason> {
    let modern_code = result
        .as_ref()
        .err()
        .filter(|e| e.is_go_away() && e.reason() == Some(h2::Reason::NO_ERROR))
        .and_then(|e| e.debug_data())
        .and_then(|data| match data.as_ref() {
            b"dodo:kick" => Some(2),
            b"dodo:replace" => Some(3),
            _ => None,
        });
    let application_code = result
        .as_ref()
        .err()
        .filter(|e| e.is_go_away())
        .and_then(|e| e.reason())
        .map(u32::from)
        .filter(|code| code & 0xffff_0000 == APPLICATION_GOAWAY)
        .map(|code| u64::from(code & 0xffff))
        .or(modern_code);
    let message = match &result {
        Ok(()) => "H2 driver: Ok(())".to_string(),
        Err(err) => format!("H2 driver: {}", format_h2_error(err)),
    };
    Some(CloseReason {
        message,
        application_code,
    })
}

fn closed(message: impl ToString) -> Option<CloseReason> {
    Some(CloseReason {
        message: message.to_string(),
        application_code: None,
    })
}

pub fn client_tls(spec: &TlsSpec) -> Result<Arc<rustls::ClientConfig>> {
    let camouflage = dodo_core::camouflage_parse("noop");
    // Existing verifier/material loader is shared. Rebuild with TLS1.3-only for production.
    let mut cfg = if spec.mode == dodo_core::profile::TlsMode::Dev {
        (*dodo_core::quic_tls::build_client_config(spec, &*camouflage, false, None)?).clone()
    } else {
        rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_root_certificates(dodo_core::quic_tls::client_material_from_spec(spec)?.roots)
            .with_no_client_auth()
    };
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    cfg.enable_early_data = false;
    Ok(Arc::new(cfg))
}
pub fn server_tls(spec: &TlsSpec) -> Result<Arc<rustls::ServerConfig>> {
    let m = dodo_core::quic_tls::server_material_from_spec(spec)?;
    let mut cfg = rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(m.cert_chain, m.key)?;
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    cfg.max_early_data_size = 0;
    Ok(Arc::new(cfg))
}

pub async fn dial_h2(
    peer: SocketAddr,
    server_name: &str,
    tls: Arc<rustls::ClientConfig>,
    limits: Limits,
) -> Result<Connection> {
    dial_h2_with_protector(peer, server_name, tls, limits, None).await
}

/// Protect the physical socket before any TCP, TLS or HTTP/2 traffic.
pub async fn dial_h2_with_protector(
    peer: SocketAddr,
    server_name: &str,
    tls: Arc<rustls::ClientConfig>,
    limits: Limits,
    protector: Option<&dyn dodo_core::SocketProtector>,
) -> Result<Connection> {
    limits.validate()?;
    let socket = match peer {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    if let Some(protector) = protector {
        protector.protect(socket.as_native_socket())?;
        #[cfg(target_os = "android")]
        tracing::debug!("H2 socket protected before connect");
    }
    let stream = socket.connect(peer).await?;
    stream.set_nodelay(true)?;
    let name = rustls::pki_types::ServerName::try_from(server_name.to_owned())?;
    let tls = tokio_rustls::TlsConnector::from(tls)
        .connect(name, stream)
        .await?;
    ensure!(
        tls.get_ref().1.alpn_protocol() == Some(b"h2"),
        "server did not negotiate h2"
    );
    ensure!(
        tls.get_ref().1.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3),
        "TLS1.3 required"
    );
    let (sender, connection) = h2::client::Builder::new()
        .enable_push(false)
        .initial_window_size(limits.stream_window)
        .initial_connection_window_size(limits.connection_window)
        .data_frame_budget(limits.data_frame_budget)
        .max_concurrent_streams(limits.max_streams)
        .max_frame_size(64 * 1024)
        .max_send_buffer_size(dodo_core::capacity::H2_SEND_BUFFER_BYTES)
        .max_header_list_size(8192)
        .max_concurrent_reset_streams(64)
        .max_local_error_reset_streams(Some(64))
        .handshake(tls)
        .await?;
    let (close, mut cancel) = watch::channel::<Option<CloseReason>>(None);
    let notify = close.clone();
    let (receive_window, mut resize) = watch::channel(limits.connection_window);
    let resource_permits = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut driver = H2DriverResources {
        connection,
        _permits: resource_permits.clone(),
    };
    let task = tokio::spawn(async move {
        let resources = &mut driver;
        let mut connection = &mut resources.connection;
        let mut resize_open = true;
        let reason = loop {
            tokio::select! {
                r = &mut connection => break driver_result(r),
                _ = cancel.changed() => break None,
                r = resize.changed(), if resize_open => { if r.is_err() { resize_open = false; } else { connection.set_target_window_size(*resize.borrow()); } }
            }
        };
        if let Some(reason) = reason {
            notify.send_if_modified(|v| {
                if v.is_none() {
                    *v = Some(reason);
                    true
                } else {
                    false
                }
            });
        }
    });
    let (_, rx) = mpsc::channel(1);
    Ok(Connection::H2(Arc::new(H2Session {
        id: next_h2_id(),
        peer,
        authority: format!("{server_name}:{}", peer.port()),
        sender: Some(Mutex::new(sender)),
        incoming: Mutex::new(rx),
        close,
        retired: watch::channel(false).0,
        driver: task.abort_handle(),
        receive_window,
        resource_permits,
        authenticated: Arc::new(AtomicBool::new(false)),
        preauth_unmatched: Arc::new(AtomicUsize::new(0)),
    })))
}

const DEFAULT_HOME_HTML: &[u8] = include_bytes!("home.html");
static HOME_HTML: OnceLock<Bytes> = OnceLock::new();
const NOT_FOUND_HTML: &[u8] =
    b"<!doctype html><title>404 Not Found</title><h1>404 Not Found</h1>\n";

fn home_html() -> &'static Bytes {
    HOME_HTML.get_or_init(|| {
        if let Some(path) = std::env::var_os("DODO_WEB_INDEX_HTML")
            && !path.is_empty()
            && let Ok(bytes) = std::fs::read(&path)
        {
            return Bytes::from(bytes);
        }
        Bytes::from_static(DEFAULT_HOME_HTML)
    })
}

pub(crate) fn not_found_response_static(head_only: bool) -> (http::Response<()>, Bytes) {
    let response = http::Response::builder()
        .status(http::StatusCode::NOT_FOUND)
        .header(http::header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(http::header::CACHE_CONTROL, "no-cache")
        .header(http::header::CONTENT_LENGTH, NOT_FOUND_HTML.len())
        .body(())
        .expect("static 404 headers");
    let body = if head_only {
        Bytes::new()
    } else {
        Bytes::from_static(NOT_FOUND_HTML)
    };
    (response, body)
}

pub(crate) fn not_found_response<B>(request: &http::Request<B>) -> (http::Response<()>, Bytes) {
    not_found_response_static(request.method() == http::Method::HEAD)
}

fn home_response<B>(request: &http::Request<B>) -> Option<(http::Response<()>, Bytes)> {
    if request.uri().path() != "/"
        || !matches!(*request.method(), http::Method::GET | http::Method::HEAD)
    {
        return None;
    }
    let html = home_html();
    let response = http::Response::builder()
        .header(http::header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(http::header::CONTENT_LENGTH, html.len())
        .body(())
        .expect("static homepage headers");
    let body = if request.method() == http::Method::HEAD {
        Bytes::new()
    } else {
        html.clone()
    };
    Some((response, body))
}

fn configure_h2_keepalive(stream: &tokio::net::TcpStream) {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    #[cfg(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "illumos",
        target_os = "ios",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "windows",
    ))]
    let keepalive = keepalive.with_retries(3);
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive);
}

pub async fn accept_h2(
    stream: tokio::net::TcpStream,
    tls: Arc<rustls::ServerConfig>,
    limits: Limits,
) -> Result<Connection> {
    limits.validate()?;
    let peer = stream.peer_addr()?;
    stream.set_nodelay(true)?;
    configure_h2_keepalive(&stream);
    let tls = tokio_rustls::TlsAcceptor::from(tls).accept(stream).await?;
    ensure!(
        tls.get_ref().1.alpn_protocol() == Some(b"h2"),
        "client did not negotiate h2"
    );
    #[cfg(target_os = "linux")]
    h2_tcp::prefer_bbr(tls.get_ref().0);
    let connection = h2::server::Builder::new()
        .initial_window_size(limits.stream_window)
        .initial_connection_window_size(limits.connection_window)
        .data_frame_budget(limits.data_frame_budget)
        .max_concurrent_streams(limits.max_streams)
        .max_frame_size(64 * 1024)
        .max_send_buffer_size(dodo_core::capacity::H2_SEND_BUFFER_BYTES)
        .max_header_list_size(8192)
        .max_concurrent_reset_streams(64)
        .max_local_error_reset_streams(Some(64))
        .handshake(tls)
        .await?;
    let (tx, rx) = mpsc::channel(limits.max_streams.max(1) as usize);
    let (close, mut cancel) = watch::channel::<Option<CloseReason>>(None);
    let notify = close.clone();
    let (receive_window, mut resize) = watch::channel(limits.connection_window);
    let resource_permits = Arc::new(std::sync::Mutex::new(Vec::new()));
    let authenticated = Arc::new(AtomicBool::new(false));
    let preauth_unmatched = Arc::new(AtomicUsize::new(0));
    let driver_authenticated = authenticated.clone();
    let driver_preauth_unmatched = preauth_unmatched.clone();
    let mut driver = H2DriverResources {
        connection,
        _permits: resource_permits.clone(),
    };
    let task = tokio::spawn(async move {
        let resources = &mut driver;
        let connection = &mut resources.connection;
        let mut resize_open = true;
        let mut reason_v1 = false;
        let result: Result<()> = async {
            loop {
                let item = tokio::select! {
                    r = connection.accept() => r,
                    r = resize.changed(), if resize_open => { if r.is_err() { resize_open = false; } else { connection.set_target_window_size(*resize.borrow()); } continue; },
                    _ = cancel.changed() => {
                        if !driver_authenticated.load(Ordering::Acquire) {
                            connection.abrupt_shutdown(h2::Reason::NO_ERROR);
                        } else {
                            let code = cancel.borrow().as_ref().and_then(|r| r.application_code).unwrap_or(0);
                            if reason_v1 {
                                let reason = match code { 2 => b"dodo:kick".as_slice(), 3 => b"dodo:replace".as_slice(), _ => b"" };
                                connection.abrupt_shutdown_with_debug_data(h2::Reason::NO_ERROR, Bytes::copy_from_slice(reason));
                            } else {
                                connection.abrupt_shutdown(h2::Reason::from(APPLICATION_GOAWAY | (code as u32 & 0xffff)));
                            }
                        }
                        // Poll the driver after scheduling GOAWAY; never retain a wedged peer.
                        let _ = tokio::time::timeout(Duration::from_millis(250), async {
                            while connection.accept().await.is_some() {}
                        }).await;
                        // Keep the socket alive briefly after the GOAWAY flush so concurrent
                        // peer writes do not turn the terminal reason into an immediate RST.
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        return Ok(());
                    }
                };
                let Some(item) = item else { return Ok(()); };
                let (request, mut respond) = item?;
                reason_v1 |= request.headers().get("x-dodo-close").is_some_and(|v| v == "reason-v1");
                if let Some((headers, body)) = home_response(&request) {
                    if !driver_authenticated.load(Ordering::Acquire)
                        && driver_preauth_unmatched.fetch_add(1, Ordering::Relaxed)
                            >= MAX_PREAUTH_UNMATCHED_REQUESTS
                    {
                        connection.abrupt_shutdown(h2::Reason::NO_ERROR);
                        let _ = tokio::time::timeout(Duration::from_millis(250), async {
                            while connection.accept().await.is_some() {}
                        }).await;
                        return Ok(());
                    }
                    if let Ok(mut stream) = respond.send_response(headers, body.is_empty())
                        && !body.is_empty()
                    {
                        let _ = stream.send_data(H2Data::Owned(body), true);
                    }
                    continue;
                }
                let kind = StreamKind::from_request(&request);
                if kind.is_none() {
                    if !driver_authenticated.load(Ordering::Acquire)
                        && driver_preauth_unmatched.fetch_add(1, Ordering::Relaxed)
                            >= MAX_PREAUTH_UNMATCHED_REQUESTS
                    {
                        connection.abrupt_shutdown(h2::Reason::NO_ERROR);
                        let _ = tokio::time::timeout(Duration::from_millis(250), async {
                            while connection.accept().await.is_some() {}
                        }).await;
                        return Ok(());
                    }
                    let (headers, body) = not_found_response(&request);
                    if let Ok(mut stream) = respond.send_response(headers, body.is_empty())
                        && !body.is_empty()
                    {
                        let _ = stream.send_data(H2Data::Owned(body), true);
                    }
                    continue;
                }
                let item = (kind.unwrap(), respond, request.into_body());
                if let Err(e) = tx.try_send(item) { let (_, mut response, _) = e.into_inner(); response.send_reset(h2::Reason::REFUSED_STREAM); }
            }
        }.await;
        notify.send_if_modified(|v| {
            if v.is_none() {
                let msg = match &result {
                    Ok(()) => "H2 driver: Ok(())".to_string(),
                    Err(err) => match err.downcast_ref::<h2::Error>() {
                        Some(h2_err) => format!("H2 driver: {}", format_h2_error(h2_err)),
                        None => format!("H2 driver: {err}"),
                    },
                };
                *v = closed(msg);
                true
            } else {
                false
            }
        });
    });
    Ok(Connection::H2(Arc::new(H2Session {
        id: next_h2_id(),
        peer,
        authority: String::new(),
        sender: None,
        incoming: Mutex::new(rx),
        close,
        retired: watch::channel(false).0,
        driver: task.abort_handle(),
        receive_window,
        resource_permits,
        authenticated,
        preauth_unmatched,
    })))
}

/// Bound the complete TCP/TLS/H2 handshake, including a peer that never sends SETTINGS.
pub async fn accept_h2_bounded(
    stream: tokio::net::TcpStream,
    tls: Arc<rustls::ServerConfig>,
    limits: Limits,
) -> Result<Connection> {
    tokio::time::timeout(Duration::from_secs(8), accept_h2(stream, tls, limits))
        .await
        .context("TLS/H2 handshake timeout")?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cloud_rules_requires_authenticated_http_session() {
        let kind = StreamKind::CloudRules;
        let request = kind.request("localhost").unwrap();
        assert_eq!(request.method(), http::Method::POST);
        assert_eq!(request.uri().path(), "/dodo/v1/cloud-rules");
        assert!(!request.headers().contains_key("capsule-protocol"));
        assert_eq!(StreamKind::from_request(&request), Some(kind.clone()));
        assert!(!kind.allowed_at(&StreamKind::Ping));
        assert!(!kind.allowed_at(&StreamKind::Auth));
        assert!(!kind.allowed_at(&StreamKind::Pool));
        assert!(kind.allowed_at(&StreamKind::Ip));
        assert!(kind.allowed_at(&kind));
    }

    #[test]
    fn udp_lane_requires_exact_route_and_capsule_header() {
        let mut request = StreamKind::UdpLane.request("localhost").unwrap();
        assert_eq!(request.uri().path(), "/dodo/v1/udp-pool");
        assert_eq!(
            StreamKind::from_request(&request),
            Some(StreamKind::UdpLane)
        );
        request
            .headers_mut()
            .append("capsule-protocol", "?1".parse().unwrap());
        assert_eq!(StreamKind::from_request(&request), None);
        request.headers_mut().remove("capsule-protocol");
        assert_eq!(StreamKind::from_request(&request), None);
        let legacy = StreamKind::IpCapsule.request("localhost").unwrap();
        assert_eq!(legacy.uri().path(), "/dodo/v1/ip");
        assert_eq!(
            StreamKind::from_request(&legacy),
            Some(StreamKind::IpCapsule)
        );
    }

    #[tokio::test]
    async fn h2_udp_lane_is_admitted_in_data_stage_with_capsule_framing() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (client, server) = pair(Limits::default()).await;
            let admission = async {
                let pending = server.accept_pending(StreamKind::Ip).await?;
                assert_eq!(pending.kind(), StreamKind::UdpLane);
                pending.respond(200, None).await
            };
            let ((mut send, _), (_, mut recv)) =
                tokio::try_join!(client.open_stream(StreamKind::UdpLane), admission,).unwrap();
            send.write_ip_packet(Bytes::from_static(b"packet"), true, true)
                .await
                .unwrap();
            send.finish().unwrap();
            let wire = recv.read_to_end(1024).await.unwrap();
            let mut wire = bytes::BytesMut::from(&wire[..]);
            let (datagram, packet) = dodo_core::capsule::decode_ip(&mut wire).unwrap().unwrap();
            assert!(datagram);
            assert_eq!(packet, Bytes::from_static(b"packet"));
            assert!(wire.is_empty());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn owned_ip_frames_cross_h2_windows_without_payload_changes() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (client, server) = pair(Limits::default()).await;
            for capsules in [false, true] {
                let kind = if capsules {
                    StreamKind::IpCapsule
                } else {
                    StreamKind::Ip
                };
                let (c, s) =
                    tokio::try_join!(client.open_stream(kind.clone()), server.accept_stream(kind))
                        .unwrap();
                let (mut send, _recv) = c;
                let (_send, mut recv) = s;
                let body = Bytes::from(vec![0x45; 65535]);
                let expected = body.clone();
                let writer = tokio::spawn(async move {
                    for datagram in [false, true] {
                        send.write_ip_packet(body.clone(), capsules, datagram)
                            .await
                            .unwrap();
                    }
                    send.finish().unwrap();
                });
                let wire = recv.read_to_end(140000).await.unwrap();
                writer.await.unwrap();
                let mut wire = bytes::BytesMut::from(&wire[..]);
                for datagram in [false, true] {
                    let body = if capsules {
                        let (actual, body) =
                            dodo_core::capsule::decode_ip(&mut wire).unwrap().unwrap();
                        assert_eq!(actual, datagram);
                        body
                    } else {
                        dodo_core::tunnel_frame::decode_owned(&mut wire).unwrap().1
                    };
                    assert_eq!(body, expected);
                }
                assert!(wire.is_empty());
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn h2_capsule_datagrams_and_reliable_ip_share_negotiated_stream() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (client, server) = pair(Limits::default()).await;
            let (c, s) = tokio::try_join!(
                client.open_stream(StreamKind::IpCapsule),
                server.accept_stream(StreamKind::IpCapsule)
            )
            .unwrap();
            let (mut send, _recv) = c;
            let (_send, mut recv) = s;
            let cases = [
                (dodo_core::capsule::DATAGRAM, &[0, 0x45, 1][..]),
                (dodo_core::capsule::IP_PACKET, &[0x45, 2][..]),
                (dodo_core::capsule::DATAGRAM, &[0, 0x45, 3][..]),
            ];
            for (ty, body) in cases {
                send.write_bytes(dodo_core::capsule::encode(ty, body).unwrap())
                    .await
                    .unwrap();
            }
            send.finish().unwrap();
            let wire = recv.read_to_end(1024).await.unwrap();
            let mut wire = bytes::BytesMut::from(&wire[..]);
            for (ty, body) in cases {
                let capsule = dodo_core::capsule::decode(&mut wire).unwrap();
                assert_eq!(capsule.ty, ty);
                assert_eq!(&capsule.body[..], body);
            }
            assert!(wire.is_empty());
            assert_eq!(
                client.send_datagram(Bytes::new()),
                Err(DatagramError::Disabled)
            );
        })
        .await
        .unwrap();
    }
    #[test]
    fn core_reserves_the_actual_finite_h2_frame_budget() {
        for window in [1, 64 * 1024, 512 * 1024, 4 * 1024 * 1024, 64 * 1024 * 1024] {
            assert_eq!(
                dodo_core::capacity::h2_frame_reservation(window),
                Limits::data_frame_budget_for_window(window) as u64
            );
        }
    }

    #[tokio::test]
    async fn physical_permit_lives_through_driver_shutdown_flush() {
        let (client, server) = pair(Limits::default()).await;
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        server
            .retain_resource_permit(slots.clone().try_acquire_owned().unwrap())
            .unwrap();
        server.close(0u32.into(), b"budget test");
        drop(server);
        assert_eq!(slots.available_permits(), 0);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            slots.available_permits(),
            0,
            "GOAWAY driver still owns the socket"
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while slots.available_permits() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("driver retained physical permit after teardown");
        client.close(0u32.into(), b"done");
    }

    #[tokio::test]
    async fn h2_short_data_burst_survives_receive_window_growth() {
        let (client, server) = pair(Limits {
            connection_window: 64 * 1024,
            ..Limits::default()
        })
        .await;
        client.set_receive_window(16 * 1024 * 1024);
        server.set_receive_window(16 * 1024 * 1024);
        let (opened, accepted) = tokio::join!(client.open_bi(), server.accept_bi());
        let (mut client_send, mut client_recv) = opened.unwrap();
        let (mut server_send, mut server_recv) = accepted.unwrap();
        for _ in 0..220 {
            client_send.write_all(&[3; 45]).await.unwrap();
            server_send.write_all(&[7; 45]).await.unwrap();
        }
        client_send.finish().unwrap();
        server_send.finish().unwrap();
        // Leave both consumers stalled while the drivers receive the whole burst.
        let closed = tokio::time::timeout(Duration::from_millis(250), async {
            tokio::select! { reason = client.closed() => reason, reason = server.closed() => reason }
        })
        .await;
        assert!(closed.is_err(), "short DATA burst closed H2: {closed:?}");
        assert_eq!(
            client_recv.read_to_end(16 * 1024).await.unwrap(),
            vec![7; 220 * 45]
        );
        assert_eq!(
            server_recv.read_to_end(16 * 1024).await.unwrap(),
            vec![3; 220 * 45]
        );
        client.close(0u32.into(), b"done");
        server.close(0u32.into(), b"done");
    }

    #[tokio::test]
    async fn h2_multiple_slow_streams_preserve_short_data_and_recover_budget() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (client, server) = pair(Limits {
                connection_window: 64 * 1024,
                data_frame_budget: Limits::data_frame_budget_for_window(512 * 1024),
                ..Limits::default()
            })
            .await;
            client.set_receive_window(512 * 1024);
            server.set_receive_window(512 * 1024);
            // Each round consumes 185680 overhead units per receiver. Without
            // releasing consumed DATA, the second round exceeds the 256 KiB cap.
            for _ in 0..3 {
                let mut reads = Vec::new();
                for byte in 0..4 {
                    let (opened, accepted) = tokio::join!(client.open_bi(), server.accept_bi());
                    let (mut client_send, client_recv) = opened.unwrap();
                    let (mut server_send, server_recv) = accepted.unwrap();
                    for _ in 0..220 {
                        client_send.write_all(&[byte; 45]).await.unwrap();
                        server_send.write_all(&[byte + 4; 45]).await.unwrap();
                    }
                    client_send.finish().unwrap();
                    server_send.finish().unwrap();
                    reads.push((byte, client_recv, server_recv));
                }
                let closed = tokio::time::timeout(Duration::from_millis(100), async {
                    tokio::select! { reason = client.closed() => reason, reason = server.closed() => reason }
                })
                .await;
                assert!(closed.is_err(), "slow streams closed H2: {closed:?}");
                for (byte, mut client_recv, mut server_recv) in reads {
                    assert_eq!(client_recv.read_to_end(16 * 1024).await.unwrap(), vec![byte + 4; 220 * 45]);
                    assert_eq!(server_recv.read_to_end(16 * 1024).await.unwrap(), vec![byte; 220 * 45]);
                }
            }
            client.close(0u32.into(), b"done");
            server.close(0u32.into(), b"done");
        })
        .await
        .expect("short DATA bursts must make bounded progress");
    }

    #[tokio::test]
    async fn h2_preauth_byte_credit_stays_small_until_role_negotiation() {
        let (client, server) = pair(Limits {
            connection_window: 64 * 1024,
            ..Limits::default()
        })
        .await;
        let (opened, accepted) = tokio::join!(client.open_bi(), server.accept_bi());
        let (mut send, _recv) = opened.unwrap();
        let (_send, mut recv) = accepted.unwrap();
        let mut writing = tokio::spawn(async move {
            send.write_all(&vec![9; 128 * 1024]).await.unwrap();
            send.finish().unwrap();
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut writing)
                .await
                .is_err(),
            "the larger lifetime frame budget must not expand preauth byte credit"
        );
        server.set_receive_window(256 * 1024);
        tokio::time::timeout(Duration::from_secs(2), writing)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            recv.read_to_end(128 * 1024).await.unwrap(),
            vec![9; 128 * 1024]
        );
        client.close(0u32.into(), b"done");
        server.close(0u32.into(), b"done");
    }

    #[tokio::test]
    async fn h2_unread_tiny_frame_flood_exhausts_finite_budget_in_both_directions() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for to_server in [true, false] {
                let (client, server) = pair(Limits {
                    connection_window: 64 * 1024,
                    ..Limits::default()
                })
                .await;
                let (opened, accepted) = tokio::join!(client.open_bi(), server.accept_bi());
                let (client_send, _client_recv) = opened.unwrap();
                let (server_send, _server_recv) = accepted.unwrap();
                let (mut send, receiver) = if to_server {
                    (client_send, &server)
                } else {
                    (server_send, &client)
                };
                // All payload fits preauth byte credit; only the independent
                // short-DATA budget rejects this unread framing amplification.
                let frames = Limits::MAX_DATA_FRAME_BUDGET / 255 + 1;
                assert!(frames < 64 * 1024);
                for _ in 0..frames {
                    if send.write_all(&[1]).await.is_err() {
                        break;
                    }
                }
                let reason = receiver.closed().await;
                assert!(
                    reason
                        .message
                        .contains("excessive load generating behavior")
                        || reason.message.contains("ENHANCE_YOUR_CALM, Library"),
                    "{reason}"
                );
                client.close(0u32.into(), b"done");
                server.close(0u32.into(), b"done");
            }
        })
        .await
        .expect("unread tiny-frame floods must be rejected within the finite budget");
    }

    #[tokio::test]
    async fn h2_empty_nonfinal_data_flood_remains_rejected() {
        let (client, server) = pair(Limits::default()).await;
        let (opened, accepted) = tokio::join!(client.open_bi(), server.accept_bi());
        let (SendStream::H2(mut send), _recv) = opened.unwrap() else {
            unreachable!()
        };
        let (_send, _recv) = accepted.unwrap();
        // h2 0.4.19 separately limits empty non-final DATA to 100 per connection.
        for _ in 0..101 {
            send.stream
                .send_data(H2Data::Owned(Bytes::new()), false)
                .unwrap();
        }
        let reason = tokio::time::timeout(Duration::from_secs(2), server.closed())
            .await
            .unwrap();
        assert!(
            reason
                .message
                .contains("excessive load generating behavior"),
            "{reason}"
        );
        client.close(0u32.into(), b"done");
    }

    #[tokio::test]
    async fn h2_receive_window_can_grow_after_role_negotiation() {
        let (client, server) = pair(Limits {
            connection_window: 64 * 1024,
            stream_window: 512 * 1024,
            ..Limits::default()
        })
        .await;
        let (release, wait) = tokio::sync::oneshot::channel();
        let worker = tokio::spawn(async move {
            let (mut send, mut recv) = server.accept_bi().await.unwrap();
            server.set_receive_window(256 * 1024);
            wait.await.unwrap();
            assert_eq!(
                recv.read_to_end(256 * 1024).await.unwrap(),
                vec![7; 128 * 1024]
            );
            send.write_all(b"ok").await.unwrap();
            send.finish().unwrap();
            server.closed().await;
        });
        let (mut send, mut recv) = client.open_bi().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), send.write_all(&vec![7; 128 * 1024]))
            .await
            .unwrap()
            .unwrap();
        send.finish().unwrap();
        release.send(()).unwrap();
        assert_eq!(recv.read_to_end(10).await.unwrap(), b"ok");
        client.close(0u32.into(), b"done");
        worker.await.unwrap();
    }
    fn pair_tls() -> (rustls::ClientConfig, rustls::ServerConfig) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let cert = dodo_core::quic_tls::generate_dev_cert("localhost").unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert_chain[0].clone()).unwrap();
        let mut server =
            rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_no_client_auth()
                .with_single_cert(cert.cert_chain, cert.key)
                .unwrap();
        server.alpn_protocols = vec![b"h2".to_vec()];
        let mut client =
            rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_root_certificates(roots)
                .with_no_client_auth();
        client.alpn_protocols = vec![b"h2".to_vec()];
        (client, server)
    }

    async fn pair(limits: Limits) -> (Connection, Connection) {
        let (client, server) = pair_tls();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (c, s) = tokio::join!(
            dial_h2(addr, "localhost", Arc::new(client), limits),
            async { accept_h2(listener.accept().await.unwrap().0, Arc::new(server), limits).await }
        );
        (c.unwrap(), s.unwrap())
    }

    #[derive(Default)]
    struct TestProtector {
        calls: AtomicUsize,
        deny: bool,
    }

    impl dodo_core::SocketProtector for TestProtector {
        fn protect(&self, fd: dodo_core::NativeSocket) -> std::io::Result<()> {
            // The dialer owns the socket throughout this synchronous callback.
            #[cfg(windows)]
            let fd = unsafe { std::os::windows::io::BorrowedSocket::borrow_raw(fd) };
            #[cfg(unix)]
            let fd = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) };
            let socket = socket2::SockRef::from(&fd);
            #[cfg(windows)]
            assert_eq!(socket.r#type()?, socket2::Type::STREAM);
            #[cfg(unix)]
            assert_eq!(
                socket.peer_addr().unwrap_err().kind(),
                std::io::ErrorKind::NotConnected
            );
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.deny {
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn h2_protects_before_connect_and_completes_handshake() {
        let (client, server) = pair_tls();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let protector = TestProtector::default();
        let limits = Limits::default();
        let dial = dial_h2_with_protector(
            addr,
            "localhost",
            Arc::new(client),
            limits,
            Some(&protector),
        );
        let accept = async {
            let (stream, _) = listener.accept().await?;
            assert_eq!(protector.calls.load(Ordering::Relaxed), 1);
            accept_h2(stream, Arc::new(server), limits).await
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::try_join!(dial, accept)
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(protector.calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn h2_protection_failure_aborts_before_tcp_connect() {
        let (client, _) = pair_tls();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let protector = TestProtector {
            deny: true,
            ..Default::default()
        };
        let dial = dial_h2_with_protector(
            listener.local_addr().unwrap(),
            "localhost",
            Arc::new(client),
            Limits::default(),
            Some(&protector),
        );
        let error = tokio::time::timeout(Duration::from_secs(1), dial)
            .await
            .unwrap()
            .expect_err("dial rejected");
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(protector.calls.load(Ordering::Relaxed), 1);
        assert!(
            tokio::time::timeout(Duration::from_millis(25), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn h2_packet_batch_has_bounded_data_frames_and_keeps_capsule_order() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (client, server) = pair(Limits::default()).await;
            let (client_stream, server_stream) = tokio::try_join!(
                client.open_stream(StreamKind::IpCapsule),
                server.accept_stream(StreamKind::IpCapsule),
            )
            .unwrap();
            let (mut send, _receive) = client_stream;
            let (_reply, RecvStream::H2 { mut stream, .. }) = server_stream else {
                unreachable!();
            };

            let first = [7; 5 * 1024];
            let second = [8; 10 * 1024];
            let overflow = [9; 2 * 1024];
            let mut batch = H2PacketBatch::default();
            assert!(batch.try_push(&first, true).unwrap());
            assert!(batch.try_push(&second, false).unwrap());
            assert!(!batch.try_push(&overflow, true).unwrap());
            batch.write(&mut send).await.unwrap();
            let frame = stream.data().await.unwrap().unwrap();
            let mut wire = bytes::BytesMut::from(frame.as_ref());
            for (datagram, body) in [(true, first.as_slice()), (false, second.as_slice())] {
                let actual = dodo_core::capsule::decode_ip(&mut wire).unwrap().unwrap();
                assert_eq!((actual.0, actual.1.as_ref()), (datagram, body));
            }
            assert!(wire.is_empty());
            stream.flow_control().release_capacity(frame.len()).unwrap();

            let mut batch = H2PacketBatch::default();
            for _ in 0..H2_PACKET_BATCH_LIMIT {
                assert!(batch.try_push(&[7], true).unwrap());
            }
            assert!(!batch.try_push(&[8], false).unwrap());

            let mut jumbo = H2PacketBatch::default();
            assert!(jumbo.try_push(&vec![9; H2_WRITE_CHUNK + 1], false).unwrap());
            assert!(!jumbo.try_push(&[8], false).unwrap());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn h2_concurrent_streams_preserve_payload_and_half_close_under_small_windows() {
        tokio::time::timeout(Duration::from_secs(15), async {
            let (client, server) = pair(Limits {
                max_streams: 32,
                stream_window: 1024,
                connection_window: 4096,
                data_frame_budget: Limits::data_frame_budget_for_window(4096),
            })
            .await;
            let server_conn = server.clone();
            let responder = tokio::spawn(async move {
                let mut tasks = tokio::task::JoinSet::new();
                for _ in 0..24 {
                    let (mut send, mut recv) = server_conn.accept_bi().await.unwrap();
                    tasks.spawn(async move {
                        let data = recv.read_to_end(256 * 1024).await.unwrap();
                        send.write_all(&data).await.unwrap();
                        send.finish().unwrap();
                    });
                }
                while let Some(r) = tasks.join_next().await {
                    r.unwrap();
                }
                server_conn.closed().await;
            });
            let mut tasks = tokio::task::JoinSet::new();
            for i in 0..24u8 {
                let c = client.clone();
                tasks.spawn(async move {
                    let (mut send, mut recv) = c.open_bi().await.unwrap();
                    let data = vec![i; 128 * 1024 + i as usize];
                    if i % 2 == 0 {
                        send.write_bytes(Bytes::copy_from_slice(&data))
                            .await
                            .unwrap();
                    } else {
                        send.write_all(&data).await.unwrap();
                    }
                    send.finish().unwrap();
                    assert_eq!(recv.read_to_end(256 * 1024).await.unwrap(), data);
                });
            }
            while let Some(r) = tasks.join_next().await {
                r.unwrap();
            }
            client.close(0u32.into(), b"done");
            responder.await.unwrap();
        })
        .await
        .expect("flow control must make progress");
    }

    #[tokio::test]
    async fn h2_reset_isolated_and_close_wakes_waiters() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (client, server) = pair(Limits::default()).await;
            let c = client.clone();
            let opened = tokio::spawn(async move { c.open_bi().await.unwrap() });
            let (mut send, _) = server.accept_bi().await.unwrap();
            let (_, mut recv) = opened.await.unwrap();
            send.reset(0u32.into()).unwrap();
            assert!(recv.read_to_end(4096).await.is_err());
            let c = client.clone();
            let opened = tokio::spawn(async move { c.open_bi().await.unwrap() });
            let (mut send, _) = server.accept_bi().await.unwrap();
            let (_, mut recv) = opened.await.unwrap();
            send.write_all(b"still alive").await.unwrap();
            send.finish().unwrap();
            assert_eq!(recv.read_to_end(4096).await.unwrap(), b"still alive");
            client.close(0u32.into(), b"done");
            server.closed().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn h2_modern_kick_uses_no_error_with_debug_data() {
        let (client, server) = pair(Limits::default()).await;
        let (c, s) = tokio::try_join!(client.open_bi(), server.accept_bi()).unwrap();
        for (mut send, _) in [c, s] {
            send.finish().unwrap();
        }
        server.mark_authenticated();
        server.close(2u32.into(), b"kicked");
        let reason = tokio::time::timeout(Duration::from_secs(2), client.closed())
            .await
            .unwrap();
        assert_eq!(reason.application_code, Some(2), "{reason:?}");
        assert!(
            reason.message.contains("NO_ERROR") && reason.message.contains("dodo:kick"),
            "{reason:?}"
        );
    }

    #[tokio::test]
    async fn h2_kick_delivers_terminal_reason() {
        let (client, server) = pair(Limits::default()).await;
        server.mark_authenticated();
        server.close(2u32.into(), b"kicked");
        drop(server);
        let reason = tokio::time::timeout(Duration::from_secs(2), client.closed())
            .await
            .unwrap();
        assert_eq!(reason.application_code, Some(2), "{reason:?}");
    }

    #[tokio::test]
    async fn h2_unauthenticated_close_sends_no_error_without_dodo_goaway_code() {
        let (client, server) = pair(Limits::default()).await;
        assert!(!server.is_authenticated());
        server.close(1u32.into(), b"control accept timeout");
        drop(server);
        let reason = tokio::time::timeout(Duration::from_secs(2), client.closed())
            .await
            .unwrap();
        assert_eq!(reason.application_code, None, "{reason:?}");
        assert!(
            !reason.message.contains("dodo") && !reason.message.contains("0xd0d0"),
            "{reason:?}"
        );
    }

    #[tokio::test]
    async fn h2_missing_dodo_header_returns_404_html_and_caps_unmatched_at_16() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let spec = dodo_core::TlsSpec::default();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server_tls_cfg = server_tls(&spec).unwrap();
            let client_tls_cfg = client_tls(&spec).unwrap();
            let server_task = tokio::spawn(async move {
                accept_h2(
                    listener.accept().await.unwrap().0,
                    server_tls_cfg,
                    Limits::default(),
                )
                .await
                .unwrap()
            });
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let tls = tokio_rustls::TlsConnector::from(client_tls_cfg)
                .connect("localhost".try_into().unwrap(), tcp)
                .await
                .unwrap();
            let (sender, h2_conn) = h2::client::handshake(tls).await.unwrap();
            let (err_tx, mut err_rx) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                let _ = err_tx.send(h2_conn.await);
            });
            let server = server_task.await.unwrap();

            // Probe /dodo/v1/ping without x-dodo-close: reason-v1 must get a generic 404 HTML response.
            let mut ready = sender.clone().ready().await.unwrap();
            let req = http::Request::builder()
                .method("POST")
                .uri("https://localhost/dodo/v1/ping")
                .header("content-type", "application/octet-stream")
                .body(())
                .unwrap();
            let (resp_fut, _send) = ready.send_request(req, true).unwrap();
            let resp = resp_fut.await.unwrap();
            assert_eq!(resp.status(), http::StatusCode::NOT_FOUND);
            assert_eq!(
                resp.headers().get(http::header::CONTENT_TYPE).unwrap(),
                "text/html; charset=utf-8"
            );
            assert_eq!(
                resp.headers().get(http::header::CACHE_CONTROL).unwrap(),
                "no-cache"
            );
            let mut body = resp.into_body();
            let chunk = body.data().await.unwrap().unwrap();
            assert!(
                String::from_utf8_lossy(&chunk).contains("<h1>404 Not Found</h1>"),
                "{chunk:?}"
            );

            // Up to 16 total unmatched pre-auth requests are answered; the 17th closes cleanly.
            for i in 1..MAX_PREAUTH_UNMATCHED_REQUESTS {
                let mut ready = sender.clone().ready().await.unwrap();
                let req = http::Request::builder()
                    .method("GET")
                    .uri(format!("https://localhost/probe-{i}"))
                    .body(())
                    .unwrap();
                let (resp_fut, _) = ready.send_request(req, true).unwrap();
                let resp = resp_fut.await.unwrap();
                assert_eq!(resp.status(), http::StatusCode::NOT_FOUND);
            }
            let mut ready = sender.clone().ready().await.unwrap();
            let req = http::Request::builder()
                .method("GET")
                .uri("https://localhost/probe-17")
                .body(())
                .unwrap();
            let (resp_fut, _) = ready.send_request(req, true).unwrap();
            assert!(resp_fut.await.is_err());
            let driver_res = (&mut err_rx).await.unwrap();
            assert!(
                driver_res.is_ok(),
                "expected clean NO_ERROR: {driver_res:?}"
            );
            drop(server);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn h2_stable_id_tagged_high_bit_never_collides_with_quic() {
        let (client, server) = pair(Limits::default()).await;
        assert_ne!(client.stable_id() & H2_ID_TAG, 0);
        assert_ne!(server.stable_id() & H2_ID_TAG, 0);
    }

    #[tokio::test]
    async fn h2_oversized_goaway_debug_data_is_truncated_in_close_reason() {
        let (client, server) = pair(Limits::default()).await;
        let big = Bytes::from(vec![b'A'; 4096]);
        // Simulate oversized server GOAWAY via driver_result truncation check.
        let h2_server = server.clone();
        h2_server.mark_authenticated();
        let _ = (client, server, big);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (raw_c, raw_s) = tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        let raw_c = raw_c.unwrap();
        let (raw_s, _) = raw_s.unwrap();
        let (c_res, h2_s) =
            tokio::join!(h2::client::handshake(raw_c), h2::server::handshake(raw_s),);
        let (_send_req, h2_c) = c_res.unwrap();
        let mut h2_s = h2_s.unwrap();
        h2_s.abrupt_shutdown_with_debug_data(h2::Reason::NO_ERROR, Bytes::from(vec![b'X'; 4096]));
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let server_drive = tokio::spawn(async move {
            while h2_s.accept().await.is_some() {}
            let _ = done_rx.await;
        });
        let err = h2_c.await.unwrap_err();
        let _ = done_tx.send(());
        assert_eq!(err.debug_data().unwrap().len(), 256);
        let reason = driver_result(Err(err)).unwrap();
        assert!(
            reason.message.contains("..(+192 bytes)"),
            "{}",
            reason.message
        );
        assert!(reason.message.len() < 256, "{}", reason.message);
        server_drive.await.unwrap();
    }

    #[tokio::test]
    async fn h2_refused_stream_flood_triggers_enhance_your_calm() {
        use tokio::io::AsyncWriteExt;
        tokio::time::timeout(Duration::from_secs(5), async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (raw_c, raw_s) =
                tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
            let mut raw_c = raw_c.unwrap();
            let (raw_s, _) = raw_s.unwrap();
            let (flood_tx, flood_rx) = tokio::sync::oneshot::channel::<()>();
            let client_task = tokio::spawn(async move {
                // Client preface + empty SETTINGS frame.
                raw_c
                    .write_all(
                        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00",
                    )
                    .await
                    .unwrap();
                let headers_frame = |stream_id: u32, flags: u8| -> Vec<u8> {
                    // Minimal HPACK: :method GET (0x82), :path / (0x84), :scheme https (0x87), :authority a (0x41 0x01 'a')
                    let hpack = [0x82u8, 0x84, 0x87, 0x41, 0x01, b'a'];
                    let mut frame = Vec::with_capacity(9 + hpack.len());
                    frame.extend_from_slice(&(hpack.len() as u32).to_be_bytes()[1..]);
                    frame.push(0x01); // HEADERS
                    frame.push(flags);
                    frame.extend_from_slice(&stream_id.to_be_bytes());
                    frame.extend_from_slice(&hpack);
                    frame
                };
                // Stream 1 stays open (END_HEADERS only = 0x04), occupying max_concurrent_streams=1.
                raw_c.write_all(&headers_frame(1, 0x04)).await.unwrap();
                let _ = flood_rx.await;
                // Streams 3, 5, 7, 9, 11, 13 exceed max_concurrent_streams=1 and get REFUSED_STREAM until GOAWAY(ENHANCE_YOUR_CALM).
                for n in 0..8u32 {
                    let id = 3 + n * 2;
                    if raw_c.write_all(&headers_frame(id, 0x05)).await.is_err() {
                        break;
                    }
                }
                // The first read could return only SETTINGS. Keep the socket
                // alive until the server reports its HTTP/2 error below.
                raw_c
            });

            let mut h2_s = h2::server::Builder::new()
                .max_concurrent_streams(1)
                .max_local_error_reset_streams(Some(4))
                .handshake::<_, Bytes>(raw_s)
                .await
                .unwrap();

            let held = h2_s.accept().await.unwrap().unwrap();
            let _ = flood_tx.send(());
            let err = loop {
                match h2_s.accept().await {
                    Some(Ok(_)) => {}
                    Some(Err(e)) => break e,
                    None => panic!("expected ENHANCE_YOUR_CALM error"),
                }
            };
            assert_eq!(err.reason(), Some(h2::Reason::ENHANCE_YOUR_CALM));
            drop(held);
            drop(client_task.await.unwrap());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn h2_invalid_handshake_stream_is_rejected() {
        let (client, server) = pair(Limits::default()).await;
        let opening = tokio::spawn(async move { client.open_bi().await });
        assert!(server.accept_stream(StreamKind::Auth).await.is_err());
        let _ = opening.await;
        assert!(server.close_reason().is_some());
    }
    #[tokio::test]
    async fn h2_connect_duplex_and_refusal() -> anyhow::Result<()> {
        tokio::time::timeout(Duration::from_secs(20), async {
            let (client, server) = pair(Limits::default()).await;
            let destination = "127.0.0.1:443".parse()?;
            let (opened, accepted) = tokio::try_join!(
                client.open_stream(StreamKind::Connect(destination)),
                async {
                    server
                        .accept_pending(StreamKind::Ip)
                        .await?
                        .respond(200, None)
                        .await
                }
            )?;
            let (mut cs, mut cr) = opened;
            let (mut ss, mut sr) = accepted;
            let upload = vec![0xa5; 8 * 1024 * 1024];
            let download = vec![0x3c; 8 * 1024 * 1024];
            let (_, _, received, response) = tokio::try_join!(
                async {
                    cs.write_bytes(bytes::Bytes::copy_from_slice(&upload))
                        .await?;
                    cs.finish()
                },
                async {
                    ss.write_bytes(bytes::Bytes::copy_from_slice(&download))
                        .await?;
                    ss.finish()
                },
                sr.read_to_end(upload.len()),
                cr.read_to_end(download.len()),
            )?;
            assert_eq!(received, upload);
            assert_eq!(response, download);
            let (opened, refused) = tokio::join!(
                client.open_stream(StreamKind::Connect(destination)),
                async {
                    server
                        .accept_pending(StreamKind::Ip)
                        .await?
                        .respond(502, Some("refused"))
                        .await
                }
            );
            let _ = refused?;
            let error = opened.unwrap_err();
            let error = error
                .downcast_ref::<ConnectError>()
                .expect("typed CONNECT rejection");
            assert_eq!(error.status, 502);
            assert_eq!(error.reason.as_deref(), Some("refused"));
            let (opened, accepted) = tokio::try_join!(
                client.open_stream(StreamKind::Connect(destination)),
                async {
                    server
                        .accept_pending(StreamKind::Ip)
                        .await?
                        .respond(200, None)
                        .await
                }
            )?;
            let (mut cs, mut cr) = opened;
            let (mut ss, mut sr) = accepted;
            ss.finish()?;
            assert_eq!(cr.read(&mut [0; 1]).await?, None);
            cs.write_all(b"after server EOF").await?;
            cs.finish()?;
            assert_eq!(sr.read_to_end(100).await?, b"after server EOF");
            let (opened, accepted) = tokio::try_join!(
                client.open_stream(StreamKind::Connect(destination)),
                async {
                    server
                        .accept_pending(StreamKind::Ip)
                        .await?
                        .respond(200, None)
                        .await
                }
            )?;
            let (mut cs, _cr) = opened;
            let (_ss, mut sr) = accepted;
            cs.reset(0u32.into())?;
            assert!(sr.read(&mut [0; 1]).await.is_err());

            Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn h2_connect_host_and_pipelined_open_roundtrip() -> Result<()> {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (client, server) = pair(Limits::default()).await;
            let target = ConnectHost::new("Example.COM.", 443)?;
            assert_eq!(target.host(), "example.com");
            assert_eq!(target.port(), 443);

            // Pipelined open writes request body before server responds with 200 OK.
            let (mut cs, mut cr) = client
                .open_connect_pipelined(StreamKind::ConnectHost(target.clone()))
                .await?;
            cs.write_all(b"pipelined-hello").await?;
            cs.finish()?;

            let pending = server.accept_pending(StreamKind::Ip).await?;
            assert_eq!(pending.kind(), StreamKind::ConnectHost(target));
            let (mut ss, mut sr) = pending.respond(200, None).await?;
            assert_eq!(sr.read_to_end(128).await?, b"pipelined-hello");
            ss.write_all(b"server-reply").await?;
            ss.finish()?;
            assert_eq!(cr.read_to_end(128).await?, b"server-reply");

            // Pipelined rejection surfaces ConnectError on first read.
            let (_cs2, mut cr2) = client
                .open_connect_pipelined(StreamKind::ConnectHost(ConnectHost::new(
                    "blocked.test",
                    80,
                )?))
                .await?;
            let pending2 = server.accept_pending(StreamKind::Ip).await?;
            let _ = pending2.respond(502, Some("destination")).await?;
            let err = cr2.read(&mut [0u8; 8]).await.unwrap_err();
            let ce = err.downcast_ref::<ConnectError>().expect("ConnectError");
            assert_eq!(ce.status, 502);
            assert_eq!(ce.reason.as_deref(), Some("destination"));
            Ok(())
        })
        .await?
    }
}
