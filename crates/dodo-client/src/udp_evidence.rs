//! Observe Quinn's actual socket, including before a connection exists. No payload capture.
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use serde_json::json;
use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Instant,
};

#[derive(Debug, Default)]
struct Counts {
    tx: u64,
    rx: u64,
    tx_bytes: u64,
    rx_bytes: u64,
    tx_errors: u64,
    rx_errors: u64,
    last_tx: Option<Instant>,
    last_rx: Option<Instant>,
    tx_sizes: [u64; 4],
    rx_sizes: [u64; 4],
    last_os_error: Option<i32>,
}

#[derive(Debug)]
pub struct ObservedUdp {
    socket: Arc<dyn AsyncUdpSocket>,
    counts: Mutex<Counts>,
    pub id: String,
    peer: SocketAddr,
    started: Instant,
}

impl ObservedUdp {
    pub fn new(socket: Arc<dyn AsyncUdpSocket>, peer: SocketAddr) -> Arc<Self> {
        let this = Arc::new(Self {
            socket,
            counts: Mutex::new(Counts::default()),
            id: uuid::Uuid::new_v4().to_string(),
            peer,
            started: Instant::now(),
        });
        this.snapshot("socket_created");
        let weak = Arc::downgrade(&this);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                let Some(socket) = weak.upgrade() else { break };
                socket.snapshot("periodic");
            }
        });
        this
    }
    fn evidence(&self, reason: &str) -> serde_json::Value {
        let c = self.counts.lock().unwrap();
        json!({"reason":reason, "socket_id": self.id, "peer": self.peer, "local": self.socket.local_addr().ok(),
            "age_ms": self.started.elapsed().as_millis() as u64,
            "udp_tx":c.tx, "udp_rx":c.rx, "tx_bytes":c.tx_bytes, "rx_bytes":c.rx_bytes,
            "tx_errors":c.tx_errors, "rx_errors":c.rx_errors, "last_os_error":c.last_os_error,
            "last_tx_ago_ms":c.last_tx.map(|t| t.elapsed().as_millis() as u64),
            "last_rx_ago_ms":c.last_rx.map(|t| t.elapsed().as_millis() as u64),
            "size_buckets_bytes":["<1200","1200","1201..1399",">=1400"], "tx_sizes":c.tx_sizes,"rx_sizes":c.rx_sizes})
    }
    pub fn snapshot(&self, reason: &str) {
        crate::flight_recorder::record("udp_socket", self.evidence(reason));
    }
}

fn bucket(size: usize) -> usize {
    match size {
        0..1200 => 0,
        1200 => 1,
        1201..1400 => 2,
        _ => 3,
    }
}
fn sizes(buckets: &mut [u64; 4], len: usize, stride: usize) -> u64 {
    let stride = stride.max(1);
    buckets[bucket(stride.min(len))] += (len / stride) as u64;
    if len % stride != 0 {
        buckets[bucket(len % stride)] += 1;
    }
    len.div_ceil(stride) as u64
}

impl AsyncUdpSocket for ObservedUdp {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.socket.clone().create_io_poller()
    }
    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        let result = self.socket.try_send(t);
        let mut c = self.counts.lock().unwrap();
        match &result {
            Ok(()) => {
                c.tx += sizes(
                    &mut c.tx_sizes,
                    t.contents.len(),
                    t.segment_size.unwrap_or(t.contents.len()),
                );
                c.tx_bytes += t.contents.len() as u64;
                c.last_tx = Some(Instant::now());
            }
            Err(e) if e.kind() != io::ErrorKind::WouldBlock => {
                c.tx_errors += 1;
                c.last_os_error = e.raw_os_error();
            }
            _ => {}
        }
        result
    }
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let result = self.socket.poll_recv(cx, bufs, meta);
        let mut c = self.counts.lock().unwrap();
        match &result {
            Poll::Ready(Ok(n)) => {
                for m in &meta[..*n] {
                    c.rx += sizes(&mut c.rx_sizes, m.len, m.stride);
                    c.rx_bytes += m.len as u64;
                    c.last_rx = Some(Instant::now());
                }
            }
            Poll::Ready(Err(e)) if e.kind() != io::ErrorKind::WouldBlock => {
                c.rx_errors += 1;
                c.last_os_error = e.raw_os_error();
            }
            _ => {}
        }
        result
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.socket.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.socket.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.socket.may_fragment()
    }
}

impl Drop for ObservedUdp {
    fn drop(&mut self) {
        self.snapshot("socket_dropped");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quinn::Runtime;
    #[tokio::test]
    async fn failed_handshake_retains_actual_transmit_and_zero_receive() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        // A live UDP receiver silently discards QUIC, like a path blackhole.
        let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = blackhole.local_addr().unwrap();
        let raw = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let socket = ObservedUdp::new(quinn::TokioRuntime.wrap_udp_socket(raw).unwrap(), peer);
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            Default::default(),
            None,
            socket.clone(),
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        let tls =
            dodo_core::quic_tls::insecure_client_config_with(&*dodo_core::camouflage::from_env());
        let cfg = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
        ));
        let connecting = endpoint.connect_with(cfg, peer, "localhost").unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), connecting)
                .await
                .is_err()
        );
        let evidence = socket.evidence("test_timeout");
        assert!(evidence["udp_tx"].as_u64().unwrap() > 0);
        assert_eq!(evidence["udp_rx"], 0);
        assert_ne!(evidence["local"], serde_json::Value::Null);
        assert_eq!(evidence["tx_errors"], 0);
    }
    #[test]
    fn segmented_datagrams_keep_real_sizes() {
        let mut b = [0; 4];
        assert_eq!(sizes(&mut b, 2500, 1200), 3);
        assert_eq!(b, [1, 2, 0, 0]);
    }
}
