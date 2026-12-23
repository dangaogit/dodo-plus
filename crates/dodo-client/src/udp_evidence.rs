//! Observe Quinn's actual socket, including before a connection exists. No payload capture.
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use serde_json::json;
use std::{
    io::{self, IoSliceMut},
    net::{SocketAddr, UdpSocket},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Instant,
};

#[cfg(any(target_os = "linux", target_os = "android"))]
mod errqueue;

/// Best effort. Lack of kernel support must never prevent a QUIC dial.
pub fn enable_ip_recverr(sock: &UdpSocket) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    errqueue::enable(sock);
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = sock;
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
#[derive(Debug, serde::Serialize)]
struct IcmpSocketError {
    origin: u8,
    #[serde(rename = "type")]
    icmp_type: u8,
    code: u8,
    kind: &'static str,
    next_hop_mtu: Option<u32>,
    offender_ip: Option<std::net::IpAddr>,
    destination: Option<SocketAddr>,
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
impl IcmpSocketError {
    fn parse(
        origin: u8,
        icmp_type: u8,
        code: u8,
        info: u32,
        offender_ip: Option<std::net::IpAddr>,
        destination: Option<SocketAddr>,
    ) -> Option<Self> {
        // Linux UAPI SO_EE_ORIGIN_ICMP and SO_EE_ORIGIN_ICMP6.
        const ICMP: u8 = 2;
        const ICMP6: u8 = 3;
        let kind = match (origin, icmp_type, code) {
            (ICMP, 3, 0) => "network_unreachable",
            (ICMP, 3, 1) => "host_unreachable",
            (ICMP, 3, 3) | (ICMP6, 1, 4) => "port_unreachable",
            (ICMP, 3, 4) => "frag_needed",
            (ICMP, 3, 13) | (ICMP6, 1, 1) => "admin_prohibited",
            (ICMP, 3, _) | (ICMP6, 1, _) => "destination_unreachable",
            (ICMP6, 2, _) => "packet_too_big",
            (ICMP | ICMP6, _, _) => "other",
            _ => return None, // e.g. local socket errors, not ICMP evidence
        };
        let next_hop_mtu =
            matches!((origin, icmp_type, code), (ICMP, 3, 4) | (ICMP6, 2, _)).then_some(info);
        Some(Self {
            origin,
            icmp_type,
            code,
            kind,
            next_hop_mtu,
            offender_ip,
            destination,
        })
    }
}

#[derive(Debug, Default)]
struct Counts {
    tx: u64,
    rx: u64,
    tx_bytes: u64,
    rx_bytes: u64,
    tx_errors: u64,
    rx_errors: u64,
    icmp_errors: u64,
    last_tx: Option<Instant>,
    last_rx: Option<Instant>,
    tx_sizes: [u64; 4],
    rx_sizes: [u64; 4],
    last_os_error: Option<i32>,
}

#[derive(Debug)]
pub struct ObservedUdp {
    socket: Arc<dyn AsyncUdpSocket>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    err_sock: Option<UdpSocket>,
    counts: Mutex<Counts>,
    pub id: String,
    peer: SocketAddr,
    started: Instant,
}

impl ObservedUdp {
    pub fn new(socket: Arc<dyn AsyncUdpSocket>, peer: SocketAddr) -> Arc<Self> {
        Self::new_with_error_socket(socket, peer, None)
    }

    pub fn new_with_error_socket(
        socket: Arc<dyn AsyncUdpSocket>,
        peer: SocketAddr,
        err_sock: Option<UdpSocket>,
    ) -> Arc<Self> {
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        drop(err_sock);
        let this = Arc::new(Self {
            socket,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            err_sock,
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
    fn drain_error_queue(&self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(sock) = &self.err_sock {
            errqueue::drain(sock, |error| self.record_icmp(error));
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android", test))]
    fn record_icmp(&self, error: IcmpSocketError) {
        self.counts.lock().unwrap().icmp_errors += 1;
        crate::flight_recorder::record(
            "icmp_error",
            json!({
                "source":"ip_recverr", "socket_id":self.id, "peer":self.peer,
                "protocol":"udp", "local": self.socket.local_addr().ok(), "error":error,
            }),
        );
    }

    fn evidence(&self, reason: &str) -> serde_json::Value {
        let c = self.counts.lock().unwrap();
        json!({"reason":reason, "socket_id": self.id, "peer": self.peer, "local": self.socket.local_addr().ok(),
            "age_ms": self.started.elapsed().as_millis() as u64,
            "udp_tx":c.tx, "udp_rx":c.rx, "tx_bytes":c.tx_bytes, "rx_bytes":c.rx_bytes,
            "tx_errors":c.tx_errors, "rx_errors":c.rx_errors, "icmp_errors":c.icmp_errors, "last_os_error":c.last_os_error,
            "last_tx_ago_ms":c.last_tx.map(|t| t.elapsed().as_millis() as u64),
            "last_rx_ago_ms":c.last_rx.map(|t| t.elapsed().as_millis() as u64),
            "size_buckets_bytes":["<1200","1200","1201..1399",">=1400"], "tx_sizes":c.tx_sizes,"rx_sizes":c.rx_sizes})
    }
    pub fn snapshot(&self, reason: &str) {
        self.drain_error_queue();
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
                drop(c);
                #[cfg(windows)]
                crate::win::evidence::udp_error(e);
                self.drain_error_queue();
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
                drop(c);
                #[cfg(windows)]
                crate::win::evidence::udp_error(e);
                self.drain_error_queue();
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
    async fn icmp_errors_are_classified_and_recorded_per_socket() {
        crate::flight_recorder::init();
        let peer = "192.0.2.1:443".parse().unwrap();
        let router = "192.0.2.2".parse().unwrap();
        let raw = UdpSocket::bind("127.0.0.1:0").unwrap();
        let socket = ObservedUdp::new(quinn::TokioRuntime.wrap_udp_socket(raw).unwrap(), peer);
        assert!(IcmpSocketError::parse(1, 3, 4, 1280, None, None).is_none());
        let cases = [
            (3, "port_unreachable", None),
            (4, "frag_needed", Some(1280)),
            (13, "admin_prohibited", None),
        ];
        for (code, _, _) in cases {
            socket.record_icmp(
                IcmpSocketError::parse(2, 3, code, 1280, Some(router), Some(peer)).unwrap(),
            );
        }
        socket.snapshot("test");
        let export = crate::flight_recorder::export();
        let events = export["events"].as_array().unwrap();
        let mut errors = events
            .iter()
            .filter(|e| e["kind"] == "icmp_error" && e["data"]["socket_id"] == socket.id);
        for (code, kind, mtu) in cases {
            let data = &errors.next().unwrap()["data"];
            assert_eq!(data["source"], "ip_recverr");
            assert_eq!(data["peer"], peer.to_string());
            let error = &data["error"];
            assert_eq!(error["type"], 3);
            assert_eq!(error["code"], code);
            assert_eq!(error["kind"], kind);
            assert_eq!(error["next_hop_mtu"], json!(mtu));
            assert_eq!(error["offender_ip"], router.to_string());
            assert_eq!(error["destination"], peer.to_string());
        }
        assert!(events.iter().any(|e| e["kind"] == "udp_socket"
            && e["data"]["socket_id"] == socket.id
            && e["data"]["icmp_errors"] == 3));
    }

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
