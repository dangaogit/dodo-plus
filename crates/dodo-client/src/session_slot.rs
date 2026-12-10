//! Transport lifetime is independent of the TUN reader and DIRECT relays.
use std::sync::{Arc, Mutex};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::flow_mux::FlowMux;
use crate::packet_queue::PacketSender;

pub struct ActiveSession {
    pub conn: Option<dodo_transport::Connection>,
    pub tcp_connect: bool,
    pub udp_datagram: bool,
    pub(crate) traffic: crate::tun_pump::TrafficCounters,
    pub main_tx: PacketSender,
    pub mux: Option<Arc<FlowMux>>,
    pub data_tx: Option<PacketSender>,
    additional_data_senders: Vec<PacketSender>,
    shared_udp: bool,
    worker: Mutex<Option<JoinHandle<()>>>,
    cancelled: watch::Sender<bool>,
}

impl ActiveSession {
    pub fn new(
        main_tx: PacketSender,
        mux: Option<Arc<FlowMux>>,
        data_tx: Option<PacketSender>,
        worker: Option<JoinHandle<()>>,
        conn: Option<dodo_transport::Connection>,
    ) -> Self {
        Self {
            conn,
            tcp_connect: false,
            udp_datagram: false,
            traffic: Default::default(),
            main_tx,
            mux,
            data_tx,
            additional_data_senders: Vec::new(),
            shared_udp: false,
            worker: Mutex::new(worker),
            cancelled: watch::channel(false).0,
        }
    }
    pub fn with_udp_datagram(mut self, enabled: bool) -> Self {
        self.udp_datagram = enabled;
        self
    }
    pub fn with_tcp_connect(mut self, enabled: bool) -> Self {
        self.tcp_connect = enabled;
        self
    }
    pub fn with_traffic(mut self, traffic: crate::tun_pump::TrafficCounters) -> Self {
        self.traffic = traffic;
        self
    }
    pub(crate) fn with_data_senders(mut self, senders: Vec<PacketSender>) -> Self {
        let mut senders = senders.into_iter();
        self.data_tx = senders.next();
        self.additional_data_senders = senders.collect();
        self
    }
    pub(crate) fn with_shared_udp(mut self, enabled: bool) -> Self {
        self.shared_udp = enabled;
        self
    }
    pub(crate) fn packet_sender(&self, packet: &[u8]) -> &PacketSender {
        let Some(first) = &self.data_tx else {
            return &self.main_tx;
        };
        let endpoint = match dodo_core::view_udp_v4(packet) {
            Ok(udp) if udp.dst_port == 53 => return &self.main_tx,
            // Keep an internal UDP endpoint on the same NAT across destinations.
            // Slot indices are stable even when a physical connection is repaired.
            Ok(udp) => udp.src.to_bits().wrapping_add(u32::from(udp.src_port)),
            Err(_) if self.shared_udp => return &self.main_tx,
            Err(_) => 0,
        };
        match endpoint as usize % (1 + self.additional_data_senders.len()) {
            0 => first,
            slot => &self.additional_data_senders[slot - 1],
        }
    }
    fn stop(&self) {
        self.cancelled.send_replace(true);
        if let Some(worker) = self.worker.lock().expect("session worker").take() {
            worker.abort();
        }
    }
}

impl Drop for ActiveSession {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Clone)]
pub struct SessionSlot {
    tx: watch::Sender<Option<Arc<ActiveSession>>>,
}

impl Default for SessionSlot {
    fn default() -> Self {
        Self {
            tx: watch::channel(None).0,
        }
    }
}

impl SessionSlot {
    pub fn same_capture(&self, other: &Self) -> bool {
        self.tx.same_channel(&other.tx)
    }
    pub fn snapshot(&self) -> Option<Arc<ActiveSession>> {
        self.tx.borrow().clone()
    }
    pub fn install(&self, session: ActiveSession) {
        if let Some(old) = self.tx.send_replace(Some(Arc::new(session))) {
            old.stop();
        }
    }
    pub fn clear(&self) {
        if let Some(old) = self.tx.send_replace(None) {
            old.stop();
        }
    }
}

/// Cancelling the pump must stop transport tasks even when a control handle survives.
pub(crate) struct StopOnDrop(pub SessionSlot, pub watch::Sender<bool>);
impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.clear();
        self.1.send_replace(true);
    }
}

impl dodo_core::tcp_relay::TunnelOpener for SessionSlot {
    fn connect(
        &self,
        destination: std::net::SocketAddrV4,
    ) -> dodo_core::tcp_relay::ConnectFuture<'_> {
        Box::pin(async move {
            let session = self.snapshot().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotConnected, "tunnel holding")
            })?;
            let conn = session
                .conn
                .as_ref()
                .ok_or(std::io::ErrorKind::NotConnected)?;
            let mut cancelled = session.cancelled.subscribe();
            if *cancelled.borrow() {
                return Err(std::io::ErrorKind::ConnectionReset.into());
            }
            let (send, recv) = tokio::select! {
                _ = cancelled.changed() => return Err(std::io::ErrorKind::ConnectionReset.into()),
                opened = conn.open_stream(dodo_transport::StreamKind::Connect(destination)) => opened.map_err(|e| std::io::Error::other(e.to_string()))?,
            };
            let (reader, writer) =
                crate::connect_io::halves_counted(send, recv, cancelled, session.traffic.clone());
            Ok(dodo_core::tcp_relay::EgressStream::new(
                reader, writer, None,
            ))
        })
    }
}
