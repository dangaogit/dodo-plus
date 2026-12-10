use dodo_core::tcp_relay::DeferredRoute;
use dodo_core::{TCP_ACK, TCP_SYN, TcpEgress, TcpRelay, TcpV4Packet, build_tcp_v4, parse_tcp_v4};
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{io::AsyncReadExt, net::TcpListener, sync::mpsc, time::timeout};
struct Route(Arc<Mutex<Vec<u8>>>);
impl DeferredRoute for Route {
    fn choose(&self, _: SocketAddrV4, peek: &[u8]) -> std::io::Result<TcpEgress> {
        *self.0.lock().unwrap() = peek.to_vec();
        Ok(TcpEgress::System)
    }
}
#[tokio::test]
async fn deferred_handshake_precedes_connect_and_preserves_peek_bytes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (tx, mut rx) = mpsc::channel(16);
    let observed = Arc::new(Mutex::new(Vec::new()));
    let relay = TcpRelay::with_egress(tx, TcpEgress::Deferred(Arc::new(Route(observed.clone()))));
    let mut packet = TcpV4Packet {
        src: Ipv4Addr::new(10, 8, 0, 2),
        dst: Ipv4Addr::LOCALHOST,
        src_port: 40001,
        dst_port: listener.local_addr().unwrap().port(),
        seq: 100,
        ack: 0,
        flags: TCP_SYN,
        window: 65535,
        payload: Vec::new(),
    };
    relay.try_handle(&build_tcp_v4(&packet).unwrap()).unwrap();
    let synack = parse_tcp_v4(
        &timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(synack.flags & (TCP_SYN | TCP_ACK), TCP_SYN | TCP_ACK);
    assert!(
        timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err()
    );
    packet.seq += 1;
    packet.ack = synack.seq.wrapping_add(1);
    packet.flags = TCP_ACK;
    let hello = vec![0x16, 3, 3, 0, 4, 1, 0, 0, 0];
    packet.payload = hello[..4].to_vec();
    relay.try_handle(&build_tcp_v4(&packet).unwrap()).unwrap();
    assert!(
        timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err()
    );
    packet.seq += 4;
    packet.payload = hello[4..].to_vec();
    relay.try_handle(&build_tcp_v4(&packet).unwrap()).unwrap();
    let (mut target, _) = timeout(Duration::from_secs(1), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut received = [0; 9];
    timeout(Duration::from_secs(1), target.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.as_slice(), hello);
    assert_eq!(*observed.lock().unwrap(), hello);
}

#[tokio::test]
async fn deferred_timeout_connects_without_waiting_for_application_data() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (tx, mut rx) = mpsc::channel(16);
    let observed = Arc::new(Mutex::new(vec![99]));
    let relay = TcpRelay::with_egress(tx, TcpEgress::Deferred(Arc::new(Route(observed.clone()))));
    let mut packet = TcpV4Packet {
        src: Ipv4Addr::new(10, 8, 0, 2),
        dst: Ipv4Addr::LOCALHOST,
        src_port: 40002,
        dst_port: listener.local_addr().unwrap().port(),
        seq: 100,
        ack: 0,
        flags: TCP_SYN,
        window: 65535,
        payload: Vec::new(),
    };
    let start = std::time::Instant::now();
    relay.try_handle(&build_tcp_v4(&packet).unwrap()).unwrap();
    let synack = parse_tcp_v4(
        &timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    packet.seq += 1;
    packet.ack = synack.seq.wrapping_add(1);
    packet.flags = TCP_ACK;
    relay.try_handle(&build_tcp_v4(&packet).unwrap()).unwrap();
    let (_target, _) = timeout(Duration::from_secs(1), listener.accept())
        .await
        .unwrap()
        .unwrap();
    assert!(start.elapsed() >= Duration::from_millis(280));
    assert!(observed.lock().unwrap().is_empty());
}
