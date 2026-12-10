use dodo_core::{
    TCP_RST, TCP_SYN, TcpRelay, TcpV4Packet, UdpNat, UdpV4Packet, build_tcp_v4, build_udp_v4,
    parse_tcp_v4,
};
use std::sync::Arc;
use tokio::sync::{Semaphore, mpsc};

#[tokio::test]
async fn mixed_connect_udp_and_legacy_tcp_share_weighted_memory_until_owner_drop() {
    let memory = Arc::new(Semaphore::new(1088)); // KiB: one legacy + one CONNECT.
    let connect = memory.clone().try_acquire_many_owned(64).unwrap();
    let sockets = Arc::new(Semaphore::new(8));
    let tcp_slots = Arc::new(Semaphore::new(8));
    let sweeper = dodo_core::sweep::SessionSweeper::new();
    let (tx, mut rx) = mpsc::channel(8);
    let udp = UdpNat::with_session_sweeper(
        tx.clone(),
        sockets.clone(),
        Arc::new(Semaphore::new(8)),
        &sweeper,
        Some(memory.clone()),
    );
    let tcp = TcpRelay::with_session_sweeper(
        tx,
        tcp_slots.clone(),
        sockets.clone(),
        Some(memory.clone()),
        &sweeper,
    );
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let packet = build_udp_v4(&UdpV4Packet {
        src: "10.8.0.2".parse().unwrap(),
        dst: "127.0.0.1".parse().unwrap(),
        src_port: 40000,
        dst_port: sink.local_addr().unwrap().port(),
        payload: vec![1],
    })
    .unwrap();
    udp.handle_ip(&packet).await.unwrap();
    assert_eq!(memory.available_permits(), 1024 - 128);
    let syn = build_tcp_v4(&TcpV4Packet {
        src: "10.8.0.2".parse().unwrap(),
        dst: "127.0.0.1".parse().unwrap(),
        src_port: 40000,
        dst_port: listener.local_addr().unwrap().port(),
        seq: 100,
        ack: 0,
        flags: TCP_SYN,
        window: 65535,
        payload: vec![],
    })
    .unwrap();
    tcp.try_handle(&syn).unwrap();
    assert_ne!(
        parse_tcp_v4(&rx.recv().await.unwrap()).unwrap().flags & TCP_RST,
        0
    );
    assert_eq!(tcp_slots.available_permits(), 8);
    assert_eq!(sockets.available_permits(), 7);
    udp.shutdown_and_wait().await;
    assert_eq!(memory.available_permits(), 1024);
    tcp.try_handle(&syn).unwrap();
    let (_target, _) = tokio::time::timeout(std::time::Duration::from_secs(1), listener.accept())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(memory.available_permits(), 0);
    drop(tcp);
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        while memory.available_permits() != 1024 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    drop(connect);
    assert_eq!(memory.available_permits(), 1088);
    assert_eq!(sockets.available_permits(), 8);
}
