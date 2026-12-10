use dodo_core::{
    TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN, TcpOptions, TcpRelay, TcpV4Packet, build_tcp_v4,
    build_tcp_v4_opts, parse_tcp_v4,
};
use std::{net::Ipv4Addr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::timeout,
};

fn packet(port: u16, seq: u32, ack: u32, flags: u8, window: u16) -> TcpV4Packet {
    TcpV4Packet {
        src: Ipv4Addr::new(10, 8, 0, 2),
        dst: Ipv4Addr::LOCALHOST,
        src_port: 40001,
        dst_port: port,
        seq,
        ack,
        flags,
        window,
        payload: vec![],
    }
}

async fn send(relay: &TcpRelay, packet: &TcpV4Packet) {
    relay
        .handle_ip(&build_tcp_v4(packet).unwrap())
        .await
        .unwrap();
}

async fn recv(rx: &mut mpsc::Receiver<Vec<u8>>) -> TcpV4Packet {
    parse_tcp_v4(
        &timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("TCP reply deadline")
            .expect("reply channel"),
    )
    .unwrap()
}

async fn established() -> (TcpRelay, mpsc::Receiver<Vec<u8>>, TcpStream, u16, u32) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, mut rx) = mpsc::channel(32);
    let relay = wrap_relay(TcpRelay::new(tx)).await;
    send(&relay, &packet(port, 100, 0, TCP_SYN, 65535)).await;
    let (remote, _) = listener.accept().await.unwrap();
    let synack = recv(&mut rx).await;
    let ack = synack.seq.wrapping_add(1);
    send(&relay, &packet(port, 101, ack, TCP_ACK, 65535)).await;
    (relay, rx, remote, port, ack)
}

#[tokio::test]
async fn ingress_burst_64_no_drop() {
    let (relay, mut rx, mut remote, port, ack) = established().await;
    // Confirm the handshake ACK has left ingress before injecting the burst.
    let mut ready = packet(port, 101, ack, TCP_ACK, 65535);
    ready.payload = vec![1];
    send(&relay, &ready).await;
    remote.read_exact(&mut [0]).await.unwrap();
    while recv(&mut rx).await.ack != 102 {}
    let payload: Vec<u8> = (0..64 * 1000).map(|i| (i * 17) as u8).collect();
    let mut seq = 102;
    for chunk in payload.chunks(1000) {
        let mut data = packet(port, seq, ack, TCP_ACK, 65535);
        data.payload = chunk.to_vec();
        send(&relay, &data).await;
        seq += chunk.len() as u32;
    }
    assert_eq!(
        relay.ingress_drops(),
        0,
        "64-segment burst must fit ingress"
    );
    timeout(Duration::from_secs(3), async {
        tokio::join!(async { while recv(&mut rx).await.ack != seq {} }, async {
            let mut received = vec![0; payload.len()];
            remote.read_exact(&mut received).await.unwrap();
            assert_eq!(received, payload);
        });
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn competing_flows_progress_after_reply_queue_saturation() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, mut rx) = mpsc::channel(1);
    let relay = wrap_relay(TcpRelay::new(tx)).await;
    for i in 0..64 {
        let mut syn = packet(port, 100, 0, TCP_SYN, 65535);
        syn.src_port += i;
        send(&relay, &syn).await;
    }
    let mut targets = Vec::new();
    for _ in 0..64 {
        targets.push(
            timeout(Duration::from_secs(3), listener.accept())
                .await
                .unwrap()
                .unwrap()
                .0,
        );
    }
    // Force several actors to wait for the same reply channel before draining.
    tokio::time::sleep(Duration::from_millis(50)).await;
    timeout(Duration::from_secs(2), async {
        let mut peers = std::collections::HashSet::new();
        while peers.len() < 64 {
            let reply = parse_tcp_v4(&rx.recv().await.unwrap()).unwrap();
            assert_eq!(reply.flags & (TCP_SYN | TCP_ACK), TCP_SYN | TCP_ACK);
            peers.insert(reply.dst_port);
            let mut ack = packet(port, 101, reply.seq.wrapping_add(1), TCP_ACK, 65535);
            ack.src_port = reply.dst_port;
            send(&relay, &ack).await;
        }
    })
    .await
    .expect("all competing flows must acquire reply slots");
    drop(targets);
}

#[tokio::test]
async fn receive_window_scaling_matches_bounded_storage() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, mut rx) = mpsc::channel(8);
    let relay = wrap_relay(TcpRelay::new(tx)).await;
    let syn = packet(port, 100, 0, TCP_SYN, 65535);
    relay
        .handle_ip(
            &build_tcp_v4_opts(
                &syn,
                &TcpOptions {
                    mss: Some(1340),
                    wscale: Some(4),
                },
            )
            .unwrap(),
        )
        .await
        .unwrap();
    let (mut remote, _) = listener.accept().await.unwrap();
    let raw = timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    let synack = parse_tcp_v4(&raw).unwrap();
    let scale = dodo_core::ipv4_tcp::parse_tcp_options(&raw)
        .unwrap()
        .wscale
        .unwrap();
    assert!(scale > 0 && scale <= 14);
    let mut request = packet(port, 101, synack.seq.wrapping_add(1), TCP_ACK, 65535);
    request.payload = vec![1];
    send(&relay, &request).await;
    let mut byte = [0];
    timeout(Duration::from_secs(3), remote.read_exact(&mut byte))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(byte, [1]);
    let ack = recv(&mut rx).await;
    let window = u32::from(ack.window) << scale;
    assert!(
        window >= 128 * 1024 && window <= 256 * 1024,
        "negotiated window must reflect bounded storage: {window}"
    );
}

#[tokio::test]
async fn zero_window_holds_data_until_window_reopens() {
    let (relay, mut rx, mut remote, port, ack) = established().await;
    send(&relay, &packet(port, 101, ack, TCP_ACK, 0)).await;
    remote.write_all(b"held response").await.unwrap();
    assert!(
        timeout(Duration::from_millis(100), rx.recv())
            .await
            .is_err(),
        "relay must respect the peer's zero receive window"
    );
    send(&relay, &packet(port, 101, ack, TCP_ACK, 65535)).await;
    assert_eq!(recv(&mut rx).await.payload, b"held response");
}

#[tokio::test]
async fn zero_window_probe_recovers_a_lost_window_update() {
    let (relay, mut rx, mut remote, port, ack) = established().await;
    send(&relay, &packet(port, 101, ack, TCP_ACK, 0)).await;
    remote.write_all(b"abc").await.unwrap();
    // Simulate the peer reopening its window but losing that update. The
    // sender must probe; rejecting that byte does not consume sequence space.
    let probe = data_reply(&mut rx).await;
    assert_eq!(probe.payload.len(), 1);
    assert_eq!(probe.seq, ack);
    send(&relay, &packet(port, 101, ack, TCP_ACK, 3)).await;
    let recovered = data_reply(&mut rx).await;
    assert_eq!(recovered.seq, ack);
    assert_eq!(recovered.payload, b"abc");
}

#[tokio::test]
async fn request_half_close_keeps_response_direction_alive() {
    let (relay, mut rx, mut remote, port, ack) = established().await;
    send(&relay, &packet(port, 101, ack, TCP_ACK | TCP_FIN, 65535)).await;
    let reply = recv(&mut rx).await;
    assert_eq!(
        reply.flags & TCP_FIN,
        0,
        "peer FIN only closes its sending half"
    );
    let mut one = [0; 1];
    assert_eq!(
        timeout(Duration::from_secs(1), remote.read(&mut one))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    remote
        .write_all(b"response after request EOF")
        .await
        .unwrap();
    assert_eq!(recv(&mut rx).await.payload, b"response after request EOF");
}

#[tokio::test]
async fn lost_synack_is_retransmitted_for_duplicate_syn() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, mut rx) = mpsc::channel(8);
    let relay = wrap_relay(TcpRelay::new(tx)).await;
    let syn = packet(port, 100, 0, TCP_SYN, 65535);
    send(&relay, &syn).await;
    let (_remote, _) = listener.accept().await.unwrap();
    let lost = recv(&mut rx).await;
    send(&relay, &syn).await;
    let retry = recv(&mut rx).await;
    assert_eq!(retry.seq, lost.seq);
    assert_eq!(retry.ack, lost.ack);
    assert_eq!(retry.flags, TCP_SYN | TCP_ACK);
}

async fn data_reply(rx: &mut mpsc::Receiver<Vec<u8>>) -> TcpV4Packet {
    loop {
        let reply = recv(rx).await;
        if !reply.payload.is_empty() {
            return reply;
        }
    }
}

#[tokio::test]
async fn data_and_partial_ack_loss_retransmit_only_unacknowledged_bytes() {
    let (relay, mut rx, mut remote, port, ack) = established().await;
    remote.write_all(b"abcdefgh").await.unwrap();
    let lost = data_reply(&mut rx).await;
    let retry = data_reply(&mut rx).await;
    assert_eq!((retry.seq, &retry.payload), (lost.seq, &lost.payload));
    // An ACK past SND.NXT must not discard the retransmission buffer.
    send(
        &relay,
        &packet(port, 101, ack.wrapping_add(100), TCP_ACK, 65535),
    )
    .await;
    send(
        &relay,
        &packet(port, 101, ack.wrapping_add(4), TCP_ACK, 65535),
    )
    .await;
    let suffix = data_reply(&mut rx).await;
    assert_eq!(suffix.seq, ack.wrapping_add(4));
    assert_eq!(suffix.payload, b"efgh");
    send(
        &relay,
        &packet(port, 101, ack.wrapping_add(8), TCP_ACK, 65535),
    )
    .await;
}

#[tokio::test]
async fn out_of_order_fin_waits_for_gap_and_preserves_request_bytes() {
    let (relay, mut rx, mut remote, port, ack) = established().await;
    // FIN follows six request bytes, but arrives before those bytes.
    send(&relay, &packet(port, 107, ack, TCP_ACK | TCP_FIN, 65535)).await;
    let mut one = [0; 1];
    assert!(
        timeout(Duration::from_millis(50), remote.read(&mut one))
            .await
            .is_err(),
        "a FIN beyond the gap must not close the egress writer"
    );
    let mut data = packet(port, 101, ack, TCP_ACK, 65535);
    data.payload = b"abcdef".to_vec();
    send(&relay, &data).await;
    // Repeating the FIN after the gap is filled must shut down only the writer.
    send(&relay, &packet(port, 107, ack, TCP_ACK | TCP_FIN, 65535)).await;
    let mut request = Vec::new();
    timeout(Duration::from_secs(2), remote.read_to_end(&mut request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(request, b"abcdef");
    remote.write_all(b"ok").await.unwrap();
    assert_eq!(data_reply(&mut rx).await.payload, b"ok");
}

#[tokio::test]
async fn target_eof_preserves_upload_and_retransmits_fin_until_ack() {
    let (relay, mut rx, mut remote, port, ack) = established().await;
    remote.shutdown().await.unwrap();
    let fin = recv(&mut rx).await;
    assert_ne!(fin.flags & TCP_FIN, 0);
    let retry = recv(&mut rx).await;
    assert_eq!((retry.seq, retry.flags), (fin.seq, fin.flags));
    let mut upload = packet(port, 101, ack.wrapping_add(1), TCP_ACK | TCP_FIN, 65535);
    upload.payload = b"upload after response EOF".to_vec();
    send(&relay, &upload).await;
    let mut observed = Vec::new();
    timeout(Duration::from_secs(2), remote.read_to_end(&mut observed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(observed, upload.payload);
}

#[tokio::test]
async fn small_mss_and_receive_window_limit_each_transmission() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, mut rx) = mpsc::channel(32);
    let relay = wrap_relay(TcpRelay::new(tx)).await;
    let syn = packet(port, 100, 0, TCP_SYN, 65535);
    relay
        .handle_ip(
            &build_tcp_v4_opts(
                &syn,
                &TcpOptions {
                    mss: Some(73),
                    wscale: None,
                },
            )
            .unwrap(),
        )
        .await
        .unwrap();
    let (mut remote, _) = listener.accept().await.unwrap();
    let ack = recv(&mut rx).await.seq.wrapping_add(1);
    send(&relay, &packet(port, 101, ack, TCP_ACK, 11)).await;
    remote.write_all(&[42; 200]).await.unwrap();
    let first = data_reply(&mut rx).await;
    assert_eq!(first.payload.len(), 11);
    assert!(timeout(Duration::from_millis(50), rx.recv()).await.is_err());
    let mut received = first.payload;
    let mut next = ack.wrapping_add(received.len() as u32);
    while received.len() < 200 {
        send(&relay, &packet(port, 101, next, TCP_ACK, 65535)).await;
        let data = data_reply(&mut rx).await;
        assert_eq!(data.seq, next);
        assert!(data.payload.len() <= 73, "must honor the peer's MSS");
        next = next.wrapping_add(data.payload.len() as u32);
        received.extend_from_slice(&data.payload);
    }
    send(&relay, &packet(port, 101, next, TCP_ACK, 65535)).await;
    assert_eq!(received, vec![42; 200]);
}

#[tokio::test]
async fn wrapped_sequences_reassemble_overlaps_without_duplicate_delivery() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, mut rx) = mpsc::channel(32);
    let relay = wrap_relay(TcpRelay::new(tx)).await;
    send(&relay, &packet(port, u32::MAX - 3, 0, TCP_SYN, 65535)).await;
    let (mut remote, _) = listener.accept().await.unwrap();
    let ack = recv(&mut rx).await.seq.wrapping_add(1);
    let mut payload = packet(port, 0, ack, TCP_ACK, 65535);
    // First complete the handshake; then reorder and partially overlap payload.
    send(&relay, &packet(port, u32::MAX - 2, ack, TCP_ACK, 65535)).await;
    payload.payload = b"def".to_vec();
    send(&relay, &payload).await;
    payload.seq = u32::MAX - 2;
    payload.payload = b"abcde".to_vec();
    send(&relay, &payload).await;
    send(&relay, &payload).await;
    send(&relay, &packet(port, 3, ack, TCP_ACK | TCP_FIN, 65535)).await;
    let mut observed = Vec::new();
    timeout(Duration::from_secs(2), remote.read_to_end(&mut observed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(observed, b"abcdef");
}

#[tokio::test]
async fn full_reply_queue_does_not_block_ingress_or_cancellation() {
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, mut rx) = mpsc::channel(1);
    let relay = wrap_relay(TcpRelay::with_connection_budget(tx, slots.clone())).await;
    send(&relay, &packet(port, 100, 0, TCP_SYN, 65535)).await;
    let (mut remote, _) = listener.accept().await.unwrap();
    let ack = recv(&mut rx).await.seq.wrapping_add(1);
    send(&relay, &packet(port, 101, ack, TCP_ACK, 65535)).await;
    remote.write_all(&[42; 4096]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    for _ in 0..100 {
        timeout(
            Duration::from_millis(50),
            send(&relay, &packet(port, 101, ack, TCP_ACK, 65535)),
        )
        .await
        .expect("ingress must never await reply capacity");
    }
    drop(relay);
    timeout(Duration::from_secs(1), async {
        while slots.available_permits() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("cancel must free task, socket, buffers and its permit");
}

#[tokio::test]
async fn shared_socket_budget_is_additional_and_lives_until_actor_exit() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let tcp_slots = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
    let socket_slots = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
    let reserved = socket_slots.clone().acquire_owned().await.unwrap();
    let (tx, mut rx) = mpsc::channel(8);
    let relay = wrap_relay(
        TcpRelay::with_connection_budget(tx, tcp_slots.clone())
            .with_shared_socket_budget(socket_slots.clone()),
    )
    .await;
    send(&relay, &packet(port, 100, 0, TCP_SYN, 65535)).await;
    assert_ne!(recv(&mut rx).await.flags & TCP_RST, 0);
    assert_eq!(
        tcp_slots.available_permits(),
        1,
        "failed admission releases TCP budget"
    );
    drop(reserved);
    send(&relay, &packet(port, 100, 0, TCP_SYN, 65535)).await;
    assert_eq!(
        socket_slots.available_permits(),
        0,
        "pending dial owns shared permit"
    );
    let (_remote, _) = listener.accept().await.unwrap();
    assert_ne!(recv(&mut rx).await.flags & TCP_SYN, 0);
    drop(relay);
    timeout(Duration::from_secs(1), async {
        while socket_slots.available_permits() != 1 || tcp_slots.available_permits() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("both budgets follow actual actor lifetime");
}

#[tokio::test]
async fn reset_releases_the_flow_and_egress_socket() {
    let (relay, _rx, mut remote, port, ack) = established().await;
    send(&relay, &packet(port, 101, ack, TCP_ACK | TCP_RST, 65535)).await;
    timeout(Duration::from_secs(1), async {
        while relay.flow_count().await != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_remote_reset(&mut remote).await;
}

#[tokio::test]
async fn server_idle_connection_survives_outstanding_data_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, mut rx) = mpsc::channel(32);
    let relay = wrap_relay(TcpRelay::with_connection_budget(
        tx,
        std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
    ))
    .await;
    send(&relay, &packet(port, 100, 0, TCP_SYN, 65535)).await;
    let (mut remote, _) = listener.accept().await.unwrap();
    let ack = recv(&mut rx).await.seq.wrapping_add(1);
    let mut request = packet(port, 101, ack, TCP_ACK, 65535);
    request.payload = b"ready".to_vec();
    send(&relay, &request).await;
    let mut ready = [0; 5];
    remote.read_exact(&mut ready).await.unwrap();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(121)).await;
    tokio::time::resume();
    assert_eq!(relay.flow_count().await, 1);
    remote.write_all(b"still alive").await.unwrap();
    assert_eq!(data_reply(&mut rx).await.payload, b"still alive");
}

#[tokio::test]
async fn large_bidirectional_transfer_is_byte_exact_after_half_close() {
    let (relay, mut rx, mut remote, port, ack) = established().await;
    let request: Vec<u8> = (0..96 * 1024).map(|i| (i * 17) as u8).collect();
    let response: Vec<u8> = (0..96 * 1024).map(|i| (i * 31) as u8).collect();
    let expected_request = request.clone();
    let expected_response = response.clone();
    let target = tokio::spawn(async move {
        let mut observed = Vec::new();
        remote.read_to_end(&mut observed).await.unwrap();
        assert_eq!(observed, expected_request);
        remote.write_all(&response).await.unwrap();
        remote.shutdown().await.unwrap();
    });
    let mut seq = 101u32;
    for chunk in request.chunks(1024) {
        let mut data = packet(port, seq, ack, TCP_ACK, 65535);
        data.payload = chunk.to_vec();
        send(&relay, &data).await;
        seq = seq.wrapping_add(chunk.len() as u32);
        while recv(&mut rx).await.ack != seq {}
    }
    send(&relay, &packet(port, seq, ack, TCP_ACK | TCP_FIN, 65535)).await;
    let mut received = Vec::new();
    let mut next = ack;
    loop {
        let data = recv(&mut rx).await;
        if !data.payload.is_empty() {
            assert_eq!(data.seq, next);
            received.extend_from_slice(&data.payload);
            next = next.wrapping_add(data.payload.len() as u32);
        }
        if data.flags & TCP_FIN != 0 {
            next = next.wrapping_add(1);
        }
        send(
            &relay,
            &packet(port, seq.wrapping_add(1), next, TCP_ACK, 65535),
        )
        .await;
        if data.flags & TCP_FIN != 0 {
            break;
        }
    }
    assert_eq!(received, expected_response);
    target.await.unwrap();
}
