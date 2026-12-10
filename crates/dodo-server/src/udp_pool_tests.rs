use super::*;

async fn control(conn: &Connection, kind: StreamKind, request: &str) -> String {
    let (mut send, mut recv) = conn.open_stream(kind).await.unwrap();
    send.write_all(request.as_bytes()).await.unwrap();
    send.finish().unwrap();
    String::from_utf8(recv.read_to_end(4096).await.unwrap()).unwrap()
}

async fn owner(runtime: &Arc<crate::capacity::ServerRuntime>, token: &str) -> Connection {
    let owner = pooled_h2_session(
        DatapathMode::Udp,
        runtime.clone(),
        Some(SessionRegistry::new(2)),
    )
    .await;
    let pong = control(&owner, StreamKind::Ping, "PING udp-pool-test\n").await;
    let caps = dodo_core::capacity::ServerCapabilities::from_pong(&pong, "udp-pool-test")
        .unwrap()
        .unwrap();
    assert!(
        caps.features
            .iter()
            .any(|feature| feature == UDP_POOL_FEATURE)
    );
    assert_eq!(
        control(&owner, StreamKind::Auth, &format!("SESSION {token}\n")).await,
        "SESSION_OK\n"
    );
    owner
}

async fn attach(runtime: &Arc<crate::capacity::ServerRuntime>, ticket: &str) -> Connection {
    let member = pooled_h2_session(
        DatapathMode::Udp,
        runtime.clone(),
        Some(SessionRegistry::new(2)),
    )
    .await;
    assert_eq!(
        control(&member, StreamKind::Ping, &format!("ATTACH {ticket}\n")).await,
        "ATTACHED\n"
    );
    member
}

async fn wait_for_permits(budget: &tokio::sync::Semaphore, expected: usize) {
    while budget.available_permits() != expected {
        tokio::task::yield_now().await;
    }
}

async fn read_udp_lane(recv: &mut RecvStream) -> dodo_core::UdpV4Packet {
    let mut buf = bytes::BytesMut::new();
    let mut chunk = [0; 1024];
    loop {
        let n = recv.read(&mut chunk).await.unwrap().expect("UDP lane EOF");
        buf.extend_from_slice(&chunk[..n]);
        match dodo_core::capsule::decode_ip(&mut buf) {
            Ok(Some((true, body))) => return dodo_core::parse_udp_v4(&body).unwrap(),
            Err(dodo_core::capsule::CapsuleError::Truncated) => {}
            result => panic!("unexpected UDP lane capsule: {result:?}"),
        }
    }
}

#[tokio::test]
async fn udp_pool_lanes_share_egress_and_survive_lane_eof() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let runtime = h2_test_runtime(2);
        assert!(runtime.limits.capabilities.max_tcp_channels >= 2);
        let stream_budget = runtime.tunnel_streams.available_permits();
        let socket_budget = runtime.outbound_sockets.available_permits();
        let owner_a = owner(&runtime, "udp-pool-a").await;
        assert!(
            owner_a
                .open_stream(StreamKind::UdpLane)
                .await
                .unwrap_err()
                .to_string()
                .contains("403")
        );
        let tickets = control(&owner_a, StreamKind::Pool, "CREATE 2\n").await;
        let tickets: Vec<_> = tickets
            .trim()
            .strip_prefix("POOL ")
            .unwrap()
            .split(' ')
            .collect();
        let member_a = attach(&runtime, tickets[0]).await;
        let member_b = attach(&runtime, tickets[1]).await;
        let held = runtime
            .tunnel_streams
            .clone()
            .try_acquire_many_owned((stream_budget - 2) as u32)
            .unwrap();
        let (_main_send, _main_recv) = owner_a.open_stream(StreamKind::IpCapsule).await.unwrap();
        wait_for_permits(&runtime.tunnel_streams, 1).await;
        let (mut send_a, mut recv_a) = member_a.open_stream(StreamKind::UdpLane).await.unwrap();
        assert!(
            member_b
                .open_stream(StreamKind::UdpLane)
                .await
                .unwrap_err()
                .to_string()
                .contains("503")
        );
        assert_eq!(runtime.tunnel_streams.available_permits(), 0);
        assert!(
            member_a
                .open_stream(StreamKind::UdpLane)
                .await
                .unwrap_err()
                .to_string()
                .contains("503")
        );

        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut packet = dodo_core::UdpV4Packet {
            src: Ipv4Addr::new(10, 8, 0, 2),
            dst: Ipv4Addr::LOCALHOST,
            src_port: 53,
            dst_port: echo.local_addr().unwrap().port(),
            payload: b"first lane".to_vec(),
        };
        let mut payload = [0; 1024];
        let reliable = dodo_core::build_udp_v4(&dodo_core::UdpV4Packet {
            payload: b"wrong capsule type".to_vec(),
            ..packet.clone()
        })
        .unwrap();
        send_a
            .write_ip_packet(reliable.into(), true, false)
            .await
            .unwrap();
        let dns = dodo_core::build_udp_v4(&dodo_core::UdpV4Packet {
            src_port: 30303,
            dst_port: 53,
            payload: b"DNS belongs on the main stream".to_vec(),
            ..packet.clone()
        })
        .unwrap();
        send_a
            .write_ip_packet(dns.into(), true, true)
            .await
            .unwrap();
        let body = dodo_core::build_udp_v4(&packet).unwrap();
        send_a
            .write_ip_packet(body.into(), true, true)
            .await
            .unwrap();
        send_a.finish().unwrap();
        let (n, egress_a) = echo.recv_from(&mut payload).await.unwrap();
        // Source port 53 alone does not make an ordinary UDP request DNS.
        assert_eq!(&payload[..n], b"first lane");

        // The last lane must still carry a delayed reply after request FIN.
        tokio::time::sleep(Duration::from_millis(30)).await;
        echo.send_to(b"after FIN", egress_a).await.unwrap();
        assert_eq!(read_udp_lane(&mut recv_a).await.payload, b"after FIN");
        assert_eq!(recv_a.read(&mut [0; 1]).await.unwrap(), None);
        assert_eq!(runtime.tunnel_streams.available_permits(), 0);
        assert_eq!(
            runtime.outbound_sockets.available_permits(),
            socket_budget - 1
        );

        echo.send_to(b"queued between lanes", egress_a)
            .await
            .unwrap();
        let (mut send_b, mut recv_b) = member_b.open_stream(StreamKind::UdpLane).await.unwrap();
        let reply = read_udp_lane(&mut recv_b).await;
        assert_eq!(reply.payload, b"queued between lanes");
        assert_eq!((reply.dst, reply.dst_port), (packet.src, packet.src_port));
        drop(held);

        packet.payload = b"second lane".to_vec();
        let body = dodo_core::build_udp_v4(&packet).unwrap();
        send_b
            .write_ip_packet(body.clone().into(), true, true)
            .await
            .unwrap();
        let (n, egress_b) = echo.recv_from(&mut payload).await.unwrap();
        assert_eq!(&payload[..n], b"second lane");
        assert_eq!(egress_b, egress_a);

        let owner_b = owner(&runtime, "udp-pool-b").await;
        let tickets = control(&owner_b, StreamKind::Pool, "CREATE 1\n").await;
        let member_c = attach(&runtime, tickets.trim().strip_prefix("POOL ").unwrap()).await;
        let (mut send_c, _recv_c) = member_c.open_stream(StreamKind::UdpLane).await.unwrap();
        send_c
            .write_ip_packet(body.into(), true, true)
            .await
            .unwrap();
        let (_, egress_c) = echo.recv_from(&mut payload).await.unwrap();
        assert_ne!(egress_c, egress_a);
        assert_eq!(
            runtime.outbound_sockets.available_permits(),
            socket_budget - 2
        );

        owner_a.close(0u32.into(), b"test group A closed");
        wait_for_permits(&runtime.tunnel_streams, stream_budget - 1).await;
        wait_for_permits(&runtime.outbound_sockets, socket_budget - 1).await;
        owner_b.close(0u32.into(), b"test group B closed");
        wait_for_permits(&runtime.tunnel_streams, stream_budget).await;
        wait_for_permits(&runtime.outbound_sockets, socket_budget).await;
    })
    .await
    .expect("UDP pool test deadline");
}
