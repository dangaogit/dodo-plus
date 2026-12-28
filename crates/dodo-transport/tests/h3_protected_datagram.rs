use anyhow::{Context, Result};
use bytes::{BufMut, Bytes, BytesMut};
use dodo_core::{UdpV4Packet, build_udp_v4};
use dodo_transport::{Connection, DatagramError, Limits, StreamKind, accept_h3, connect_h3};
use std::time::Duration;

mod support;
use support::{raw_pair, raw_pair_with_config};

fn ipv4_udp_packet(len: usize) -> Vec<u8> {
    build_udp_v4(&UdpV4Packet {
        src: [10, 0, 0, 1].into(),
        dst: [10, 0, 0, 2].into(),
        src_port: 12456,
        dst_port: 443,
        payload: (0..len - 28).map(|offset| (offset % 251) as u8).collect(),
    })
    .unwrap()
}

async fn send_packet(connection: &Connection, packet: &[u8]) -> Result<()> {
    loop {
        match connection.send_datagram_ref(packet) {
            Err(DatagramError::Blocked | DatagramError::Disabled) => {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            result => return Ok(result?),
        }
    }
}

#[tokio::test]
async fn negotiated_protection_carries_full_ip_packets_in_both_directions() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_client_endpoint, _server_endpoint, raw_client, raw_server) =
            raw_pair(Some(1200)).await?;
        assert!(raw_client.max_datagram_size().unwrap() < 1228);
        assert!(raw_server.max_datagram_size().unwrap() < 1228);
        let (client, server) = tokio::try_join!(
            connect_h3(raw_client, "localhost".into()),
            accept_h3(raw_server, Limits::default()),
        )?;
        let (_client_guard, _server_guard) = tokio::try_join!(
            client.open_stream(StreamKind::IpCapsule),
            server.accept_stream(StreamKind::IpCapsule),
        )?;

        for (sender, receiver) in [(&client, &server), (&server, &client)] {
            for len in [1228, 1500] {
                let expected = ipv4_udp_packet(len);
                assert_eq!(expected.len(), len);
                send_packet(sender, &expected).await?;
                assert_eq!(receiver.recv_datagram().await?.as_ref(), expected);
            }
            let oversized = ipv4_udp_packet(1501);
            assert_eq!(
                sender.send_datagram_ref(&oversized),
                Err(DatagramError::TooLarge)
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(100), receiver.recv_datagram())
                    .await
                    .is_err()
            );
        }
        client.close(0u32.into(), b"test complete");
        let _ = client.closed().await;
        for connection in [&client, &server] {
            let stats = connection.h3_datagram_stats().context("H3 counters")?;
            assert!(stats.original_attempts >= 3);
            assert_eq!(stats.originals_admitted, 2);
            assert_eq!(stats.originals_too_large, 1);
            assert_eq!(stats.protected_originals, 2);
            assert_eq!(stats.primary_fragments, 4);
            assert_eq!(stats.logical_received, 2);
        }
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn protected_max_excludes_packets_that_cannot_fit_the_send_buffer() -> Result<()> {
    const BUFFER: usize = 1300;
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_client_endpoint, _server_endpoint, raw_client, raw_server) =
            raw_pair_with_config(Some(1200), |config| {
                config.datagram_send_buffer_size(BUFFER);
            })
            .await?;
        let raw_wire_max = raw_client.max_datagram_size().context("QUIC max")?;
        let (client, server) = tokio::try_join!(
            connect_h3(raw_client, "localhost".into()),
            accept_h3(raw_server, Limits::default()),
        )?;
        let (_client_guard, _server_guard) = tokio::try_join!(
            client.open_stream(StreamKind::IpCapsule),
            server.accept_stream(StreamKind::IpCapsule),
        )?;

        let max = loop {
            if let Some(max) = client.max_datagram_size() {
                break max;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        };
        assert!(
            max > raw_wire_max,
            "fragment protection should remain usable"
        );
        assert!(max < BUFFER, "the packet also needs two fragment headers");
        assert_eq!(
            client.send_datagram_ref(&ipv4_udp_packet(BUFFER)),
            Err(DatagramError::TooLarge)
        );
        let expected = ipv4_udp_packet(max);
        let packet = expected.clone();
        let sender = client.clone();
        let (result, completed) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            assert!(tokio::runtime::Handle::try_current().is_err());
            let _ = result.send(sender.send_datagram_ref(&packet));
        });
        completed.await.context("synchronous send")??;
        assert_eq!(server.recv_datagram().await?.as_ref(), expected);
        Ok(())
    })
    .await?
}

fn fragment(quarter_stream_id: u8, sequence: u64, packet: &[u8], index: u8) -> Bytes {
    let stride = 800;
    let offset = usize::from(index) * stride;
    let mut frame = BytesMut::new();
    frame.put_u8(quarter_stream_id);
    frame.put_u8(1);
    frame.put_u64(sequence | 1 << 63);
    frame.put_u16(packet.len() as u16);
    frame.put_u16(stride as u16);
    frame.put_u8(index);
    frame.extend_from_slice(&packet[offset..packet.len().min(offset + stride)]);
    frame.freeze()
}

#[tokio::test]
async fn protected_receiver_reassembles_reordered_fragments_once_for_the_bound_request()
-> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_client_endpoint, _server_endpoint, raw_client, raw_server) =
            raw_pair(Some(1200)).await?;
        let injector = raw_client.clone();
        let (client, server) = tokio::try_join!(
            connect_h3(raw_client, "localhost".into()),
            accept_h3(raw_server, Limits::default()),
        )?;
        // Stream zero belongs to Ping. The IP request uses stream four and
        // therefore quarter stream ID one.
        let (_client_ping, _server_ping) = tokio::try_join!(
            client.open_stream(StreamKind::Ping),
            server.accept_stream(StreamKind::Ping),
        )?;
        let (_client_guard, _server_guard) = tokio::try_join!(
            client.open_stream(StreamKind::IpCapsule),
            server.accept_stream(StreamKind::IpCapsule),
        )?;

        let incorrect = ipv4_udp_packet(1228);
        let expected = ipv4_udp_packet(1500);
        injector.send_datagram(fragment(0, 7, &incorrect, 1))?;
        injector.send_datagram(fragment(0, 7, &incorrect, 0))?;
        for index in [1, 1, 0, 0, 1] {
            injector.send_datagram(fragment(1, 7, &expected, index))?;
        }
        assert_eq!(server.recv_datagram().await?.as_ref(), expected);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), server.recv_datagram())
                .await
                .is_err()
        );
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn short_burst_retries_only_unsent_originals_in_order() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_ce, _se, raw_client, raw_server) = raw_pair_with_config(Some(1200), |config| {
            config.datagram_send_buffer_size(1300);
        })
        .await?;
        let (client, server) = tokio::try_join!(
            connect_h3(raw_client, "localhost".into()),
            accept_h3(raw_server, Limits::default()),
        )?;
        let (_client_guard, _server_guard) = tokio::try_join!(
            client.open_stream(StreamKind::IpCapsule),
            server.accept_stream(StreamKind::IpCapsule),
        )?;
        // No yield between sends: only one 1228-byte (fragmented) original
        // fits Quinn's send queue. Smaller followers must not overtake it.
        for (sender, receiver) in [(&server, &client), (&client, &server)] {
            while sender.max_datagram_size().is_none() {
                tokio::task::yield_now().await;
            }
            let messages = [1228, 1227, 35, 85].map(ipv4_udp_packet);
            for packet in &messages {
                sender.send_ip_datagram(packet)?;
            }
            assert_eq!(
                sender.send_ip_datagram(&ipv4_udp_packet(1501)),
                Err(DatagramError::TooLarge)
            );
            let before = sender.h3_datagram_stats().unwrap();
            assert_eq!(before.originals_admitted, 1);
            assert_eq!(before.burst_queued, 3);
            assert_eq!(before.originals_blocked, 0);
            assert!(before.pressure_buffer > 0);
            assert!(before.last_pressure_unix_ms > 0);
            assert_eq!(before.last_pressure_bytes, 1227);
            for expected in messages {
                assert_eq!(receiver.recv_datagram().await?.as_ref(), expected);
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(30), receiver.recv_datagram())
                    .await
                    .is_err()
            );
            let after = sender.h3_datagram_stats().unwrap();
            assert_eq!(after.original_attempts, 5);
            assert_eq!(after.originals_admitted, 4);
            assert_eq!(after.burst_recovered, 3);
            assert_eq!(after.originals_too_large, 1);
            assert_eq!(after.originals_blocked, 0);
        }
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn burst_cap_and_shutdown_do_not_replay_pending_packets() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_ce, _se, raw_client, raw_server) = raw_pair_with_config(Some(1200), |config| {
            config.datagram_send_buffer_size(1300);
        })
        .await?;
        let (client, server) = tokio::try_join!(
            connect_h3(raw_client, "localhost".into()),
            accept_h3(raw_server, Limits::default()),
        )?;
        let (_client_guard, (mut send, _recv)) = tokio::try_join!(
            client.open_stream(StreamKind::IpCapsule),
            server.accept_stream(StreamKind::IpCapsule),
        )?;
        while server.max_datagram_size().is_none() {
            tokio::task::yield_now().await;
        }
        let packet = ipv4_udp_packet(1100);
        for _ in 0..17 {
            server.send_ip_datagram(&packet)?;
        }
        assert_eq!(
            server.send_ip_datagram(&packet),
            Err(DatagramError::Blocked)
        );
        send.finish()?;
        assert_eq!(
            server.send_ip_datagram(&packet),
            Err(DatagramError::Disabled)
        );
        let stats = server.h3_datagram_stats().unwrap();
        assert_eq!(stats.originals_admitted, 1);
        assert_eq!(stats.burst_queued, 16);
        assert_eq!(stats.burst_cancelled, 16);
        assert_eq!(stats.burst_full, 1);
        assert_eq!(stats.originals_blocked, 1);
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn stalled_worker_expires_burst_without_replaying_or_stalling_next_send() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_ce, _se, raw_client, raw_server) = raw_pair_with_config(Some(1200), |config| {
            config.datagram_send_buffer_size(1300);
        })
        .await?;
        let (client, server) = tokio::try_join!(
            connect_h3(raw_client, "localhost".into()),
            accept_h3(raw_server, Limits::default()),
        )?;
        let (_client_guard, _server_guard) = tokio::try_join!(
            client.open_stream(StreamKind::IpCapsule),
            server.accept_stream(StreamKind::IpCapsule),
        )?;
        while client.max_datagram_size().is_none() {
            tokio::task::yield_now().await;
        }
        let first = ipv4_udp_packet(1100);
        let fresh = ipv4_udp_packet(99);
        client.send_ip_datagram(&first)?;
        client.send_ip_datagram(&ipv4_udp_packet(1000))?;
        // Stall only this test's single-threaded runtime. A delayed retry
        // must not release a stale UDP payload after the deadline.
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(server.recv_datagram().await?.as_ref(), first);
        while client.h3_datagram_stats().unwrap().burst_expired == 0 {
            tokio::task::yield_now().await;
        }
        client.send_ip_datagram(&fresh)?;
        assert_eq!(server.recv_datagram().await?.as_ref(), fresh);
        let stats = client.h3_datagram_stats().unwrap();
        assert_eq!(stats.burst_expired, 1);
        assert_eq!(stats.burst_recovered, 0);
        assert_eq!(stats.originals_blocked, 1);
        assert_eq!(stats.originals_admitted, 2);
        Ok(())
    })
    .await?
}
