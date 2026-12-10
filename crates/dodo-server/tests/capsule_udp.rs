use anyhow::Result;
use dodo_core::{UdpV4Packet, build_udp_v4, parse_udp_v4};
use dodo_transport::{Limits, StreamKind};
use std::{net::Ipv4Addr, time::Duration};
use tokio::net::{TcpListener, UdpSocket};

async fn read_capsule(
    recv: &mut dodo_transport::RecvStream,
    buf: &mut bytes::BytesMut,
) -> Result<(bool, bytes::Bytes)> {
    loop {
        match dodo_core::capsule::decode_ip(buf) {
            Ok(Some(packet)) => return Ok(packet),
            Ok(None) => continue,
            Err(dodo_core::capsule::CapsuleError::Truncated) => {}
            Err(e) => return Err(e.into()),
        }
        let mut chunk = [0; 8192];
        let n = recv.read(&mut chunk).await?.expect("reply before EOF");
        buf.extend_from_slice(&chunk[..n]);
    }
}

#[tokio::test]
async fn h3_udp_datagram_reliable_fallback_and_icmp_share_one_context() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_ce, _se, raw_c, raw_s) = raw_pair().await?;
        let (c, s) = tokio::try_join!(
            dodo_transport::connect_h3(raw_c, "localhost".into()),
            dodo_transport::accept_h3(raw_s, Limits::default())
        )?;
        let (_pc, _ps) = tokio::try_join!(
            c.open_stream(StreamKind::Ping),
            s.accept_stream(StreamKind::Ping)
        )?;
        let (client, server) = tokio::try_join!(
            c.open_stream(StreamKind::IpCapsule),
            s.accept_stream(StreamKind::IpCapsule)
        )?;
        let resources = dodo_core::capacity::Resources {
            memory_bytes: 1024 * 1024 * 1024,
            fd_soft: 8192,
            fd_open: 32,
        };
        let runtime = dodo_server::capacity::ServerRuntime::new(
            dodo_core::capacity::ServerCapacity::default().resolve(&resources),
        );
        let worker = tokio::spawn(dodo_server::datapath::handle_capsule_tunnel(
            dodo_server::datapath::DatapathMode::Udp,
            server.0,
            server.1,
            runtime,
            Some(s.clone()),
        ));
        let (mut send, mut recv) = client;
        let mut buffered = bytes::BytesMut::new();
        let target = UdpSocket::bind("127.0.0.1:0").await?;
        let mut previous_peer = None;
        for (datagram, large_reply) in [(true, false), (false, false), (true, true)] {
            let packet = build_udp_v4(&UdpV4Packet {
                src: Ipv4Addr::new(10, 8, 0, 2),
                dst: Ipv4Addr::LOCALHOST,
                src_port: 40001,
                dst_port: target.local_addr()?.port(),
                payload: b"hello".to_vec(),
            })?;
            if datagram {
                c.send_datagram(packet.into())?;
            } else {
                send.write_bytes(dodo_core::capsule::encode_ip(&packet, false)?)
                    .await?;
            }
            let mut request = [0; 32];
            let (n, peer) = target.recv_from(&mut request).await?;
            assert_eq!(&request[..n], b"hello");
            if let Some(old) = previous_peer {
                assert_eq!(old, peer);
            }
            previous_peer = Some(peer);
            let response = if large_reply {
                vec![7; 4096]
            } else {
                b"world".to_vec()
            };
            target.send_to(&response, peer).await?;
            let reply = if datagram && !large_reply {
                c.recv_datagram().await?
            } else {
                let (datagram, packet) = read_capsule(&mut recv, &mut buffered).await?;
                assert!(
                    !datagram,
                    "H3 reliable fallback must use private IP capsules"
                );
                packet
            };
            assert_eq!(parse_udp_v4(&reply)?.payload, response);
        }
        let ping = dodo_core::build_icmp_echo_v4(&dodo_core::IcmpEchoV4Packet {
            src: Ipv4Addr::new(10, 8, 0, 2),
            dst: Ipv4Addr::new(198, 18, 0, 1),
            icmp_type: 8,
            code: 0,
            identifier: 123,
            sequence: 2,
            payload: b"icmp".to_vec(),
        })?;
        c.send_datagram(ping.into())?;
        let pong = dodo_core::parse_icmp_echo_v4(&c.recv_datagram().await?)?;
        assert_eq!(pong.icmp_type, 0);
        assert_eq!(pong.payload, b"icmp");
        worker.abort();
        let _ = worker.await;
        c.close(0u32.into(), b"done");
        s.close(0u32.into(), b"done");
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn h2_capsule_udp_echo_shares_nat_across_reliable_and_datagram_capsules() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let spec = dodo_core::TlsSpec::default();
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let (client, server) = tokio::try_join!(
            dodo_transport::dial_h2(
                listener.local_addr()?,
                "localhost",
                dodo_transport::client_tls(&spec)?,
                Limits::default()
            ),
            async {
                dodo_transport::accept_h2(
                    listener.accept().await?.0,
                    dodo_transport::server_tls(&spec)?,
                    Limits::default(),
                )
                .await
            }
        )?;
        let (c, s) = tokio::try_join!(
            client.open_stream(StreamKind::IpCapsule),
            server.accept_stream(StreamKind::IpCapsule)
        )?;
        let resources = dodo_core::capacity::Resources {
            memory_bytes: 1024 * 1024 * 1024,
            fd_soft: 8192,
            fd_open: 32,
        };
        let runtime = dodo_server::capacity::ServerRuntime::new(
            dodo_core::capacity::ServerCapacity::default().resolve(&resources),
        );
        let worker = tokio::spawn(dodo_server::datapath::handle_capsule_tunnel(
            dodo_server::datapath::DatapathMode::Udp,
            s.0,
            s.1,
            runtime,
            None,
        ));
        let target = UdpSocket::bind("127.0.0.1:0").await?;
        let (mut send, mut recv) = c;
        let mut previous_peer = None;
        let mut decoded = bytes::BytesMut::new();
        for (datagram, payload) in [(true, b"first".as_slice()), (false, b"second".as_slice())] {
            // A future extension must not prevent the next known capsule.
            send.write_bytes(dodo_core::capsule::encode(37, b"ignored")?)
                .await?;
            let packet = build_udp_v4(&UdpV4Packet {
                src: Ipv4Addr::new(10, 8, 0, 2),
                dst: Ipv4Addr::LOCALHOST,
                src_port: 40000,
                dst_port: target.local_addr()?.port(),
                payload: payload.to_vec(),
            })?;
            send.write_bytes(dodo_core::capsule::encode_ip(&packet, datagram)?)
                .await?;
            let mut buf = [0; 2048];
            let (n, peer) = target.recv_from(&mut buf).await?;
            assert_eq!(&buf[..n], payload);
            if let Some(old) = previous_peer {
                assert_eq!(
                    peer, old,
                    "capsule kind must not create a second NAT binding"
                );
            }
            previous_peer = Some(peer);
            target.send_to(&buf[..n], peer).await?;
            let reply = loop {
                match dodo_core::capsule::decode_ip(&mut decoded) {
                    Ok(Some((_, packet))) => break packet,
                    Ok(None) => continue,
                    Err(dodo_core::capsule::CapsuleError::Truncated) => {}
                    Err(e) => return Err(e.into()),
                }
                let n = recv.read(&mut buf).await?.expect("reply before EOF");
                decoded.extend_from_slice(&buf[..n]);
            };
            let reply = parse_udp_v4(&reply)?;
            assert_eq!(reply.payload, payload);
            assert_eq!(reply.dst_port, 40000);
        }
        worker.abort();
        let _ = worker.await;
        client.close(0u32.into(), b"done");
        server.close(0u32.into(), b"done");
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

async fn raw_pair() -> Result<(
    quinn::Endpoint,
    quinn::Endpoint,
    quinn::Connection,
    quinn::Connection,
)> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut tls = (*dodo_core::quic_tls::server_config(dodo_core::quic_tls::generate_dev_cert(
        "localhost",
    )?)?)
    .clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut config = quinn::ServerConfig::with_crypto(std::sync::Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls)?,
    ));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(1024u32.into());
    transport.max_concurrent_uni_streams(16u32.into());
    config.transport_config(std::sync::Arc::new(transport));
    let server = quinn::Endpoint::server(config, "127.0.0.1:0".parse()?)?;
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    let mut tls = (*dodo_core::quic_tls::build_client_config(
        &dodo_core::profile::TlsSpec::default(),
        &*dodo_core::camouflage_parse("noop"),
        false,
        None,
    )?)
    .clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    client.set_default_client_config(quinn::ClientConfig::new(std::sync::Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls)?,
    )));
    let dial = client.connect(server.local_addr()?, "localhost")?;
    let (client_conn, server_conn) =
        tokio::try_join!(async { Ok::<_, anyhow::Error>(dial.await?) }, async {
            Ok::<_, anyhow::Error>(server.accept().await.unwrap().await?)
        })?;
    Ok((client, server, client_conn, server_conn))
}
