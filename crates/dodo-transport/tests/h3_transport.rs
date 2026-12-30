use anyhow::Result;
use dodo_transport::{Connection, Limits, StreamKind};
use std::{sync::Arc, time::Duration};

#[path = "support/allocations.rs"]
mod allocations;
#[global_allocator]
static ALLOCATOR: allocations::Allocator = allocations::Allocator;

#[tokio::test]
async fn borrowed_datagrams_allocate_only_the_wire_packet() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_ce, _se, c, s) = pair().await?;
        let (_client, _server) = tokio::try_join!(
            c.open_stream(StreamKind::IpCapsule),
            s.accept_stream(StreamKind::IpCapsule)
        )?;
        let packet = [0x45; 64];
        for measure in [false, true] {
            for _ in 0..100 {
                loop {
                    let (result, count) = allocations::measure(|| c.send_datagram_ref(&packet));
                    if result == Err(dodo_transport::DatagramError::Blocked) {
                        assert_eq!(count, 0);
                        tokio::time::sleep(Duration::from_millis(1)).await;
                        continue;
                    }
                    result?;
                    if measure {
                        assert_eq!(
                            count, 1,
                            "one owned wire packet per accepted borrowed datagram"
                        );
                    }
                    break;
                }
                assert_eq!(s.recv_datagram().await?.as_ref(), &packet);
            }
        }
        assert_eq!(allocations::measure(|| c.max_datagram_size()).1, 0);
        let oversized = vec![0; c.max_datagram_size().unwrap() + 1];
        assert_eq!(
            allocations::measure(|| c.send_datagram_ref(&oversized)),
            (Err(dodo_transport::DatagramError::TooLarge), 0)
        );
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
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls)?,
    ));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(1024u32.into());
    transport.max_concurrent_uni_streams(16u32.into());
    config.transport_config(Arc::new(transport));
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
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls)?,
    )));
    let dial = client.connect(server.local_addr()?, "localhost")?;
    let (client_conn, server_conn) =
        tokio::try_join!(async { Ok::<_, anyhow::Error>(dial.await?) }, async {
            Ok::<_, anyhow::Error>(server.accept().await.unwrap().await?)
        })?;
    Ok((client, server, client_conn, server_conn))
}

async fn pair() -> Result<(quinn::Endpoint, quinn::Endpoint, Connection, Connection)> {
    let (client, server, client_conn, server_conn) = raw_pair().await?;
    let (c, s) = tokio::try_join!(
        dodo_transport::connect_h3(client_conn, "localhost".into()),
        dodo_transport::accept_h3(server_conn, Limits::default())
    )?;
    Ok((client, server, c, s))
}

#[tokio::test]
async fn local_worker_cleanup_preserves_peer_kick_and_replacement() -> Result<()> {
    for code in [2u32, 3] {
        let (_client_ep, _server_ep, client, server) = pair().await?;
        server.mark_authenticated();
        server.close(code.into(), b"terminal");
        let expected = Some(u64::from(code));
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), client.closed())
                .await?
                .application_code,
            expected
        );
        client.close(0u32.into(), b"packet worker stopped");
        assert_eq!(client.closed().await.application_code, expected);
    }
    Ok(())
}

#[tokio::test]
async fn h3_datagram_nonzero_stream_roundtrip_and_size_bound() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_ce, _se, c, s) = pair().await?;
        assert_eq!(
            c.send_datagram(bytes::Bytes::from_static(b"early")),
            Err(dodo_transport::DatagramError::Disabled)
        );
        // Consume stream zero: the datagram must use the following IP request.
        let (_ping_c, _ping_s) = tokio::try_join!(
            c.open_stream(StreamKind::Ping),
            s.accept_stream(StreamKind::Ping)
        )?;
        let (client, server) = tokio::try_join!(
            c.open_stream(StreamKind::IpCapsule),
            s.accept_stream(StreamKind::IpCapsule)
        )?;
        c.send_datagram(bytes::Bytes::from_static(b"packet"))?;
        assert_eq!(s.recv_datagram().await?, b"packet"[..]);
        s.send_datagram(bytes::Bytes::from_static(b"reply"))?;
        assert_eq!(c.recv_datagram().await?, b"reply"[..]);
        let max = c.max_datagram_size().unwrap();
        assert_eq!(
            c.send_datagram(bytes::Bytes::from(vec![0; max + 1])),
            Err(dodo_transport::DatagramError::TooLarge)
        );
        c.send_datagram(bytes::Bytes::from(vec![0xa5; max]))?;
        assert_eq!(s.recv_datagram().await?.len(), max);
        let mut blocked = false;
        let fill = bytes::Bytes::from(vec![0; 1024]);
        for _ in 0..10_000 {
            match c.send_datagram(fill.clone()) {
                Ok(()) => {}
                Err(dodo_transport::DatagramError::Blocked) => {
                    blocked = true;
                    break;
                }
                Err(e) => panic!("unexpected {e}"),
            }
        }
        assert!(blocked, "full send buffer must reject new datagrams");
        let (mut send, _recv) = client;
        send.finish()?;
        assert_eq!(
            c.send_datagram(bytes::Bytes::from_static(b"late")),
            Err(dodo_transport::DatagramError::Disabled)
        );
        drop(server);
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn h3_datagram_filters_association_and_rejects_malformed_id() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_ce, _se, raw_c, raw_s) = raw_pair().await?;
        let wire = raw_c.clone();
        let (c, s) = tokio::try_join!(dodo_transport::connect_h3(raw_c, "localhost".into()), dodo_transport::accept_h3(raw_s, Limits::default()))?;
        let (_pc, _ps) = tokio::try_join!(c.open_stream(StreamKind::Ping), s.accept_stream(StreamKind::Ping))?;
        let (_ic, _is) = tokio::try_join!(c.open_stream(StreamKind::IpCapsule), s.accept_stream(StreamKind::IpCapsule))?;
        wire.send_datagram(bytes::Bytes::from_static(&[0, 0, 9]))?; // wrong request
        wire.send_datagram(bytes::Bytes::from_static(&[1, 1, 9]))?; // unknown context
        c.send_datagram(bytes::Bytes::from_static(b"valid"))?;
        assert_eq!(s.recv_datagram().await?, b"valid"[..]);
        wire.send_datagram(bytes::Bytes::from_static(&[0xc0]))?;
        assert!(s.recv_datagram().await.is_err());
        let reason = wire.closed().await;
        assert!(matches!(reason, quinn::ConnectionError::ApplicationClosed(ref close) if close.error_code.into_inner() == 0x33));
        Ok::<_, anyhow::Error>(())
    }).await?
}

#[tokio::test]
async fn h3_datagram_requires_peer_settings_even_with_capsule_header() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_ce, _se, raw_c, raw_s) = raw_pair().await?;
        let (mut driver, mut sender) = h3::client::builder()
            .enable_datagram(false).send_grease(false)
            .build::<_, _, bytes::Bytes>(h3_quinn::Connection::new(raw_c)).await?;
        let s = dodo_transport::accept_h3(raw_s, Limits::default()).await?;
        let request = http::Request::builder()
            .method("POST")
            .uri("https://localhost/dodo/v1/ip")
            .header("content-type", "application/octet-stream")
            .header("capsule-protocol", "?1")
            .header("x-dodo-close", "reason-v1")
            .body(())?;
        let interaction = async {
            let mut stream = sender.send_request(request).await?;
            let (_send, _recv) = s.accept_stream(StreamKind::IpCapsule).await?;
            assert_eq!(stream.recv_response().await?.status(), 200);
            assert_eq!(s.max_datagram_size(), None);
            assert_eq!(s.send_datagram(bytes::Bytes::new()), Err(dodo_transport::DatagramError::Disabled));
            Ok::<_, anyhow::Error>(())
        };
        tokio::select! {
            result = interaction => result,
            _ = std::future::poll_fn(|cx| driver.poll_close(cx)) => anyhow::bail!("unexpected close"),
        }
    }).await?
}

#[tokio::test]
async fn h3_roundtrip_ping_auth_ip() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (_ce, _se, c, s) = pair().await?;
        for kind in [StreamKind::Ping, StreamKind::Auth, StreamKind::Ip] {
            let (client, server) =
                tokio::try_join!(c.open_stream(kind.clone()), s.accept_stream(kind))?;
            let (mut cs, mut cr) = client;
            let (mut ss, mut sr) = server;
            let data = vec![0x5a; 1024 * 1024];
            let (_, received, _, response) = tokio::try_join!(
                async {
                    cs.write_bytes(bytes::Bytes::copy_from_slice(&data)).await?;
                    cs.finish()
                },
                sr.read_to_end(data.len()),
                async {
                    ss.write_all(&data).await?;
                    ss.finish()
                },
                cr.read_to_end(data.len())
            )?;
            assert_eq!(received, data);
            assert_eq!(response, data);
        }
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn h3_stream_order_violation_404() -> Result<()> {
    let (_ce, _se, c, s) = pair().await?;
    let (wrong, next) = tokio::join!(
        async {
            let error = c.open_stream(StreamKind::Ip).await.unwrap_err();
            assert!(error.to_string().contains("404"), "{error:#}");
            c.open_stream(StreamKind::Ping).await
        },
        s.accept_stream(StreamKind::Ping)
    );
    wrong?;
    next?;
    Ok(())
}

#[tokio::test]
async fn h3_reset_propagates() -> Result<()> {
    let (_ce, _se, c, s) = pair().await?;
    let (client, server) = tokio::try_join!(
        c.open_stream(StreamKind::Ping),
        s.accept_stream(StreamKind::Ping)
    )?;
    let (mut send, _) = client;
    let (_, mut recv) = server;
    send.reset(0u32.into())?;
    assert!(
        tokio::time::timeout(Duration::from_secs(2), recv.read(&mut [0; 1]))
            .await?
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn h3_stop_while_waiting_for_response_or_data_is_safe() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_ce, _se, client, server) = pair().await?;
        let kind = StreamKind::Connect("192.0.2.1:443".parse()?);
        for admitted in [false, true] {
            let (mut tx, mut rx) = client.open_connect_pipelined(kind.clone()).await?;
            tx.write_all(b"request").await?;
            let pending = server.accept_pending(StreamKind::Ip).await?;
            // Keep the server half open. After admission read one byte so the
            // second read is blocked in DATA, not in the response headers.
            let _peer = if admitted {
                let (mut reply, body) = pending.respond(200, None).await?;
                reply.write_all(b"x").await?;
                rx.read_exact(&mut [0; 1]).await?;
                Some((reply, body))
            } else {
                None
            };
            let mut buf = [0; 1];
            tokio::select! {
                biased;
                result = rx.read(&mut buf) => panic!("unexpected data: {result:?}"),
                _ = std::future::ready(()) => {}
            }
            rx.stop();
            rx.stop();
            assert_eq!(rx.read(&mut [0; 1]).await?, None);
        }
        // Cancelling a CONNECT must leave the rest of the session usable.
        tokio::try_join!(
            client.open_stream(StreamKind::Ping),
            server.accept_stream(StreamKind::Ping)
        )?;
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn h3_close_reason_kick_maps_code_2() -> Result<()> {
    let (_ce, _se, c, s) = pair().await?;
    s.mark_authenticated();
    s.close(2u32.into(), b"kicked");
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), c.closed())
            .await?
            .application_code,
        Some(2)
    );
    Ok(())
}

#[tokio::test]
async fn h3_settings_advertise_datagram() -> Result<()> {
    async fn varint(stream: &mut quinn::RecvStream) -> Result<u64> {
        let mut first = [0];
        stream.read_exact(&mut first).await?;
        let count = 1usize << (first[0] >> 6);
        let mut value = u64::from(first[0] & 0x3f);
        for _ in 1..count {
            stream.read_exact(&mut first).await?;
            value = (value << 8) | u64::from(first[0]);
        }
        Ok(value)
    }
    tokio::time::timeout(Duration::from_secs(3), async {
        let (_ce, _se, client, server) = raw_pair().await?;
        let _session = dodo_transport::accept_h3(server, Limits::default()).await?;
        // Inspect actual unidirectional wire bytes, independently of h3's settings API.
        let mut control = loop {
            let mut stream = client.accept_uni().await?;
            if varint(&mut stream).await? == 0 {
                break stream;
            }
        };
        assert_eq!(
            varint(&mut control).await?,
            4,
            "first control frame must be SETTINGS"
        );
        let len = varint(&mut control).await? as usize;
        assert!(len <= 1024);
        let mut payload = vec![0; len];
        control.read_exact(&mut payload).await?;
        let decode = |bytes: &mut &[u8]| -> u64 {
            let count = 1usize << (bytes[0] >> 6);
            let mut value = u64::from(bytes[0] & 0x3f);
            for byte in &bytes[1..count] {
                value = (value << 8) | u64::from(*byte);
            }
            *bytes = &bytes[count..];
            value
        };
        let mut bytes = payload.as_slice();
        let mut settings = std::collections::BTreeMap::new();
        while !bytes.is_empty() {
            let key = decode(&mut bytes);
            let value = decode(&mut bytes);
            settings.insert(key, value);
        }
        assert_eq!(settings.get(&0x33), Some(&1));
        assert_eq!(
            settings.get(&1).copied().unwrap_or(0),
            0,
            "dynamic QPACK table must be disabled"
        );
        assert_eq!(
            settings.get(&7).copied().unwrap_or(0),
            0,
            "no QPACK blocked streams"
        );
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn h3_ready_data_returns_without_waiting_for_fin() -> Result<()> {
    let (_ce, _se, c, s) = pair().await?;
    let (client, server) = tokio::try_join!(
        c.open_stream(StreamKind::Ping),
        s.accept_stream(StreamKind::Ping)
    )?;
    let (mut cs, _cr) = client;
    let (_ss, mut sr) = server;
    for _ in 0..16 {
        cs.write_bytes(bytes::Bytes::from_static(b"frame")).await?;
    }
    let mut output = [0; 80];
    tokio::time::timeout(Duration::from_secs(2), sr.read_exact(&mut output)).await??;
    assert_eq!(output.as_slice(), b"frame".repeat(16));
    // No FIN was sent; a read must still return all currently available bytes.
    cs.finish()?;
    assert_eq!(sr.read(&mut [0; 1]).await?, None);
    Ok(())
}

#[tokio::test]
async fn h3_connect_waits_for_admission_and_half_closes() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (_ce, _se, client, server) = pair().await?;
        let destination = "127.0.0.1:443".parse()?;
        let opening = client.open_stream(StreamKind::Connect(destination));
        tokio::pin!(opening);
        let pending = tokio::select! {
            result = &mut opening => panic!("CONNECT completed before admission: {result:?}"),
            pending = server.accept_pending(StreamKind::Ip) => pending?,
        };
        assert_eq!(pending.kind(), StreamKind::Connect(destination));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut opening)
                .await
                .is_err()
        );
        let (mut ss, mut sr) = pending.respond(200, None).await?;
        let (mut cs, mut cr) = opening.await?;
        cs.write_all(b"request").await?;
        cs.finish()?;
        assert_eq!(sr.read_to_end(100).await?, b"request");
        ss.write_all(b"reply after EOF").await?;
        ss.finish()?;
        assert_eq!(cr.read_to_end(100).await?, b"reply after EOF");
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn h3_connect_duplex_and_refusal() -> anyhow::Result<()> {
    tokio::time::timeout(Duration::from_secs(20), async {
        let (_ce, _se, client, server) = pair().await?;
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
            .downcast_ref::<dodo_transport::ConnectError>()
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
async fn h3_unauthenticated_close_uses_h3_no_error_with_empty_reason() -> Result<()> {
    let (_ce, _se, raw_client, raw_server) = raw_pair().await?;
    let probe = raw_client.clone();
    let (_c, s) = tokio::try_join!(
        dodo_transport::connect_h3(raw_client, "localhost".into()),
        dodo_transport::accept_h3(raw_server, Limits::default())
    )?;
    assert!(!s.is_authenticated());
    s.close(1u32.into(), b"control accept timeout");
    let err = tokio::time::timeout(Duration::from_secs(2), probe.closed()).await?;
    assert!(
        matches!(
            err,
            quinn::ConnectionError::ApplicationClosed(ref close)
                if close.error_code.into_inner() == 0x100 && close.reason.is_empty()
        ),
        "{err:?}"
    );
    Ok(())
}

#[tokio::test]
async fn h3_missing_dodo_header_returns_404_and_caps_unmatched_at_16() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_ce, _se, raw_c, raw_s) = raw_pair().await?;
        let probe = raw_c.clone();
        let (mut driver, mut sender) = h3::client::builder()
            .enable_datagram(false)
            .send_grease(false)
            .build::<_, _, bytes::Bytes>(h3_quinn::Connection::new(raw_c))
            .await?;
        let s = dodo_transport::accept_h3(raw_s, Limits::default()).await?;
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let _ = closed_tx.send(std::future::poll_fn(|cx| driver.poll_close(cx)).await);
        });

        let req = http::Request::builder()
            .method("POST")
            .uri("https://localhost/dodo/v1/ping")
            .header("content-type", "application/octet-stream")
            .body(())?;
        let mut stream = sender.send_request(req).await?;
        let resp = stream.recv_response().await?;
        assert_eq!(resp.status(), http::StatusCode::NOT_FOUND);
        assert_eq!(
            resp.headers().get(http::header::CONTENT_TYPE).unwrap(),
            "text/html; charset=utf-8"
        );
        assert_eq!(
            resp.headers().get(http::header::CACHE_CONTROL).unwrap(),
            "no-cache"
        );
        // Server must NOT admit the unauthenticated probe onto accept_stream.
        assert!(
            tokio::time::timeout(Duration::from_millis(50), s.accept_stream(StreamKind::Ping))
                .await
                .is_err()
        );

        for i in 1..16 {
            let req = http::Request::builder()
                .method("GET")
                .uri(format!("https://localhost/probe-{i}"))
                .body(())?;
            let mut stream = sender.send_request(req).await?;
            let resp = stream.recv_response().await?;
            assert_eq!(resp.status(), http::StatusCode::NOT_FOUND);
        }
        let req = http::Request::builder()
            .method("GET")
            .uri("https://localhost/probe-17")
            .body(())?;
        if let Ok(mut stream) = sender.send_request(req).await {
            let _ = stream.recv_response().await;
        }
        let conn_err = probe.closed().await;
        assert!(
            matches!(
                conn_err,
                quinn::ConnectionError::ApplicationClosed(ref close)
                    if close.error_code.into_inner() == 0x100 && close.reason.is_empty()
            ),
            "{conn_err:?}"
        );
        let _ = closed_rx.await;
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn h3_pipeline_validates_response_after_cancelled_read() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_ce, _se, client, server) = pair().await?;
        let kind = StreamKind::ConnectHost(dodo_transport::ConnectHost::new("example.test", 443)?);
        for status in [200, 502] {
            let (mut tx, mut rx) = client.open_connect_pipelined(kind.clone()).await?;
            tx.write_all(b"first flight").await?;
            tx.finish()?;
            let pending = server.accept_pending(StreamKind::Ip).await?;
            assert_eq!(pending.kind(), kind);
            assert!(
                tokio::time::timeout(Duration::from_millis(10), rx.read(&mut [0; 8]))
                    .await
                    .is_err()
            );
            let (mut reply, mut body) = pending
                .respond(status, (status == 502).then_some("refused"))
                .await?;
            if status == 200 {
                assert_eq!(body.read_to_end(64).await?, b"first flight");
                reply.write_all(b"ok").await?;
                reply.finish()?;
                assert_eq!(rx.read_to_end(64).await?, b"ok");
            } else {
                let error = rx.read(&mut [0; 8]).await.unwrap_err();
                assert_eq!(
                    error
                        .downcast_ref::<dodo_transport::ConnectError>()
                        .unwrap()
                        .status,
                    502
                );
            }
        }
        Ok(())
    })
    .await?
}
