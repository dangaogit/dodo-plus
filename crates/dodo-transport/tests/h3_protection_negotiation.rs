use anyhow::{Context, Result};
use bytes::Bytes;
use dodo_transport::{Connection, DatagramError, Limits, StreamKind, accept_h3, connect_h3};
use std::{future::poll_fn, time::Duration};

mod support;
use support::raw_pair;

const PROTECTION: &str = "dodo-udp-protection";

async fn assert_legacy_wire(transport: &Connection, raw_peer: &quinn::Connection) -> Result<()> {
    loop {
        match transport.send_datagram_ref(b"send") {
            Err(DatagramError::Disabled) => tokio::task::yield_now().await,
            result => break result?,
        }
    }
    assert_eq!(raw_peer.read_datagram().await?, b"\0\0send"[..]);
    raw_peer.send_datagram(Bytes::from_static(b"\0\0reply"))?;
    assert_eq!(transport.recv_datagram().await?, b"reply"[..]);
    Ok(())
}

#[tokio::test]
async fn updated_client_falls_back_when_legacy_server_ignores_offer() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_ce, _se, raw_client, raw_server) = raw_pair(None).await?;
        let mut legacy = h3::server::builder()
            .enable_datagram(true)
            .build::<_, Bytes>(h3_quinn::Connection::new(raw_server.clone()))
            .await?;
        let client = connect_h3(raw_client, "localhost".into()).await?;
        let interaction = async {
            let (request, mut stream) = legacy
                .accept()
                .await?
                .context("client sent no request")?
                .resolve_request()
                .await?;
            assert_eq!(request.headers().get(PROTECTION).unwrap(), "?1");
            stream
                .send_response(
                    http::Response::builder()
                        .header("capsule-protocol", "?1")
                        .body(())?,
                )
                .await?;
            legacy.accept().await?;
            anyhow::bail!("legacy server driver stopped")
        };
        let verify = async {
            let _stream = client.open_stream(StreamKind::IpCapsule).await?;
            assert_legacy_wire(&client, &raw_server).await
        };
        tokio::select! {
            result = interaction => result,
            result = verify => result,
        }
    })
    .await?
}

async fn verify_server_response(offer: Option<&str>, accepted: bool) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_ce, _se, raw_client, raw_server) = raw_pair(None).await?;
        let (mut legacy, mut sender) = h3::client::builder()
            .enable_datagram(true)
            .build::<_, _, Bytes>(h3_quinn::Connection::new(raw_client.clone()))
            .await?;
        let server = accept_h3(raw_server, Limits::default()).await?;
        let interaction = async {
            let mut request = http::Request::builder()
                .method("POST")
                .uri("https://localhost/dodo/v1/ip")
                .header("content-type", "application/octet-stream")
                .header("capsule-protocol", "?1")
                .header("x-dodo-close", "reason-v1");
            if let Some(offer) = offer {
                request = request.header(PROTECTION, offer);
            }
            let (mut stream, _stream) = tokio::try_join!(
                async { Ok::<_, anyhow::Error>(sender.send_request(request.body(())?).await?) },
                server.accept_stream(StreamKind::IpCapsule),
            )?;
            let response = stream.recv_response().await?;
            assert_eq!(response.status(), http::StatusCode::OK);
            if accepted {
                assert_eq!(response.headers().get(PROTECTION).unwrap(), "?1");
                Ok(())
            } else {
                assert!(!response.headers().contains_key(PROTECTION));
                assert_legacy_wire(&server, &raw_client).await
            }
        };
        tokio::select! {
            result = interaction => result,
            _ = poll_fn(|cx| legacy.poll_close(cx)) => anyhow::bail!("legacy client driver closed"),
        }
    })
    .await?
}

#[tokio::test]
async fn updated_server_uses_legacy_wire_when_client_does_not_offer() -> Result<()> {
    verify_server_response(None, false).await
}

#[tokio::test]
async fn updated_server_acknowledges_an_explicit_protection_offer() -> Result<()> {
    verify_server_response(Some("?1"), true).await
}
