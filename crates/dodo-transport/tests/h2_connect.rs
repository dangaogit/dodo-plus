use anyhow::Result;
use dodo_transport::{Limits, StreamKind};
use std::{future::poll_fn, time::Duration};

#[path = "support/allocations.rs"]
mod allocations;
#[global_allocator]
static ALLOCATOR: allocations::Allocator = allocations::Allocator;

#[tokio::test]
async fn h2_connect_reuses_borrowed_writes_under_backpressure() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(10), async {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let spec = dodo_core::TlsSpec::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let limits = Limits {
            stream_window: 16384,
            connection_window: 65536,
            ..Default::default()
        };
        let (client, server) = tokio::try_join!(
            dodo_transport::dial_h2(
                listener.local_addr()?,
                "localhost",
                dodo_transport::client_tls(&spec)?,
                limits
            ),
            async {
                dodo_transport::accept_h2(
                    listener.accept().await?.0,
                    dodo_transport::server_tls(&spec)?,
                    limits,
                )
                .await
            }
        )?;
        let kind = StreamKind::Connect("203.0.113.1:443".parse()?);
        let (mut tx, _rx) = client.open_connect_pipelined(kind.clone()).await?;
        let pending = server.accept_pending(StreamKind::Ip).await?;
        assert_eq!(pending.kind(), kind);
        let (_reply, mut body) = pending.respond(200, None).await?;
        let mut output = [0; 1024];
        for i in 0..48 {
            let data = [i; 1024];
            let n = poll_fn(|cx| {
                let (result, allocations) =
                    allocations::measure(|| tx.poll_write_h2(cx, &data).unwrap());
                if i > 2 && result.is_ready() {
                    assert_eq!(allocations, 0, "warmed H2 write");
                }
                result
            })
            .await?;
            assert_eq!(n, data.len());
            body.read_exact(&mut output).await?;
            assert_eq!(output, data);
        }
        let bulk = vec![0x75; 1024 * 1024];
        let (_, received) = tokio::try_join!(
            async {
                tx.write_all(&bulk).await?;
                tx.finish()
            },
            body.read_to_end(bulk.len())
        )?;
        assert_eq!(bulk, received);
        Ok(())
    })
    .await?
}
