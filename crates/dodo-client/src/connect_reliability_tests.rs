//! Run the shared TCP semantics against the real server CONNECT splice.
use std::sync::Arc;

struct ServerTask(tokio::task::AbortHandle);
impl Drop for ServerTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}
struct Opener {
    conn: dodo_transport::Connection,
    cancel: tokio::sync::watch::Sender<bool>,
    _server: ServerTask,
    _endpoints: Option<(quinn::Endpoint, quinn::Endpoint)>,
}
impl dodo_core::tcp_relay::TunnelOpener for Opener {
    fn connect(&self, dst: std::net::SocketAddrV4) -> dodo_core::tcp_relay::ConnectFuture<'_> {
        Box::pin(async move {
            let (send, recv) = self
                .conn
                .open_stream(dodo_transport::StreamKind::Connect(dst))
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            let (read, write) = crate::connect_io::halves_counted(
                send,
                recv,
                self.cancel.subscribe(),
                Default::default(),
            );
            Ok(dodo_core::tcp_relay::EgressStream::new(read, write, None))
        })
    }
}
async fn relay_with_protocol(relay: dodo_core::TcpRelay, h3: bool) -> dodo_core::TcpRelay {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let (client, server, endpoints) = if h3 {
        let (ce, se, client, server) =
            crate::proxy_test_support::quic_pair_with_window(128, 4 * 1024 * 1024).await;
        let dodo_transport::Connection::Quic(c) = client else {
            unreachable!()
        };
        let dodo_transport::Connection::Quic(s) = server else {
            unreachable!()
        };
        let (client, server) = tokio::try_join!(
            dodo_transport::connect_h3(c, "localhost".into()),
            dodo_transport::accept_h3(s, dodo_transport::Limits::default())
        )
        .unwrap();
        (client, server, Some((ce, se)))
    } else {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let spec = dodo_core::TlsSpec::default();
        let (client, server) = tokio::join!(
            dodo_transport::dial_h2(
                listener.local_addr().unwrap(),
                "localhost",
                dodo_transport::client_tls(&spec).unwrap(),
                Default::default()
            ),
            async {
                dodo_transport::accept_h2(
                    listener.accept().await.unwrap().0,
                    dodo_transport::server_tls(&spec).unwrap(),
                    Default::default(),
                )
                .await
            }
        );
        (client.unwrap(), server.unwrap(), None)
    };
    let limits =
        dodo_core::capacity::ServerCapacity::default().resolve(&dodo_core::capacity::Resources {
            memory_bytes: 8 * 1024 * 1024 * 1024,
            fd_soft: 8192,
            fd_open: 32,
        });
    let runtime = dodo_server::capacity::ServerRuntime::with_clients(limits, 8);
    let task = tokio::spawn(async move {
        let mut flows = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = server.accept_pending(dodo_transport::StreamKind::Ip) => {
                    let Ok(pending) = accepted else { return };
                    let dodo_transport::StreamKind::Connect(dst) = pending.kind() else { panic!("CONNECT expected") };
                    let runtime = runtime.clone();
                    flows.spawn(async move { dodo_server::datapath::connect_stream(pending, dst, runtime).await });
                }
                _ = flows.join_next(), if !flows.is_empty() => {},
            }
        }
    });
    relay.using_egress(dodo_core::TcpEgress::Tunnel(Arc::new(Opener {
        conn: client,
        cancel: tokio::sync::watch::channel(false).0,
        _server: ServerTask(task.abort_handle()),
        _endpoints: endpoints,
    })))
}
async fn assert_connect_reset(remote: &mut tokio::net::TcpStream) {
    use tokio::io::AsyncReadExt;
    let error = tokio::time::timeout(std::time::Duration::from_secs(1), remote.read(&mut [0; 1]))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
}
mod h2 {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../dodo-core/tests/support/tcp_relay_cases.rs"
    ));
    async fn wrap_relay(relay: TcpRelay) -> TcpRelay {
        super::relay_with_protocol(relay, false).await
    }
    async fn assert_remote_reset(remote: &mut TcpStream) {
        super::assert_connect_reset(remote).await;
    }
}
mod h3 {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../dodo-core/tests/support/tcp_relay_cases.rs"
    ));
    async fn wrap_relay(relay: TcpRelay) -> TcpRelay {
        super::relay_with_protocol(relay, true).await
    }
    async fn assert_remote_reset(remote: &mut TcpStream) {
        super::assert_connect_reset(remote).await;
    }
}
