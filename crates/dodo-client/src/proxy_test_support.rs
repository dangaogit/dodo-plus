//! Isolated QUIC peers and an AF-framed Unix socket pair. Never opens a real TUN.
use std::sync::Arc;

#[cfg(unix)]
use crate::tun_io::TunDevice;

pub async fn quic_pair(
    max_bidi: u32,
) -> (
    quinn::Endpoint,
    quinn::Endpoint,
    dodo_transport::Connection,
    dodo_transport::Connection,
) {
    quic_pair_with_window(max_bidi, 1024).await
}
pub async fn quic_pair_with_window(
    max_bidi: u32,
    window: u32,
) -> (
    quinn::Endpoint,
    quinn::Endpoint,
    dodo_transport::Connection,
    dodo_transport::Connection,
) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cert = dodo_core::quic_tls::generate_dev_cert("localhost").unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert_chain[0].clone()).unwrap();
    let mut server_config =
        quinn::ServerConfig::with_single_cert(cert.cert_chain, cert.key).unwrap();
    let mut transport = quinn::TransportConfig::default();
    // Virtual-time flow lifetime tests must not expire the enclosing QUIC session.
    transport.max_idle_timeout(None);
    transport.max_concurrent_bidi_streams(max_bidi.into());
    transport.stream_receive_window(window.into());
    server_config.transport_config(Arc::new(transport));
    let server = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut client_config = quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(None);
    transport.send_window(u64::from(window));
    client_config.transport_config(Arc::new(transport));
    client.set_default_client_config(client_config);
    let connecting = client
        .connect(server.local_addr().unwrap(), "localhost")
        .unwrap();
    let (client_conn, server_conn) =
        tokio::join!(connecting, async { server.accept().await.unwrap().await });
    (
        client,
        server,
        client_conn.unwrap().into(),
        server_conn.unwrap().into(),
    )
}

#[cfg(unix)]
pub fn tun_pair() -> (Arc<TunDevice>, tokio::net::UnixDatagram) {
    let (tun, peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
    peer.set_nonblocking(true).unwrap();
    (
        Arc::new(TunDevice::new(tun.into()).unwrap()),
        tokio::net::UnixDatagram::from_std(peer).unwrap(),
    )
}

pub fn syn(sport: u16) -> Vec<u8> {
    dodo_core::build_tcp_v4(&dodo_core::TcpV4Packet {
        src: "10.8.0.2".parse().unwrap(),
        dst: "8.8.8.8".parse().unwrap(),
        src_port: sport,
        dst_port: 443,
        seq: 123,
        ack: 0,
        flags: dodo_core::ipv4_tcp::TCP_SYN,
        window: 65535,
        payload: vec![],
    })
    .unwrap()
}

/// Minimal TLS 1.2 ClientHello, one cipher and the example.com SNI extension.
pub fn hello_example_com() -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(&[0; 32]);
    body.extend_from_slice(&[0, 0, 2, 0, 0x2f, 1, 0, 0, 20]);
    body.extend_from_slice(&[0, 0, 0, 16, 0, 14, 0, 0, 11]);
    body.extend_from_slice(b"example.com");
    let mut record = vec![
        0x16,
        3,
        1,
        0,
        (body.len() + 4) as u8,
        1,
        0,
        0,
        body.len() as u8,
    ];
    record.extend_from_slice(&body);
    record
}
