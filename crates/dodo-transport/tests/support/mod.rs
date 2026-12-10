use anyhow::{Context, Result};
use std::sync::Arc;

pub async fn raw_pair(
    mtu: Option<u16>,
) -> Result<(
    quinn::Endpoint,
    quinn::Endpoint,
    quinn::Connection,
    quinn::Connection,
)> {
    raw_pair_with_config(mtu, |_| {}).await
}

pub async fn raw_pair_with_config(
    mtu: Option<u16>,
    configure: impl FnOnce(&mut quinn::TransportConfig),
) -> Result<(
    quinn::Endpoint,
    quinn::Endpoint,
    quinn::Connection,
    quinn::Connection,
)> {
    use dodo_core::{camouflage_parse, profile::TlsSpec, quic_tls};

    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut server_tls =
        (*quic_tls::server_config(quic_tls::generate_dev_cert("localhost")?)?).clone();
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(server_tls)?,
    ));
    let mut transport = quinn::TransportConfig::default();
    if let Some(mtu) = mtu {
        transport.initial_mtu(mtu).mtu_discovery_config(None);
    }
    configure(&mut transport);
    let transport = Arc::new(transport);
    server_config.transport_config(transport.clone());
    let server = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse()?)?;

    let mut client_tls = (*quic_tls::build_client_config(
        &TlsSpec::default(),
        &*camouflage_parse("noop"),
        false,
        None,
    )?)
    .clone();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(client_tls)?,
    ));
    client_config.transport_config(transport);
    client.set_default_client_config(client_config);
    let dial = client.connect(server.local_addr()?, "localhost")?;
    let (raw_client, raw_server) =
        tokio::try_join!(async { Ok::<_, anyhow::Error>(dial.await?) }, async {
            Ok(server.accept().await.context("endpoint closed")?.await?)
        },)?;
    Ok((client, server, raw_client, raw_server))
}
