#[cfg(unix)]
use criterion::{Criterion, black_box, criterion_group, criterion_main};
#[cfg(unix)]
use dodo_client::{
    delivery::{DeliveryHandle, l3_action},
    flow_mux::FlowMux,
    tun_io::{TunDevice, TunReadBuf},
};
#[cfg(unix)]
use std::sync::{Arc, atomic::AtomicU64};

#[cfg(unix)]
fn packet(port: u16) -> Vec<u8> {
    dodo_core::build_tcp_v4(&dodo_core::TcpV4Packet {
        src: "10.8.0.2".parse().unwrap(),
        dst: "198.18.0.1".parse().unwrap(),
        src_port: port,
        dst_port: 443,
        seq: 1,
        ack: 0,
        flags: dodo_core::TCP_SYN,
        window: 65535,
        payload: vec![],
    })
    .unwrap()
}

#[cfg(unix)]
fn benches(c: &mut Criterion) {
    let cfg = dodo_core::Config::example();
    let engine = dodo_core::RuleEngine::from_config(&cfg).unwrap();
    let delivery = DeliveryHandle::from_parts(cfg, engine, None);
    let p = packet(10000);
    c.bench_function("l3_action/syn", |b| {
        b.iter(|| l3_action(&delivery, black_box(&p)))
    });
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _entered = rt.enter();
    let (tun_fd, peer_fd) = std::os::unix::net::UnixDatagram::pair().unwrap();
    let tun = TunDevice::new(tun_fd.into()).unwrap();
    peer_fd.set_nonblocking(true).unwrap();
    let peer = tokio::net::UnixDatagram::from_std(peer_fd).unwrap();
    let udp = dodo_core::build_udp_v4(&dodo_core::UdpV4Packet {
        src: "10.8.0.2".parse().unwrap(),
        dst: "198.18.0.1".parse().unwrap(),
        src_port: 31000,
        dst_port: 5202,
        payload: vec![7; 36],
    })
    .unwrap();
    let frame = dodo_client::tun_io::prefix_af_header(&udp).unwrap();
    let mut l3 = TunReadBuf::new();
    let mut raw = [0; 128];
    c.bench_function("tun_roundtrip_64b", |b| {
        b.iter(|| {
            rt.block_on(async {
                peer.send(&frame).await.unwrap();
                let packet = tun.read_l3_into(&mut l3).await.unwrap();
                tun.write_l3(packet).await.unwrap();
                black_box(peer.recv(&mut raw).await.unwrap());
            })
        })
    });

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    for count in [1, 256, 1008] {
        let cert = dodo_core::quic_tls::generate_dev_cert("localhost").unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert_chain[0].clone()).unwrap();
        let server_cfg = quinn::ServerConfig::with_single_cert(cert.cert_chain, cert.key).unwrap();
        let server = quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(
            quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap(),
        );
        let (conn, server_conn) = rt.block_on(async {
            let dial = client
                .connect(server.local_addr().unwrap(), "localhost")
                .unwrap();
            let (a, b) = tokio::join!(dial, async { server.accept().await.unwrap().await });
            (a.unwrap(), b.unwrap())
        });
        let (tun, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let tun = Arc::new(TunDevice::new(tun.into()).unwrap());
        let (tx, _rx) = tokio::sync::mpsc::channel(2048);
        let mut limits = (*dodo_client::health::HealthCounters::default().limits).clone();
        limits.proxy_flows = 1008;
        let health = dodo_client::health::HealthCounters::with_limits(limits);
        let mux = FlowMux::with_health(
            conn.into(),
            tun,
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            tx,
            health.clone(),
        );
        // Current-thread runtime is deliberately not polled: all admitted workers
        // remain pending, measuring synchronous admission/queue-full hot paths only.
        for i in 0..count {
            mux.try_send_tcp(&packet(10000 + i as u16));
        }
        for _ in 0..64 {
            mux.try_send_tcp(&p);
        }
        assert_eq!(health.snapshot(true).proxy_flows, count as u64);
        c.bench_function(&format!("flow_mux_try_send_tcp_queue_full/{count}"), |b| {
            b.iter(|| mux.try_send_tcp(black_box(&p)))
        });
        drop(mux);
        drop(server_conn);
    }
}
#[cfg(unix)]
criterion_group! { name = hot; config = Criterion::default().sample_size(20); targets = benches }
#[cfg(unix)]
criterion_main!(hot);

#[cfg(windows)]
fn main() {}
