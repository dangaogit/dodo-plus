#![cfg(unix)]
//! Count allocations at the real TUN I/O boundary, after runtime/FD warm-up.
use dodo_client::tun_io::{TunDevice, TunReadBuf};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct CountingAllocator;
thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}
fn record() {
    if COUNTING.try_with(Cell::get).unwrap_or(false) {
        ALLOCATIONS.with(|n| n.set(n.get() + 1));
    }
}
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record();
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record();
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        record();
        unsafe { System.realloc(ptr, layout, size) }
    }
}
#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

#[test]
fn indexed_classification_has_no_steady_allocations() {
    use dodo_core::rule::RuleSpec;
    let mut cfg = dodo_core::Config::example();
    cfg.rules = (0..10000)
        .map(|i| RuleSpec::Domain {
            domain: format!("host{i}.test"),
            outbound: "TUNNEL".into(),
        })
        .collect();
    cfg.rules.extend([
        RuleSpec::DomainRegex {
            pattern: "^ads[0-9]+\\.".into(),
            outbound: "REJECT".into(),
        },
        RuleSpec::GeoIp {
            geoip: "CN".into(),
            outbound: "DIRECT".into(),
        },
    ]);
    let cloud = [
        dodo_core::CloudDomainRule::new(
            dodo_core::CloudRuleKind::DomainSuffix,
            "cloud.cn",
            "Direct",
        )
        .unwrap(),
        dodo_core::CloudDomainRule::new(
            dodo_core::CloudRuleKind::IpCidr,
            "100.64.0.0/10",
            "Direct",
        )
        .unwrap(),
    ];
    let engine = dodo_core::RuleEngine::from_config_with_cloud(&cfg, &cloud).unwrap();
    let delivery = dodo_client::delivery::DeliveryHandle::from_parts(cfg, engine, None);
    let ip = "8.8.8.8".parse().unwrap();
    let cgnat = "100.64.1.2".parse().unwrap();
    for measure in [false, true] {
        ALLOCATIONS.set(0);
        COUNTING.set(measure);
        for _ in 0..1000 {
            for host in [
                "WWW.HOST9999.TEST",
                "ads123.invalid",
                "miss.invalid",
                "www.baidu.com",
                "api.cloud.cn",
            ] {
                std::hint::black_box(delivery.classify(ip, Some(host)));
            }
            std::hint::black_box(delivery.classify(cgnat, None));
        }
        COUNTING.set(false);
    }
    assert_eq!(ALLOCATIONS.get(), 0);
}

async fn measured<F: std::future::Future>(enabled: bool, future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    std::future::poll_fn(|cx| {
        COUNTING.set(enabled);
        let result = future.as_mut().poll(cx);
        COUNTING.set(false);
        result
    })
    .await
}

#[test]
fn steady_tun_roundtrips_do_not_allocate() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _entered = rt.enter();
    let (fd, peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
    let tun = TunDevice::new(fd.into()).unwrap();
    peer.set_nonblocking(true).unwrap();
    let peer = tokio::net::UnixDatagram::from_std(peer).unwrap();
    let mut storage = TunReadBuf::new();
    let mut frame = [0u8; 68];
    frame[3] = 2;
    frame[4] = 0x45;
    let mut reply = [0u8; 128];
    for measure in [false, true] {
        ALLOCATIONS.set(0);
        rt.block_on(async {
            for _ in 0..1000 {
                peer.send(&frame).await.unwrap();
                let ip = measured(measure, tun.read_l3_into(&mut storage))
                    .await
                    .unwrap();
                measured(measure, tun.write_l3(ip)).await.unwrap();
                let n = peer.recv(&mut reply).await.unwrap();
                assert_eq!(&reply[..n], &frame);
            }
            COUNTING.set(false);
        });
    }
    assert_eq!(ALLOCATIONS.get(), 0, "steady TUN reads/writes allocated");
}

#[test]
fn flow_key_lookup_does_not_copy_payload() {
    let packet = dodo_core::build_tcp_v4(&dodo_core::TcpV4Packet {
        src: "10.8.0.2".parse().unwrap(),
        dst: "198.18.0.1".parse().unwrap(),
        src_port: 31000,
        dst_port: 443,
        seq: 1,
        ack: 2,
        flags: dodo_core::TCP_ACK,
        window: 65535,
        payload: vec![7; 1200],
    })
    .unwrap();
    ALLOCATIONS.set(0);
    COUNTING.set(true);
    for _ in 0..1000 {
        std::hint::black_box(dodo_client::flow_mux::tcp_flow_key(&packet).unwrap());
    }
    COUNTING.set(false);
    assert_eq!(
        ALLOCATIONS.get(),
        0,
        "flow key lookup copied packet payload"
    );
}

#[test]
fn existing_full_flow_admission_does_not_allocate() {
    use dodo_client::{flow_mux::FlowMux, packet_queue::SendOutcome};
    use std::sync::{Arc, atomic::AtomicU64};
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _entered = rt.enter();
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cert = dodo_core::quic_tls::generate_dev_cert("localhost").unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert_chain[0].clone()).unwrap();
    let config = quinn::ServerConfig::with_single_cert(cert.cert_chain, cert.key).unwrap();
    let server = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(
        quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap(),
    );
    let (conn, _server_conn) = rt.block_on(async {
        let dial = client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap();
        let (a, b) = tokio::join!(dial, async { server.accept().await.unwrap().await });
        (a.unwrap(), b.unwrap())
    });
    let (fd, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
    let (tx, _rx) = tokio::sync::mpsc::channel(64);
    let mux = FlowMux::new(
        conn.into(),
        Arc::new(TunDevice::new(fd.into()).unwrap()),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
        tx,
    );
    let mut packet = dodo_core::TcpV4Packet {
        src: "10.8.0.2".parse().unwrap(),
        dst: "198.18.0.1".parse().unwrap(),
        src_port: 31000,
        dst_port: 443,
        seq: 1,
        ack: 2,
        flags: dodo_core::TCP_SYN,
        window: 65535,
        payload: vec![],
    };
    let syn = dodo_core::build_tcp_v4(&packet).unwrap();
    // Do not poll the current-thread runtime: the real worker remains pending.
    for _ in 0..64 {
        assert_eq!(mux.try_send_tcp(&syn), SendOutcome::Queued);
    }
    packet.flags = dodo_core::TCP_ACK;
    packet.payload = vec![7; 1200];
    let packet = dodo_core::build_tcp_v4(&packet).unwrap();
    ALLOCATIONS.set(0);
    COUNTING.set(true);
    for _ in 0..1000 {
        assert_eq!(mux.try_send_tcp(&packet), SendOutcome::Full);
    }
    COUNTING.set(false);
    assert_eq!(ALLOCATIONS.get(), 0, "full-flow admission allocated");
}

#[test]
fn steady_classify_queue_and_stack_header_use_one_payload_allocation() {
    use dodo_client::{
        delivery::{DeliveryHandle, l3_action},
        packet_queue,
    };
    use std::sync::Arc;
    let cfg = dodo_core::Config::example();
    let engine = dodo_core::RuleEngine::from_config(&cfg).unwrap();
    let delivery = DeliveryHandle::from_parts(cfg, engine, None);
    let packet = dodo_core::build_tcp_v4(&dodo_core::TcpV4Packet {
        src: "10.8.0.2".parse().unwrap(),
        dst: "8.8.8.8".parse().unwrap(),
        src_port: 31000,
        dst_port: 443,
        seq: 1,
        ack: 2,
        flags: dodo_core::TCP_ACK,
        window: 65535,
        payload: vec![7; 1200],
    })
    .unwrap();
    let (tx, mut rx) = packet_queue::channel(
        64,
        Arc::new(tokio::sync::Semaphore::new(65536)),
        "allocation-test",
    );
    for measure in [false, true] {
        ALLOCATIONS.set(0);
        COUNTING.set(measure);
        for _ in 0..1000 {
            std::hint::black_box(l3_action(&delivery, &packet));
            std::hint::black_box(dodo_core::view_tcp_v4(&packet).unwrap());
            assert_eq!(tx.try_send(&packet), packet_queue::SendOutcome::Queued);
            let admitted = rx.try_recv().unwrap();
            let header = dodo_core::tunnel_frame::encode_header(1, admitted.bytes.len()).unwrap();
            std::hint::black_box((header, &admitted.bytes));
        }
        COUNTING.set(false);
    }
    assert_eq!(
        ALLOCATIONS.get(),
        1000,
        "expected only queue ownership allocation before transport framing"
    );
}
