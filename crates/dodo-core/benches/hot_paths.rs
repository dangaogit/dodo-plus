use criterion::{Criterion, black_box, criterion_group, criterion_main};
use dodo_core::{
    Config, MatchInput, RuleEngine, TcpV4Packet, UdpV4Packet, build_tcp_v4, build_udp_v4,
};

fn benches(c: &mut Criterion) {
    let packet = build_tcp_v4(&TcpV4Packet {
        src: "10.8.0.2".parse().unwrap(),
        dst: "198.18.0.1".parse().unwrap(),
        src_port: 10000,
        dst_port: 443,
        seq: 1,
        ack: 1,
        flags: dodo_core::TCP_ACK,
        window: 65535,
        payload: vec![42; 1200],
    })
    .unwrap();
    c.bench_function("parse_tcp_v4/1200", |b| {
        b.iter(|| dodo_core::parse_tcp_v4(black_box(&packet)).unwrap())
    });
    c.bench_function("view_tcp_v4/1200", |b| {
        b.iter(|| dodo_core::view_tcp_v4(black_box(&packet)).unwrap())
    });
    let frame = dodo_core::tunnel_frame::encode(1, &packet).unwrap();
    c.bench_function("tunnel_frame_decode/1200", |b| {
        b.iter(|| dodo_core::tunnel_frame::decode(black_box(&frame)).unwrap())
    });
    for count in [10, 1000, 10000] {
        let mut cfg = Config::example();
        cfg.rules = (0..count)
            .map(|i| dodo_core::rule::RuleSpec::Domain {
                domain: format!("host{i}.invalid"),
                outbound: "TUNNEL".into(),
            })
            .collect();
        let engine = RuleEngine::from_config(&cfg).unwrap();
        let input = MatchInput {
            ip: None,
            domain: Some("miss.invalid"),
            country: None,
        };
        c.bench_function(&format!("rule_classify/{count}"), |b| {
            b.iter(|| engine.route_fast(black_box(&input)))
        });
        c.bench_function(&format!("classify/{count}"), |b| {
            b.iter(|| {
                dodo_core::classify::classify_geo(
                    &cfg,
                    &engine,
                    black_box("8.8.8.8".parse().unwrap()),
                    input.domain,
                    None,
                    None,
                )
            })
        });
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for count in [1, 1024, 4096] {
        let (nat, packet, sink, _reply_rx) = rt.block_on(async {
            let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = sink.local_addr().unwrap().port();
            let sink = tokio::spawn(async move {
                let mut buf = [0; 2048];
                while sink.recv(&mut buf).await.is_ok() {}
            });
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            let nat = dodo_core::udp_nat::UdpNat::new(tx);
            let mut packet = vec![];
            for i in 0..count {
                packet = build_udp_v4(&UdpV4Packet {
                    src: "10.8.0.2".parse().unwrap(),
                    dst: "127.0.0.1".parse().unwrap(),
                    src_port: 10000 + i as u16,
                    dst_port: port,
                    payload: vec![1; 64],
                })
                .unwrap();
                nat.handle_ip(&packet).await.unwrap();
            }
            assert_eq!(nat.flow_count().await, count);
            (nat, packet, sink, rx)
        });
        c.bench_function(&format!("udp_nat_handle_ip/{count}"), |b| {
            b.to_async(&rt).iter(|| nat.handle_ip(black_box(&packet)))
        });
        assert_eq!(
            rt.block_on(nat.flow_count()),
            count,
            "fixture lost its live mappings"
        );
        rt.block_on(nat.shutdown_and_wait());
        sink.abort();
    }
}
criterion_group! { name = hot; config = Criterion::default().sample_size(20); targets = benches }
criterion_main!(hot);
