use dodo_core::tcp_relay::{DeferredRoute, TunnelOpener};
use dodo_core::{TCP_ACK, TcpEgress, TcpRelay};
use std::{net::SocketAddrV4, sync::Arc, time::Duration};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::timeout,
};

struct Target(SocketAddrV4);
impl TunnelOpener for Target {
    fn connect(&self, _: SocketAddrV4) -> dodo_core::tcp_relay::ConnectFuture<'_> {
        Box::pin(async move {
            let (r, w) = TcpStream::connect(self.0).await?.into_split();
            Ok(dodo_core::tcp_relay::EgressStream::new(
                Box::new(r),
                Box::new(w),
                None,
            ))
        })
    }
}
// Route classification is production code; only physical exits are mapped to
// isolated loopback sidecars, so tests cannot change or use host routing.
struct Route {
    real: crate::delivery::SniRoute,
    direct: SocketAddrV4,
    tunnel: SocketAddrV4,
}
impl DeferredRoute for Route {
    fn choose(&self, dst: SocketAddrV4, peek: &[u8]) -> std::io::Result<TcpEgress> {
        let target = match self.real.choose(dst, peek)? {
            TcpEgress::Bound { .. } => self.direct,
            TcpEgress::Tunnel(_) => self.tunnel,
            _ => panic!("unexpected deferred route"),
        };
        Ok(TcpEgress::Tunnel(Arc::new(Target(target))))
    }
}
fn delivery(outbound: &str, default: &str) -> crate::delivery::DeliveryHandle {
    let mut cfg = dodo_core::Config::example();
    cfg.mode = dodo_core::Mode::Rule;
    cfg.default_outbound = Some(default.into());
    cfg.rules = vec![dodo_core::rule::RuleSpec::Domain {
        domain: "example.com".into(),
        outbound: outbound.into(),
    }];
    let engine = dodo_core::RuleEngine::from_config(&cfg).unwrap();
    crate::delivery::DeliveryHandle::from_parts(cfg, engine, None)
}
#[tokio::test]
async fn pending_sni_selects_only_one_exit_and_forwards_the_complete_hello() {
    timeout(Duration::from_secs(5), async {
        for wanted in ["DIRECT", "TUNNEL"] {
            let direct = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let tunnel = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let std::net::SocketAddr::V4(direct_addr) = direct.local_addr().unwrap() else {
                unreachable!()
            };
            let std::net::SocketAddr::V4(tunnel_addr) = tunnel.local_addr().unwrap() else {
                unreachable!()
            };
            let handle = delivery(
                wanted,
                if wanted == "DIRECT" {
                    "TUNNEL"
                } else {
                    "DIRECT"
                },
            );
            let syn = crate::proxy_test_support::syn(43000);
            assert!(handle.should_peek_sni(&syn));
            let route = Route {
                real: crate::delivery::SniRoute {
                    protector: None,
                    delivery: handle,
                    tunnel: Default::default(),
                    ifindex: Some(1),
                },
                direct: direct_addr,
                tunnel: tunnel_addr,
            };
            let (tx, mut rx) = mpsc::channel(16);
            let relay = TcpRelay::with_egress(tx, TcpEgress::Deferred(Arc::new(route)));
            relay.try_handle(&syn).unwrap();
            let reply = dodo_core::parse_tcp_v4(&rx.recv().await.unwrap()).unwrap();
            let mut request = dodo_core::parse_tcp_v4(&syn).unwrap();
            request.seq += 1;
            request.ack = reply.seq.wrapping_add(1);
            request.flags = TCP_ACK;
            request.payload = crate::proxy_test_support::hello_example_com();
            relay
                .try_handle(&dodo_core::build_tcp_v4(&request).unwrap())
                .unwrap();
            let (selected, unused) = if wanted == "DIRECT" {
                (&direct, &tunnel)
            } else {
                (&tunnel, &direct)
            };
            let (mut target, _) = selected.accept().await.unwrap();
            let mut bytes = vec![0; request.payload.len()];
            target.read_exact(&mut bytes).await.unwrap();
            assert_eq!(bytes, request.payload);
            assert!(
                timeout(Duration::from_millis(20), unused.accept())
                    .await
                    .is_err()
            );
        }
    })
    .await
    .unwrap();
}
#[test]
fn server_first_ports_known_dns_and_reserved_targets_are_not_deferred() {
    let handle = delivery("DIRECT", "TUNNEL");
    let mut packet = dodo_core::parse_tcp_v4(&crate::proxy_test_support::syn(43000)).unwrap();
    packet.dst_port = 22;
    assert!(!handle.should_peek_sni(&dodo_core::build_tcp_v4(&packet).unwrap()));
    packet.dst_port = 443;
    handle.remember("example.com", &[packet.dst]);
    assert!(!handle.should_peek_sni(&dodo_core::build_tcp_v4(&packet).unwrap()));
    packet.dst = std::net::Ipv4Addr::LOCALHOST;
    assert!(!handle.should_peek_sni(&dodo_core::build_tcp_v4(&packet).unwrap()));
}
