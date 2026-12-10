use dodo_core::sweep::{SessionSweeper, Sweep, SweepFuture};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
struct Target(AtomicUsize);
impl Sweep for Target {
    fn sweep(&self) -> SweepFuture<'_> {
        Box::pin(async {
            self.0.fetch_add(1, Ordering::Relaxed);
        })
    }
}

#[tokio::test(start_paused = true)]
async fn session_sweeper_visits_all_targets_and_releases_dropped_targets() {
    let sweeper = SessionSweeper::new();
    let a = Arc::new(Target(AtomicUsize::new(0)));
    let b = Arc::new(Target(AtomicUsize::new(0)));
    sweeper.register(&a);
    sweeper.register(&b);
    tokio::task::yield_now().await;
    tokio::time::advance(std::time::Duration::from_secs(8)).await;
    tokio::task::yield_now().await;
    assert_eq!(a.0.load(Ordering::Relaxed), 1);
    assert_eq!(b.0.load(Ordering::Relaxed), 1);
    let weak = Arc::downgrade(&b);
    drop(b);
    assert!(weak.upgrade().is_none());
    sweeper.sweep_now().await;
    assert_eq!(sweeper.target_count(), 1);
    assert_eq!(a.0.load(Ordering::Relaxed), 2);
    drop(sweeper);
    tokio::time::advance(std::time::Duration::from_secs(16)).await;
    assert_eq!(a.0.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn shared_sweeper_reaps_real_nat_tables() {
    let sweeper = SessionSweeper::new();
    let (tx, _rx) = tokio::sync::mpsc::channel(8);
    let sockets = Arc::new(tokio::sync::Semaphore::new(8));
    let dns = Arc::new(tokio::sync::Semaphore::new(8));
    let a = dodo_core::UdpNat::with_session_sweeper(
        tx.clone(),
        sockets.clone(),
        dns.clone(),
        &sweeper,
        None,
    );
    let b = dodo_core::UdpNat::with_session_sweeper(tx, sockets, dns, &sweeper, None);
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let packet = dodo_core::build_udp_v4(&dodo_core::UdpV4Packet {
        src: "10.8.0.2".parse().unwrap(),
        dst: "127.0.0.1".parse().unwrap(),
        src_port: 40000,
        dst_port: sink.local_addr().unwrap().port(),
        payload: vec![1],
    })
    .unwrap();
    a.handle_ip(&packet).await.unwrap();
    b.handle_ip(&packet).await.unwrap();
    assert_eq!(a.flow_count().await, 1);
    assert_eq!(b.flow_count().await, 1);
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(3600)).await;
    sweeper.sweep_now().await;
    assert_eq!(a.flow_count().await, 0);
    assert_eq!(b.flow_count().await, 0);
}
