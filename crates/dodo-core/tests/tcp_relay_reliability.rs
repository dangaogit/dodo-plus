include!("support/tcp_relay_cases.rs");

async fn wrap_relay(relay: TcpRelay) -> TcpRelay {
    relay
}
async fn assert_remote_reset(remote: &mut TcpStream) {
    let mut byte = [0; 1];
    assert_eq!(
        timeout(Duration::from_secs(1), remote.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
}
