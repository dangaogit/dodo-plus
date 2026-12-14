use dodo_client::tun_io::{TunBatch, TunDevice};
use std::os::fd::AsRawFd;

#[tokio::test]
async fn read_batch_drains_64_then_36_without_reordering() {
    let (fd, peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
    let size: libc::c_int = 256 * 1024;
    assert_eq!(
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&size as *const libc::c_int).cast(),
                std::mem::size_of_val(&size) as _,
            )
        },
        0
    );
    let tun = TunDevice::new(fd.into()).unwrap();
    peer.set_nonblocking(true).unwrap();
    for seq in 0..100u8 {
        peer.send(&[0, 0, 0, 2, 0x45, seq]).unwrap();
    }
    let mut batch = TunBatch::default();
    let first = tun.read_batch(&mut batch).await.unwrap();
    assert_eq!(first, 64);
    for i in 0..first {
        assert_eq!(batch.packet_mut(i), &[0x45, i as u8]);
    }
    let second = tun.read_batch(&mut batch).await.unwrap();
    assert_eq!(second, 36);
    for i in 0..second {
        assert_eq!(batch.packet_mut(i), &[0x45, 64 + i as u8]);
    }
    assert!(batch.readiness_waits() <= 3);
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(10),
            tun.read_batch(&mut batch)
        )
        .await
        .is_err()
    );
    peer.send(&[0, 0, 0, 2, 0x45, 101]).unwrap();
    assert_eq!(tun.read_batch(&mut batch).await.unwrap(), 1);
    assert_eq!(batch.packet_mut(0), &[0x45, 101]);
}
