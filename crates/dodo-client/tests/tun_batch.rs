#![cfg(unix)]
use dodo_client::tun_io::{TunBatch, TunDevice, TunFraming};
use std::os::fd::AsRawFd;

#[tokio::test]
async fn read_batch_drains_64_then_36_without_reordering() {
    check_batch(TunFraming::BsdAfHeader).await;
}

#[tokio::test]
async fn raw_l3_batch_drains_64_then_36_in_place() {
    check_batch(TunFraming::RawL3).await;
}

async fn check_batch(framing: TunFraming) {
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
    let tun = match framing {
        TunFraming::BsdAfHeader => TunDevice::new(fd.into()),
        TunFraming::RawL3 => TunDevice::new_with_framing(fd.into(), framing),
    }
    .unwrap();
    assert_eq!(tun.framing(), framing);
    let send = |seq| {
        let frame = [0, 0, 0, 2, 0x45, seq];
        let offset = if framing == TunFraming::RawL3 { 4 } else { 0 };
        peer.send(&frame[offset..]).unwrap();
    };
    peer.set_nonblocking(true).unwrap();
    for seq in 0..100u8 {
        send(seq);
    }
    let mut batch = TunBatch::default();
    let first = tun.read_batch(&mut batch).await.unwrap();
    assert_eq!(first, 64);
    for i in 0..first {
        assert_eq!(batch.packet_mut(i), &[0x45, i as u8]);
    }
    let start = batch.packet_mut(0).as_ptr();
    batch.packet_mut(0)[1] = 255;
    assert_eq!(batch.packet_mut(0), &[0x45, 255]);
    let second = tun.read_batch(&mut batch).await.unwrap();
    assert_eq!(second, 36);
    assert_eq!(batch.packet_mut(0).as_ptr(), start);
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
    send(101);
    assert_eq!(tun.read_batch(&mut batch).await.unwrap(), 1);
    assert_eq!(batch.packet_mut(0), &[0x45, 101]);
}
