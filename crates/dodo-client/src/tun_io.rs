//! Packet I/O for BSD utun and raw L3 TUN devices.
//!
//! Convention (wireguard-go / Apple utun): each read/write is prefixed with a
//! big-endian `u32` address family — `AF_INET` (2) or `AF_INET6` (30).

use std::io;
#[cfg(unix)]
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;
use tokio::sync::watch;

use thiserror::Error;
#[cfg(unix)]
use tokio::io::unix::AsyncFd;

/// Bytes prepended to every utun read/write.
pub const AF_HEADER_LEN: usize = 4;

/// BSD / Darwin `AF_INET`.
pub const AF_INET: u32 = 2;

/// BSD / Darwin `AF_INET6` (30, not Linux's 10).
pub const AF_INET6: u32 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TunFraming {
    /// macOS / iOS utun: 4-byte big-endian BSD AF_INET / AF_INET6 header.
    #[default]
    BsdAfHeader,
    /// Android VpnService / Linux IFF_TUN | IFF_NO_PI: 0-byte header, raw L3 IP packet.
    RawL3,
}

impl TunFraming {
    fn offset(self) -> usize {
        match self {
            Self::BsdAfHeader => AF_HEADER_LEN,
            Self::RawL3 => 0,
        }
    }

    fn validate(self, frame: &[u8]) -> io::Result<()> {
        match self {
            Self::BsdAfHeader => strip_af_header(frame).map(|_| ()),
            Self::RawL3 => af_family_for_l3(frame).map(|_| ()),
        }
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TunIoError {
    #[error("utun frame shorter than AF header")]
    TruncatedHeader,
    #[error("empty L3 packet")]
    EmptyPacket,
    #[error("unsupported IP version {0}")]
    UnsupportedVersion(u8),
}

/// Strip the 4-byte big-endian AF header; return the L3 IP packet.
pub fn strip_af_header(raw: &[u8]) -> Result<&[u8], TunIoError> {
    if raw.len() < AF_HEADER_LEN {
        return Err(TunIoError::TruncatedHeader);
    }
    Ok(&raw[AF_HEADER_LEN..])
}

/// Address family for an L3 packet (`AF_INET` / `AF_INET6`) from the IP version nibble.
pub fn af_family_for_l3(l3: &[u8]) -> Result<u32, TunIoError> {
    let version = l3.first().copied().ok_or(TunIoError::EmptyPacket)? >> 4;
    match version {
        4 => Ok(AF_INET),
        6 => Ok(AF_INET6),
        v => Err(TunIoError::UnsupportedVersion(v)),
    }
}

/// Prefix big-endian AF family header before `l3` for a utun write.
pub fn prefix_af_header(l3: &[u8]) -> Result<Vec<u8>, TunIoError> {
    let af = af_family_for_l3(l3)?;
    let mut out = Vec::with_capacity(AF_HEADER_LEN + l3.len());
    out.extend_from_slice(&af.to_be_bytes());
    out.extend_from_slice(l3);
    Ok(out)
}

#[cfg(unix)]
fn set_nonblocking(fd: &OwnedFd) -> io::Result<()> {
    let raw = fd.as_raw_fd();
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let r = unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Reusable storage for one maximum-size IP packet and its utun AF header.
pub struct TunReadBuf {
    raw: Box<[u8]>,
}

impl TunReadBuf {
    pub fn new() -> Self {
        Self {
            #[cfg(unix)]
            raw: vec![0; 65535 + AF_HEADER_LEN].into_boxed_slice(),
            // Raw L3 batches transfer ownership of the packet copied out of the ring.
            #[cfg(windows)]
            raw: Box::default(),
        }
    }
}

impl Default for TunReadBuf {
    fn default() -> Self {
        Self::new()
    }
}

pub const TUN_BATCH_PACKETS: usize = 64;

/// One bounded capture batch. Maximum-size storage preserves jumbo/mock input
/// and packets from a retained TUN whose MTU differs from the current session.
pub struct TunBatch {
    buffers: Vec<TunReadBuf>,
    offset: usize,
    lengths: [usize; TUN_BATCH_PACKETS],
    readiness_waits: u64,
}
impl Default for TunBatch {
    fn default() -> Self {
        Self {
            buffers: (0..TUN_BATCH_PACKETS).map(|_| TunReadBuf::new()).collect(),
            offset: 0,
            lengths: [0; TUN_BATCH_PACKETS],
            readiness_waits: 0,
        }
    }
}
impl TunBatch {
    pub fn packet_mut(&mut self, index: usize) -> &mut [u8] {
        &mut self.buffers[index].raw[self.offset..self.lengths[index]]
    }
    /// Cumulative readiness awaits, including stale readiness and cancelled calls.
    pub fn readiness_waits(&self) -> u64 {
        self.readiness_waits
    }
}

/// Async TUN I/O over a Unix descriptor or a Windows packet ring.
pub struct TunDevice {
    framing: TunFraming,
    source: Source,
}
enum Source {
    Fixed(TunFd),
    Platform(watch::Sender<Option<Arc<TunFd>>>),
}
pub(crate) struct TunFd {
    #[cfg(unix)]
    afd: AsyncFd<OwnedFd>,
    #[cfg(windows)]
    afd: WindowsTunHandle,
    // Field drop order guarantees the platform callback follows close(2), even
    // when a cancelled packet worker briefly outlives the reader.
    _release: Option<crate::control_server::TunRelease>,
}

impl TunFd {
    pub(crate) fn platform(
        fd: crate::control_server::PlatformTunFd,
        release: crate::control_server::TunRelease,
    ) -> io::Result<Self> {
        #[cfg(unix)]
        set_nonblocking(&fd)?;
        Ok(Self {
            #[cfg(windows)]
            afd: fd,
            #[cfg(unix)]
            afd: AsyncFd::new(fd)?,
            _release: Some(release),
        })
    }
}
impl TunDevice {
    pub(crate) fn platform() -> Self {
        Self {
            framing: TunFraming::RawL3,
            source: Source::Platform(watch::channel(None).0),
        }
    }
    // H3 allows exactly one DATAGRAM context per connection. Keep the stream
    // workers alive across route changes and park the reader while VPN is off.
    pub(crate) fn switch(&self, fd: Option<TunFd>) {
        let Source::Platform(tx) = &self.source else {
            unreachable!()
        };
        tx.send_replace(fd.map(Arc::new));
    }
    pub async fn read_batch(&self, batch: &mut TunBatch) -> io::Result<usize> {
        match &self.source {
            Source::Fixed(fd) => self.drain(&fd.afd, batch).await,
            Source::Platform(tx) => {
                let mut rx = tx.subscribe();
                loop {
                    let current = rx.borrow_and_update().clone();
                    if let Some(fd) = current {
                        tokio::select! {
                            biased;
                            _ = rx.changed() => continue,
                            result = self.drain(&fd.afd, batch) => return result,
                        }
                    } else {
                        let _ = rx.changed().await;
                    }
                }
            }
        }
    }
    /// Drain one readiness notification, stopping at EAGAIN or 64 packets.
    /// No await occurs after consuming a packet, so select cancellation cannot
    /// discard a partially collected batch.
    #[cfg(unix)]
    async fn drain(&self, afd: &AsyncFd<OwnedFd>, batch: &mut TunBatch) -> io::Result<usize> {
        loop {
            batch.readiness_waits += 1;
            let mut guard = afd.readable().await?;
            let mut count = 0;
            while count < TUN_BATCH_PACKETS {
                let raw = &mut batch.buffers[count].raw;
                match guard.try_io(|inner| {
                    let n = unsafe {
                        libc::read(inner.as_raw_fd(), raw.as_mut_ptr().cast(), raw.len())
                    };
                    if n < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                }) {
                    Ok(Ok(0)) => {
                        if unsafe { libc::fcntl(afd.get_ref().as_raw_fd(), libc::F_GETFD) } < 0 {
                            return Err(io::Error::last_os_error());
                        }
                        guard.clear_ready();
                        break;
                    }
                    Ok(Ok(n)) => {
                        self.framing.validate(&raw[..n])?;
                        batch.lengths[count] = n;
                        count += 1;
                    }
                    Ok(Err(e)) => return Err(e),
                    Err(_) => break,
                }
            }
            if count > 0 {
                batch.offset = self.framing.offset();
                return Ok(count);
            }
            tokio::task::yield_now().await;
        }
    }
    #[cfg(unix)]
    pub fn new(fd: OwnedFd) -> io::Result<Self> {
        Self::new_with_framing(fd, TunFraming::default())
    }

    #[cfg(unix)]
    pub fn new_with_framing(fd: OwnedFd, framing: TunFraming) -> io::Result<Self> {
        set_nonblocking(&fd)?;
        Ok(Self {
            framing,
            source: Source::Fixed(TunFd {
                afd: AsyncFd::new(fd)?,
                _release: None,
            }),
        })
    }

    pub fn framing(&self) -> TunFraming {
        self.framing
    }

    /// Read one frame directly into reusable storage and return its mutable L3 slice.
    #[cfg(unix)]
    pub async fn read_l3_into<'a>(&self, buf: &'a mut TunReadBuf) -> io::Result<&'a mut [u8]> {
        let Source::Fixed(fd) = &self.source else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        let afd = &fd.afd;
        let raw = &mut buf.raw;
        loop {
            let mut guard = afd.readable().await?;
            match guard.try_io(|inner| {
                let n =
                    unsafe { libc::read(inner.as_raw_fd(), raw.as_mut_ptr().cast(), raw.len()) };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(Ok(0)) => {
                    // utun is a kernel control socket, not a stream. A 0-byte read is
                    // not a reliable EOF — treating it as fatal closed the only client
                    // FD, destroyed the iface, and broke global routes / throughput.
                    let raw = afd.get_ref().as_raw_fd();
                    if unsafe { libc::fcntl(raw, libc::F_GETFD) } < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    // Drop readiness and wait for the next edge (avoid HUP busy-spin).
                    tokio::task::yield_now().await;
                    continue;
                }
                Ok(Ok(n)) => {
                    self.framing.validate(&raw[..n])?;
                    return Ok(&mut raw[self.framing.offset()..n]);
                }
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }

    /// Write one datagram without copying the L3 payload.
    pub async fn write_l3(&self, l3: &[u8]) -> io::Result<()> {
        match &self.source {
            Source::Fixed(fd) => self.write_fd(&fd.afd, l3).await,
            Source::Platform(tx) => {
                let mut rx = tx.subscribe();
                let Some(fd) = rx.borrow_and_update().clone() else {
                    return Ok(());
                };
                tokio::select! {
                    biased;
                    _ = rx.changed() => Ok(()),
                    result = self.write_fd(&fd.afd, l3) => result,
                }
            }
        }
    }

    /// Write a batch of L3 datagrams, amortizing readiness waits across all
    /// consecutive packets that succeed before `WouldBlock`. Preserves packet order.
    pub async fn write_l3_batch(&self, packets: &[Vec<u8>]) -> io::Result<()> {
        if packets.is_empty() {
            return Ok(());
        }
        #[cfg(unix)]
        {
            match &self.source {
                Source::Fixed(fd) => self.write_fd_batch(&fd.afd, packets).await,
                Source::Platform(tx) => {
                    let mut rx = tx.subscribe();
                    let Some(fd) = rx.borrow_and_update().clone() else {
                        return Ok(());
                    };
                    tokio::select! {
                        biased;
                        _ = rx.changed() => Ok(()),
                        result = self.write_fd_batch(&fd.afd, packets) => result,
                    }
                }
            }
        }
        #[cfg(windows)]
        {
            for pkt in packets {
                self.write_l3(pkt).await?;
            }
            Ok(())
        }
    }

    #[cfg(unix)]
    async fn write_fd_batch<P: AsRef<[u8]>>(
        &self,
        afd: &AsyncFd<OwnedFd>,
        packets: &[P],
    ) -> io::Result<()> {
        let mut idx = 0;
        let mut backoff_ms = 1;
        while idx < packets.len() {
            let mut guard = afd.writable().await?;
            while idx < packets.len() {
                let l3 = packets[idx].as_ref();
                let header = af_family_for_l3(l3)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?
                    .to_be_bytes();
                match guard.try_io(|inner| {
                    let n = if self.framing == TunFraming::RawL3 {
                        unsafe { libc::write(inner.as_raw_fd(), l3.as_ptr().cast(), l3.len()) }
                    } else {
                        let iov = [
                            libc::iovec {
                                iov_base: header.as_ptr().cast_mut().cast(),
                                iov_len: header.len(),
                            },
                            libc::iovec {
                                iov_base: l3.as_ptr().cast_mut().cast(),
                                iov_len: l3.len(),
                            },
                        ];
                        unsafe { libc::writev(inner.as_raw_fd(), iov.as_ptr(), 2) }
                    };
                    if n < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                }) {
                    Ok(Ok(n)) if n == self.framing.offset() + l3.len() => {
                        idx += 1;
                        backoff_ms = 1;
                    }
                    Ok(Ok(_)) => {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "short TUN datagram write",
                        ));
                    }
                    Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                    // A full Darwin datagram queue can report ENOBUFS while
                    // the fd is still writable. Retry this exact packet after
                    // yielding, without waiting for a new readiness edge.
                    Ok(Err(e)) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                        drop(guard);
                        tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
                        backoff_ms = (backoff_ms * 2).min(16);
                        break;
                    }
                    Ok(Err(e)) => return Err(e),
                    Err(_would_block) => break,
                }
            }
        }
        Ok(())
    }
    #[cfg(unix)]
    async fn write_fd(&self, afd: &AsyncFd<OwnedFd>, l3: &[u8]) -> io::Result<()> {
        self.write_fd_batch(afd, std::slice::from_ref(&l3)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn raw_l3_reads_and_writes_in_place() {
        let (fd, peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let tun = TunDevice::new_with_framing(fd.into(), TunFraming::RawL3).unwrap();
        assert_eq!(tun.framing(), TunFraming::RawL3);
        peer.set_nonblocking(true).unwrap();
        let mut buf = TunReadBuf::new();
        let start = buf.raw.as_ptr();
        for frame in [[0x45, 1, 2], [0x60, 3, 4]] {
            peer.send(&frame).unwrap();
            let packet = tun.read_l3_into(&mut buf).await.unwrap();
            assert_eq!(packet, frame);
            assert_eq!(packet.as_ptr(), start);
            packet[1] = 9;
            tun.write_l3(packet).await.unwrap();
            assert_eq!(buf.raw[1], 9);
            let mut raw = [0; 16];
            let n = peer.recv(&mut raw).unwrap();
            assert_eq!(&raw[..n], &[frame[0], 9, frame[2]]);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn raw_l3_rejects_bad_versions() {
        let (fd, peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let tun = TunDevice::new_with_framing(fd.into(), TunFraming::RawL3).unwrap();
        peer.send(&[0x50]).unwrap();
        peer.send(&[0x50]).unwrap();
        for err in [
            tun.read_l3_into(&mut TunReadBuf::new()).await.unwrap_err(),
            tun.read_batch(&mut TunBatch::default()).await.unwrap_err(),
            tun.write_l3(&[0x50]).await.unwrap_err(),
        ] {
            assert_eq!(
                err.get_ref().unwrap().downcast_ref::<TunIoError>(),
                Some(&TunIoError::UnsupportedVersion(5))
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn read_l3_into_strips_af_header_without_copy() {
        let (fd, peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let tun = TunDevice::new(fd.into()).unwrap();
        let mut buf = TunReadBuf::new();
        let expected = buf.raw[AF_HEADER_LEN..].as_ptr();
        peer.send(&[0, 0, 0, 2, 0x45, 1, 2, 3]).unwrap();
        let packet = tun.read_l3_into(&mut buf).await.unwrap();
        assert_eq!(packet, &[0x45, 1, 2, 3]);
        assert_eq!(packet.as_ptr(), expected);
        packet[1] = 9;
        assert_eq!(buf.raw[5], 9);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn batch_write_preserves_datagram_order_and_headers() {
        let (fd, peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let tun = TunDevice::new(fd.into()).unwrap();
        peer.set_nonblocking(true).unwrap();
        let peer = tokio::net::UnixDatagram::from_std(peer).unwrap();
        let packets: Vec<_> = (0..TUN_BATCH_PACKETS)
            .map(|i| vec![0x45, i as u8, 1, 2])
            .collect();
        let receive = async {
            for packet in &packets {
                let mut raw = [0; 64];
                let n = peer.recv(&mut raw).await?;
                assert_eq!(&raw[..n], prefix_af_header(packet).unwrap());
            }
            Ok::<_, io::Error>(())
        };
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            tokio::try_join!(tun.write_l3_batch(&packets), receive).unwrap();
        })
        .await
        .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn write_l3_writev_single_frame() {
        let (fd, peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let tun = TunDevice::new(fd.into()).unwrap();
        peer.set_nonblocking(true).unwrap();
        for (packet, af) in [
            (&[0x45, 1, 2, 3][..], AF_INET),
            (&[0x60, 4, 5, 6][..], AF_INET6),
        ] {
            tun.write_l3(packet).await.unwrap();
            let mut raw = [0; 128];
            let n = peer.recv(&mut raw).unwrap();
            assert_eq!(n, AF_HEADER_LEN + packet.len());
            assert_eq!(&raw[..4], &af.to_be_bytes());
            assert_eq!(&raw[4..n], packet);
            assert_eq!(
                peer.recv(&mut raw).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    }

    #[test]
    fn strip_af_inet_header() {
        let mut raw = vec![0x00, 0x00, 0x00, 0x02];
        raw.extend_from_slice(&[0x45, 0x00, 0x00, 0x14]);
        let l3 = strip_af_header(&raw).unwrap();
        assert_eq!(l3, &[0x45, 0x00, 0x00, 0x14]);
    }

    #[test]
    fn strip_af_inet6_header() {
        let mut raw = AF_INET6.to_be_bytes().to_vec();
        raw.push(0x60);
        let l3 = strip_af_header(&raw).unwrap();
        assert_eq!(l3, &[0x60]);
    }

    #[test]
    fn strip_rejects_short() {
        assert_eq!(
            strip_af_header(&[0x00, 0x00, 0x02]),
            Err(TunIoError::TruncatedHeader)
        );
    }

    #[test]
    fn prefix_ipv4_uses_af_inet_be() {
        let l3 = [
            0x45, 0x00, 0x00, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let framed = prefix_af_header(&l3).unwrap();
        assert_eq!(&framed[..4], &[0x00, 0x00, 0x00, 0x02]);
        assert_eq!(&framed[4..], &l3);
    }

    #[test]
    fn prefix_ipv6_uses_af_inet6_be() {
        let mut l3 = vec![0x60];
        l3.resize(40, 0);
        let framed = prefix_af_header(&l3).unwrap();
        assert_eq!(&framed[..4], AF_INET6.to_be_bytes());
        assert_eq!(&framed[4..], l3.as_slice());
    }

    #[test]
    fn prefix_rejects_empty_and_bad_version() {
        assert_eq!(prefix_af_header(&[]), Err(TunIoError::EmptyPacket));
        assert_eq!(
            prefix_af_header(&[0x50]),
            Err(TunIoError::UnsupportedVersion(5))
        );
    }

    #[test]
    fn roundtrip_prefix_strip() {
        let l3 = [0x45u8, 0x00, 0x00, 0x14];
        let framed = prefix_af_header(&l3).unwrap();
        assert_eq!(strip_af_header(&framed).unwrap(), &l3);
    }
}

#[cfg(windows)]
pub use windows::WindowsTunHandle;

#[cfg(windows)]
mod windows {
    use super::*;
    use crate::win::wintun_adapter::Ring;
    use std::collections::VecDeque;
    use tokio::sync::{Mutex, mpsc};

    type Packets = VecDeque<Vec<u8>>;
    struct Reader {
        rx: mpsc::Receiver<Packets>,
        pending: Packets,
    }
    enum Writer {
        Ring(Ring),
        Memory(mpsc::Sender<Packets>),
    }
    // Drop the receiver first to unblock a producer waiting on a full queue.
    #[derive(Clone)]
    pub struct WindowsTunHandle {
        reader: Arc<Mutex<Reader>>,
        writer: Arc<Writer>,
    }
    impl WindowsTunHandle {
        fn new(rx: mpsc::Receiver<Packets>, writer: Writer) -> Self {
            Self {
                reader: Arc::new(Mutex::new(Reader {
                    rx,
                    pending: Packets::new(),
                })),
                writer: Arc::new(writer),
            }
        }
        pub(crate) fn ring(rx: mpsc::Receiver<Packets>, ring: Ring) -> Self {
            Self::new(rx, Writer::Ring(ring))
        }
        pub fn channel_pair(capacity: usize) -> (Self, Self) {
            let (a, ar) = mpsc::channel(capacity);
            let (b, br) = mpsc::channel(capacity);
            (
                Self::new(ar, Writer::Memory(b)),
                Self::new(br, Writer::Memory(a)),
            )
        }
        async fn read(
            &self,
            buffers: &mut [TunReadBuf],
            lengths: &mut [usize],
        ) -> io::Result<usize> {
            let mut r = self.reader.lock().await;
            if r.pending.is_empty() {
                r.pending = r.rx.recv().await.ok_or(io::ErrorKind::BrokenPipe)?;
            }
            let mut n = 0;
            for (dst, len) in buffers.iter_mut().zip(lengths) {
                if r.pending.is_empty() {
                    let Ok(next) = r.rx.try_recv() else { break };
                    r.pending = next;
                }
                let Some(packet) = r.pending.pop_front() else {
                    break;
                };
                TunFraming::RawL3.validate(&packet)?;
                *len = packet.len();
                dst.raw = packet.into_boxed_slice();
                n += 1;
            }
            Ok(n)
        }
    }
    impl TunDevice {
        pub fn new(fd: WindowsTunHandle) -> io::Result<Self> {
            Self::new_with_framing(fd, TunFraming::RawL3)
        }
        pub fn new_with_framing(fd: WindowsTunHandle, framing: TunFraming) -> io::Result<Self> {
            if framing != TunFraming::RawL3 {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            Ok(Self {
                framing,
                source: Source::Fixed(TunFd {
                    afd: fd,
                    _release: None,
                }),
            })
        }
        pub(super) async fn drain(
            &self,
            fd: &WindowsTunHandle,
            batch: &mut TunBatch,
        ) -> io::Result<usize> {
            batch.readiness_waits += 1;
            batch.offset = self.framing.offset();
            fd.read(&mut batch.buffers, &mut batch.lengths).await
        }
        pub async fn read_l3_into<'a>(&self, buf: &'a mut TunReadBuf) -> io::Result<&'a mut [u8]> {
            let Source::Fixed(fd) = &self.source else {
                return Err(io::ErrorKind::Unsupported.into());
            };
            let mut len = [0];
            fd.afd.read(std::slice::from_mut(buf), &mut len).await?;
            Ok(&mut buf.raw[..len[0]])
        }
        pub(super) async fn write_fd(&self, fd: &WindowsTunHandle, l3: &[u8]) -> io::Result<()> {
            self.framing.validate(l3)?;
            if l3.len() > 65535 {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            match &*fd.writer {
                Writer::Memory(tx) => tx
                    .send(VecDeque::from([l3.to_vec()]))
                    .await
                    .map_err(|_| io::ErrorKind::BrokenPipe.into()),
                Writer::Ring(r) => r.send(l3),
            }
        }
    }
    #[tokio::test]
    async fn raw_channel_batches_preserve_order() {
        let (a, b) = WindowsTunHandle::channel_pair(65);
        let (a, b) = (TunDevice::new(a).unwrap(), TunDevice::new(b).unwrap());
        for i in 0..65 {
            a.write_l3(&[0x45, i]).await.unwrap();
        }
        let mut batch = TunBatch::default();
        assert_eq!(b.read_batch(&mut batch).await.unwrap(), 64);
        for i in 0..64 {
            assert_eq!(batch.packet_mut(i), [0x45, i as u8])
        }
        assert_eq!(b.read_batch(&mut batch).await.unwrap(), 1);
        assert_eq!(batch.packet_mut(0), [0x45, 64]);
        assert!(a.write_l3(&[0x50]).await.is_err());
        drop(a);
        assert_eq!(
            b.read_batch(&mut batch).await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }
}
