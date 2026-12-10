//! macOS utun packet I/O: 4-byte AF family header + L3 IP payload.
//!
//! Convention (wireguard-go / Apple utun): each read/write is prefixed with a
//! big-endian `u32` address family — `AF_INET` (2) or `AF_INET6` (30).

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

use thiserror::Error;
use tokio::io::unix::AsyncFd;

/// Bytes prepended to every utun read/write.
pub const AF_HEADER_LEN: usize = 4;

/// BSD / Darwin `AF_INET`.
pub const AF_INET: u32 = 2;

/// BSD / Darwin `AF_INET6` (30, not Linux's 10).
pub const AF_INET6: u32 = 30;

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
            raw: vec![0; 65535 + AF_HEADER_LEN].into_boxed_slice(),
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
    lengths: [usize; TUN_BATCH_PACKETS],
    readiness_waits: u64,
}
impl Default for TunBatch {
    fn default() -> Self {
        Self {
            buffers: (0..TUN_BATCH_PACKETS).map(|_| TunReadBuf::new()).collect(),
            lengths: [0; TUN_BATCH_PACKETS],
            readiness_waits: 0,
        }
    }
}
impl TunBatch {
    pub fn packet_mut(&mut self, index: usize) -> &mut [u8] {
        &mut self.buffers[index].raw[AF_HEADER_LEN..self.lengths[index]]
    }
    /// Cumulative readiness awaits, including stale readiness and cancelled calls.
    pub fn readiness_waits(&self) -> u64 {
        self.readiness_waits
    }
}

/// Async wrapper around a utun `OwnedFd` using [`AsyncFd`] + `read`/`write` syscalls.
pub struct TunDevice {
    afd: AsyncFd<OwnedFd>,
}

impl TunDevice {
    /// Drain one readiness notification, stopping at EAGAIN or 64 packets.
    /// No await occurs after consuming a packet, so select cancellation cannot
    /// discard a partially collected batch.
    pub async fn read_batch(&self, batch: &mut TunBatch) -> io::Result<usize> {
        loop {
            batch.readiness_waits += 1;
            let mut guard = self.afd.readable().await?;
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
                        if unsafe { libc::fcntl(self.afd.get_ref().as_raw_fd(), libc::F_GETFD) } < 0
                        {
                            return Err(io::Error::last_os_error());
                        }
                        guard.clear_ready();
                        break;
                    }
                    Ok(Ok(n)) if n < AF_HEADER_LEN => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            TunIoError::TruncatedHeader,
                        ));
                    }
                    Ok(Ok(n)) => {
                        batch.lengths[count] = n;
                        count += 1;
                    }
                    Ok(Err(e)) => return Err(e),
                    Err(_) => break,
                }
            }
            if count > 0 {
                return Ok(count);
            }
            tokio::task::yield_now().await;
        }
    }
    pub fn new(fd: OwnedFd) -> io::Result<Self> {
        set_nonblocking(&fd)?;
        Ok(Self {
            afd: AsyncFd::new(fd)?,
        })
    }

    /// Read one frame directly into reusable storage and return its mutable L3 slice.
    pub async fn read_l3_into<'a>(&self, buf: &'a mut TunReadBuf) -> io::Result<&'a mut [u8]> {
        let raw = &mut buf.raw;
        loop {
            let mut guard = self.afd.readable().await?;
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
                    let raw = self.afd.get_ref().as_raw_fd();
                    if unsafe { libc::fcntl(raw, libc::F_GETFD) } < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    // Drop readiness and wait for the next edge (avoid HUP busy-spin).
                    tokio::task::yield_now().await;
                    continue;
                }
                Ok(Ok(n)) => {
                    if n < AF_HEADER_LEN {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            TunIoError::TruncatedHeader,
                        ));
                    }
                    return Ok(&mut raw[AF_HEADER_LEN..n]);
                }
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }

    /// Write the AF header and L3 payload as one datagram, without copying either.
    pub async fn write_l3(&self, l3: &[u8]) -> io::Result<()> {
        let header = af_family_for_l3(l3)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?
            .to_be_bytes();
        loop {
            let mut guard = self.afd.writable().await?;
            match guard.try_io(|inner| {
                // Keep raw pointers inside the synchronous syscall closure so the
                // future remains Send. Both slices stay alive through writev.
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
                let n = unsafe { libc::writev(inner.as_raw_fd(), iov.as_ptr(), 2) };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(Ok(n)) if n == header.len() + l3.len() => return Ok(()),
                Ok(Ok(_)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "short utun datagram write",
                    ));
                }
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
