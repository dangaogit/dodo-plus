//! Tunnel bi-stream helpers: length-prefixed IP frames over QUIC.
//!
//! For `tun_name == "mock0"` (or no TUN), the TUN pump is skipped — datapath is
//! proven via control `debug_inject` instead of OS packet I/O.

use anyhow::{Context, Result};
use dodo_core::tunnel_frame::{FRAME_TYPE_IP, FrameError, decode_owned};
use dodo_transport::{Connection, RecvStream, SendStream};

/// Live tunnel bi-stream plus leftover recv bytes for frame reassembly.
pub struct TunnelStreams {
    pub send: SendStream,
    pub recv: RecvStream,
    pub recv_buf: bytes::BytesMut,
    pub capsules: bool,
}

/// Open the post-PING tunnel bi-stream.
pub async fn open_tunnel(conn: &Connection) -> Result<TunnelStreams> {
    open_tunnel_framed(conn, false).await
}

pub async fn open_tunnel_framed(conn: &Connection, capsules: bool) -> Result<TunnelStreams> {
    let kind = if capsules {
        dodo_transport::StreamKind::IpCapsule
    } else {
        dodo_transport::StreamKind::Ip
    };
    let (send, recv) = conn.open_stream(kind).await.context("open_bi tunnel")?;
    Ok(TunnelStreams {
        send,
        recv,
        recv_buf: bytes::BytesMut::new(),
        capsules,
    })
}

/// Encode `body` as `FRAME_TYPE_IP` and write one frame to the tunnel send side.
pub async fn send_ip_frame(send: &mut SendStream, body: &[u8]) -> Result<()> {
    send_ip_frame_framed(send, body, false, false).await
}

pub async fn send_ip_frame_framed(
    send: &mut SendStream,
    body: &[u8],
    capsules: bool,
    udp_capsules: bool,
) -> Result<()> {
    send_ip_bytes_framed(
        send,
        bytes::Bytes::copy_from_slice(body),
        capsules,
        udp_capsules,
    )
    .await
}

pub async fn send_ip_bytes_framed(
    send: &mut SendStream,
    body: bytes::Bytes,
    capsules: bool,
    udp_capsules: bool,
) -> Result<()> {
    let datagram = udp_capsules && dodo_core::view_udp_v4(&body).is_ok_and(|p| p.dst_port != 53);
    send.write_ip_packet(body, capsules, datagram)
        .await
        .context("tunnel write")?;
    Ok(())
}

/// Read until one complete frame is available; returns `(type, body)`.
pub async fn read_one_frame(
    recv: &mut RecvStream,
    buf: &mut bytes::BytesMut,
) -> Result<(u8, bytes::Bytes)> {
    read_one_frame_framed(recv, buf, false).await
}

pub async fn read_one_frame_framed(
    recv: &mut RecvStream,
    buf: &mut bytes::BytesMut,
    capsules: bool,
) -> Result<(u8, bytes::Bytes)> {
    let mut chunk = [0u8; 8 * 1024];
    loop {
        if capsules {
            match dodo_core::capsule::decode_ip(buf) {
                Ok(Some((_, body))) => return Ok((FRAME_TYPE_IP, body)),
                Ok(None) => continue,
                Err(dodo_core::capsule::CapsuleError::Truncated) => {}
                Err(e) => return Err(e.into()),
            }
        } else {
            match decode_owned(buf) {
                Ok((ty, body)) => {
                    return Ok((ty, body));
                }
                Err(FrameError::Truncated) => {}
                Err(e) => return Err(e).context("tunnel frame"),
            }
        }
        match recv.read(&mut chunk).await.context("tunnel read")? {
            Some(n) => {
                anyhow::ensure!(
                    buf.len() + n <= dodo_core::MAX_FRAME_BODY + 16 + chunk.len(),
                    "tunnel decoder buffer budget exhausted"
                );
                buf.extend_from_slice(&chunk[..n]);
            }
            None => anyhow::bail!("tunnel EOF before complete frame"),
        }
    }
}

/// Send one IP frame and return the reply body (echo or UDP egress; may differ).
pub async fn inject_and_reply(streams: &mut TunnelStreams, body: &[u8]) -> Result<Vec<u8>> {
    send_ip_frame_framed(&mut streams.send, body, streams.capsules, false).await?;
    let (ty, reply) =
        read_one_frame_framed(&mut streams.recv, &mut streams.recv_buf, streams.capsules).await?;
    anyhow::ensure!(ty == FRAME_TYPE_IP, "unexpected frame type {ty:#x}");
    Ok(reply.to_vec())
}

/// Send one IP frame and verify the echoed body matches (echo datapath helper).
#[allow(dead_code)] // retained for echo-mode / local debugging
pub async fn inject_and_echo(streams: &mut TunnelStreams, body: &[u8]) -> Result<()> {
    let echoed = inject_and_reply(streams, body).await?;
    anyhow::ensure!(echoed.as_slice() == body, "echo body mismatch");
    Ok(())
}

/// Decode a hex string (`"4500ab"`) to bytes. Whitespace is trimmed; length must be even.
pub fn decode_hex(s: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    anyhow::ensure!(s.len() % 2 == 0, "hex length must be even");
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_digit(bytes[i])?;
        let lo = hex_digit(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Encode bytes as lowercase hex (`"4500ab"`).
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn hex_digit(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => anyhow::bail!("invalid hex digit '{}'", b as char),
    }
}

/// Skip OS TUN read/write pump for mock helper devices (and when no TUN).
///
/// Mock datapath uses [`inject_and_reply`] via `debug_inject`. Real utun uses
/// [`crate::tun_pump`].
pub fn should_skip_tun_pump(tun_name: Option<&str>) -> bool {
    match tun_name {
        Some("mock0") | None => true,
        Some(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_hex_ok() {
        assert_eq!(
            decode_hex("4500dead").unwrap(),
            vec![0x45, 0x00, 0xde, 0xad]
        );
    }

    #[test]
    fn encode_hex_roundtrip() {
        let bytes = vec![0x45, 0x00, 0xde, 0xad];
        assert_eq!(decode_hex(&encode_hex(&bytes)).unwrap(), bytes);
    }

    #[test]
    fn skip_mock0() {
        assert!(should_skip_tun_pump(Some("mock0")));
        assert!(should_skip_tun_pump(None));
        assert!(!should_skip_tun_pump(Some("utun5")));
    }
}
