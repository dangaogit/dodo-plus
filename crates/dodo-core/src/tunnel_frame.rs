//! Length-prefixed tunnel frames over QUIC bi-stream.
//!
//! Wire: `{u32 be len}{u8 type}{body}` where `len` covers type + body.

use thiserror::Error;

pub const FRAME_TYPE_IP: u8 = 0x01;
pub const MAX_FRAME_BODY: usize = 64 * 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FrameError {
    #[error("frame body exceeds max ({MAX_FRAME_BODY} bytes)")]
    Oversized,
    #[error("buffer too short for frame")]
    Truncated,
}

/// Encode one frame: `[u32 be len][type][body]`, `len` = type + body.
pub fn encode(frame_type: u8, body: &[u8]) -> Result<Vec<u8>, FrameError> {
    let header = encode_header(frame_type, body.len())?;
    let mut out = Vec::with_capacity(header.len() + body.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(body);
    Ok(out)
}

pub fn encode_header(frame_type: u8, body_len: usize) -> Result<[u8; 5], FrameError> {
    if body_len > MAX_FRAME_BODY {
        return Err(FrameError::Oversized);
    }
    let mut out = [0; 5];
    out[..4].copy_from_slice(&((body_len + 1) as u32).to_be_bytes());
    out[4] = frame_type;
    Ok(out)
}

/// Decode one frame from `buf`. Returns `(type, body, bytes_consumed)`.
pub fn decode(buf: &[u8]) -> Result<(u8, &[u8], usize), FrameError> {
    if buf.len() < 4 {
        return Err(FrameError::Truncated);
    }
    let payload_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if payload_len == 0 {
        return Err(FrameError::Truncated);
    }
    let body_len = payload_len - 1;
    if body_len > MAX_FRAME_BODY {
        return Err(FrameError::Oversized);
    }
    let total = 4 + payload_len;
    if buf.len() < total {
        return Err(FrameError::Truncated);
    }
    let frame_type = buf[4];
    let body = &buf[5..total];
    Ok((frame_type, body, total))
}

/// Detach one complete frame without copying its body or moving leftovers.
/// On incomplete or invalid input the buffer is unchanged.
pub fn decode_owned(buf: &mut bytes::BytesMut) -> Result<(u8, bytes::Bytes), FrameError> {
    let (ty, _, consumed) = decode(buf)?;
    let frame = buf.split_to(consumed).freeze();
    Ok((ty, frame.slice(5..)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytesmut_decoder_handles_split_and_coalesced_frames() {
        let bodies = [vec![], vec![7; 8193], vec![9; MAX_FRAME_BODY], vec![2; 3]];
        let wire: Vec<u8> = bodies
            .iter()
            .flat_map(|body| encode(FRAME_TYPE_IP, body).unwrap())
            .collect();
        for chunk_size in [1, 7, 8192, wire.len()] {
            let mut buf = bytes::BytesMut::new();
            let mut decoded = Vec::new();
            for chunk in wire.chunks(chunk_size) {
                buf.extend_from_slice(chunk);
                loop {
                    let before = buf.clone();
                    match decode_owned(&mut buf) {
                        Ok((ty, body)) => {
                            assert_eq!(ty, FRAME_TYPE_IP);
                            decoded.push(body);
                        }
                        Err(FrameError::Truncated) => {
                            assert_eq!(buf, before);
                            break;
                        }
                        Err(e) => panic!("unexpected {e}"),
                    }
                }
            }
            assert!(buf.is_empty());
            assert_eq!(decoded, bodies);
        }
        let mut buf = bytes::BytesMut::from(encode(FRAME_TYPE_IP, b"first").unwrap().as_slice());
        let start = buf.as_ptr();
        let (_, body) = decode_owned(&mut buf).unwrap();
        assert_eq!(body.as_ptr(), start.wrapping_add(5), "payload was copied");
        buf.extend_from_slice(&encode(FRAME_TYPE_IP, b"second").unwrap());
        assert_eq!(
            &body[..],
            b"first",
            "later reads mutated an outstanding frame"
        );
        let oversized = (MAX_FRAME_BODY as u32 + 2).to_be_bytes();
        let mut bad = bytes::BytesMut::from(oversized.as_slice());
        assert_eq!(decode_owned(&mut bad), Err(FrameError::Oversized));
        assert_eq!(&bad[..], oversized);
    }

    #[test]
    fn roundtrip_ip_frame() {
        let body = b"\x45\x00hello";
        let encoded = encode(FRAME_TYPE_IP, body).expect("encode");
        let (ty, decoded_body, consumed) = decode(&encoded).expect("decode");
        assert_eq!(ty, FRAME_TYPE_IP);
        assert_eq!(decoded_body, body);
        assert_eq!(consumed, encoded.len());
    }

    #[test]
    fn encode_rejects_oversized_body() {
        let body = vec![0u8; MAX_FRAME_BODY + 1];
        assert_eq!(encode(FRAME_TYPE_IP, &body), Err(FrameError::Oversized));
    }

    #[test]
    fn decode_rejects_oversized_body() {
        let body_len = MAX_FRAME_BODY + 1;
        let payload_len = (1 + body_len) as u32;
        let mut buf = Vec::with_capacity(4 + 1 + body_len);
        buf.extend_from_slice(&payload_len.to_be_bytes());
        buf.push(FRAME_TYPE_IP);
        buf.extend(std::iter::repeat_n(0u8, body_len));
        assert_eq!(decode(&buf), Err(FrameError::Oversized));
    }
}
