//! RFC 9297 Capsule framing with RFC 9000 variable-length integers.
//! The tunnel extension bounds every capsule body to `MAX_FRAME_BODY`.
use bytes::BytesMut;
use thiserror::Error;

pub const DATAGRAM: u64 = 0;
/// Private tunnel extension: a reliable IP packet, without a context prefix.
pub const IP_PACKET: u64 = 0x2d0d0;

#[derive(Debug, PartialEq, Eq)]
pub struct Capsule {
    pub ty: u64,
    pub body: bytes::Bytes,
}

/// Encode the tunnel's context-zero datagram or a reliable IP packet.
pub fn encode_ip(packet: &[u8], datagram: bool) -> Result<bytes::Bytes, CapsuleError> {
    let header = encode_ip_header(packet.len(), datagram)?;
    let mut body = BytesMut::with_capacity(header.len() + packet.len());
    body.extend_from_slice(&header);
    body.extend_from_slice(packet);
    Ok(body.freeze())
}

/// Header includes context zero for DATAGRAM, but never copies the IP body.
pub fn encode_ip_header(len: usize, datagram: bool) -> Result<bytes::Bytes, CapsuleError> {
    if len > crate::MAX_FRAME_BODY - usize::from(datagram) {
        return Err(CapsuleError::Oversized);
    }
    let mut out = BytesMut::with_capacity(17);
    encode_varint(if datagram { DATAGRAM } else { IP_PACKET }, &mut out)?;
    encode_varint((len + usize::from(datagram)) as u64, &mut out)?;
    if datagram {
        out.extend_from_slice(&[0]);
    }
    Ok(out.freeze())
}

/// Decode one capsule. Unknown types or contexts are consumed and ignored.
pub fn decode_ip(input: &mut BytesMut) -> Result<Option<(bool, bytes::Bytes)>, CapsuleError> {
    let capsule = decode(input)?;
    match capsule.ty {
        IP_PACKET => Ok(Some((false, capsule.body))),
        DATAGRAM => {
            let (context, len) =
                decode_varint(&capsule.body).map_err(|_| CapsuleError::MalformedContext)?;
            Ok((context == 0).then(|| (true, capsule.body.slice(len..))))
        }
        _ => Ok(None),
    }
}

/// Unknown types are returned intact so the caller can ignore them. All types
/// share the same bound; an oversized peer capsule terminates the tunnel.
/// Partial and invalid input is never consumed or used to reserve memory.
pub fn decode(input: &mut BytesMut) -> Result<Capsule, CapsuleError> {
    let (ty, type_len) = decode_varint(input)?;
    let (len, len_len) = decode_varint(&input[type_len..])?;
    if len > crate::MAX_FRAME_BODY as u64 {
        return Err(CapsuleError::Oversized);
    }
    let header = type_len + len_len;
    let total = header + len as usize;
    if input.len() < total {
        return Err(CapsuleError::Truncated);
    }
    let wire = input.split_to(total).freeze();
    Ok(Capsule {
        ty,
        body: wire.slice(header..),
    })
}

pub fn encode(ty: u64, body: &[u8]) -> Result<bytes::Bytes, CapsuleError> {
    if body.len() > crate::MAX_FRAME_BODY {
        return Err(CapsuleError::Oversized);
    }
    let mut out = BytesMut::with_capacity(body.len() + 16);
    encode_varint(ty, &mut out)?;
    encode_varint(body.len() as u64, &mut out)?;
    out.extend_from_slice(body);
    Ok(out.freeze())
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CapsuleError {
    #[error("DATAGRAM capsule has no complete context ID")]
    MalformedContext,
    #[error("incomplete capsule")]
    Truncated,
    #[error("integer exceeds QUIC's 62-bit range")]
    IntegerOverflow,
    #[error("capsule body exceeds tunnel limit")]
    Oversized,
}

/// Read an integer without modifying input; nonminimal encodings are valid.
pub fn decode_varint(input: &[u8]) -> Result<(u64, usize), CapsuleError> {
    let first = *input.first().ok_or(CapsuleError::Truncated)?;
    let len = 1usize << (first >> 6);
    if input.len() < len {
        return Err(CapsuleError::Truncated);
    }
    let mut value = u64::from(first & 0x3f);
    for byte in &input[1..len] {
        value = (value << 8) | u64::from(*byte);
    }
    Ok((value, len))
}

/// Append the shortest legal integer encoding. Errors leave output untouched.
pub fn encode_varint(value: u64, out: &mut BytesMut) -> Result<(), CapsuleError> {
    let (wire, len) = varint_bytes(value)?;
    out.extend_from_slice(&wire[8 - len..]);
    Ok(())
}

/// Stack representation; encoded bytes occupy the trailing `len` bytes.
pub fn varint_bytes(value: u64) -> Result<([u8; 8], usize), CapsuleError> {
    let (len, tag) = match value {
        0..=63 => (1, 0),
        64..=16383 => (2, 0x40),
        16384..=1073741823 => (4, 0x80),
        1073741824..=4611686018427387903 => (8, 0xc0),
        _ => return Err(CapsuleError::IntegerOverflow),
    };
    let mut wire = value.to_be_bytes();
    wire[8 - len] |= tag;
    Ok((wire, len))
}
