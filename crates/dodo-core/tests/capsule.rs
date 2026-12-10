use bytes::BytesMut;
use dodo_core::capsule::{decode_varint, encode_varint};

#[test]
fn ip_capsules_distinguish_datagrams_reliable_packets_and_unknown_extensions() {
    use dodo_core::capsule::{decode_ip, encode_ip};
    let mut wire = BytesMut::from(&[0, 3, 0, 0x45, 7][..]);
    let (datagram, packet) = decode_ip(&mut wire).unwrap().unwrap();
    assert!(datagram);
    assert_eq!(&packet[..], &[0x45, 7]);
    assert_eq!(&encode_ip(&packet, true).unwrap()[..], &[0, 3, 0, 0x45, 7]);
    wire.extend_from_slice(&[0x80, 2, 0xd0, 0xd0, 2, 0x45, 8]);
    let (datagram, packet) = decode_ip(&mut wire).unwrap().unwrap();
    assert!(!datagram);
    assert_eq!(&packet[..], &[0x45, 8]);
    wire.extend_from_slice(&[0, 2, 1, 9, 37, 1, 9]);
    assert!(decode_ip(&mut wire).unwrap().is_none());
    assert!(decode_ip(&mut wire).unwrap().is_none());
    assert!(wire.is_empty());
    wire.extend_from_slice(&[0, 0]);
    assert!(decode_ip(&mut wire).is_err());
}

#[test]
fn capsule_limits_reject_before_body_arrives_and_preserve_input() {
    use dodo_core::capsule::{CapsuleError, decode, encode};
    let mut invalid = BytesMut::from(&[0][..]);
    encode_varint(dodo_core::MAX_FRAME_BODY as u64 + 1, &mut invalid).unwrap();
    let before = invalid.clone();
    assert_eq!(decode(&mut invalid), Err(CapsuleError::Oversized));
    assert_eq!(invalid, before);
    assert_eq!(
        encode(0, &vec![0; dodo_core::MAX_FRAME_BODY + 1]),
        Err(CapsuleError::Oversized)
    );
    assert_eq!(
        encode_varint(1 << 62, &mut invalid),
        Err(CapsuleError::IntegerOverflow)
    );
    assert_eq!(invalid, before);
    for value in [
        0,
        63,
        64,
        16383,
        16384,
        (1 << 30) - 1,
        1 << 30,
        (1 << 62) - 1,
    ] {
        let mut wire = BytesMut::new();
        encode_varint(value, &mut wire).unwrap();
        assert_eq!(decode_varint(&wire).unwrap(), (value, wire.len()));
    }
    let body = vec![0xa5; dodo_core::MAX_FRAME_BODY];
    let wire = encode(0, &body).unwrap();
    assert_eq!(
        &decode(&mut BytesMut::from(&wire[..])).unwrap().body[..],
        body
    );
}

#[test]
fn capsule_stream_retains_partial_input_and_detaches_complete_bodies() {
    use dodo_core::capsule::{Capsule, CapsuleError, decode, encode};
    // DATAGRAM with context zero followed by an unknown capsule and private IP.
    let wire = [
        0, 3, 0, 0x45, 7, 0x40, 0x25, 1, 9, 0x80, 2, 0xd0, 0xd0, 2, 0x45, 8,
    ];
    let expected = [
        (0, &[0, 0x45, 7][..]),
        (37, &[9][..]),
        (0x2d0d0, &[0x45, 8][..]),
    ];
    for chunk in 1..=wire.len() {
        let mut buffer = BytesMut::new();
        let mut capsules = Vec::new();
        for part in wire.chunks(chunk) {
            buffer.extend_from_slice(part);
            loop {
                let before = buffer.clone();
                match decode(&mut buffer) {
                    Ok(capsule) => capsules.push(capsule),
                    Err(CapsuleError::Truncated) => {
                        assert_eq!(buffer, before);
                        break;
                    }
                    Err(e) => panic!("{e}"),
                }
            }
        }
        assert!(buffer.is_empty());
        assert_eq!(capsules.len(), 3);
        for (actual, (ty, body)) in capsules.iter().zip(expected) {
            assert_eq!(
                actual,
                &Capsule {
                    ty,
                    body: bytes::Bytes::copy_from_slice(body)
                }
            );
            let encoded = encode(ty, body).unwrap();
            assert_eq!(decode(&mut BytesMut::from(&encoded[..])).unwrap(), *actual);
        }
    }
    let mut buf = BytesMut::from(&wire[..5]);
    let pointer = buf.as_ptr();
    let capsule = decode(&mut buf).unwrap();
    assert_eq!(capsule.body.as_ptr(), pointer.wrapping_add(2));
    buf.extend_from_slice(b"later");
    assert_eq!(&capsule.body[..], &[0, 0x45, 7]);
}

#[test]
fn quic_varints_match_rfc9000_vectors_and_accept_nonminimal_encoding() {
    for (wire, value) in [
        (&[0x25][..], 37),
        (&[0x40, 0x25][..], 37),
        (&[0x7b, 0xbd][..], 15293),
        (&[0x9d, 0x7f, 0x3e, 0x7d][..], 494878333),
        (
            &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c][..],
            151288809941952652,
        ),
    ] {
        assert_eq!(decode_varint(wire).unwrap(), (value, wire.len()));
        for cut in 0..wire.len() {
            assert!(decode_varint(&wire[..cut]).is_err());
        }
        let mut encoded = BytesMut::new();
        encode_varint(value, &mut encoded).unwrap();
        assert_eq!(decode_varint(&encoded).unwrap().0, value);
        if wire != [0x40, 0x25] {
            assert_eq!(&encoded[..], wire);
        }
    }
}
