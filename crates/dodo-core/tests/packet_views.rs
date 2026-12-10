//! Frozen pre-view parsers are an independent compatibility oracle.
use dodo_core::ipv4_tcp::{TcpV4Packet, view_tcp_v4};
use dodo_core::ipv4_udp::{PacketError, UdpV4Packet, view_udp_v4};
use std::net::Ipv4Addr;
const IPV4_MIN_HEADER: usize = 20;
const IPV4_MIN_IHL: usize = 5;
const TCP_MIN_HEADER: usize = 20;
const UDP_HEADER: usize = 8;
const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;
fn legacy_tcp(ip_packet: &[u8]) -> Result<TcpV4Packet, PacketError> {
    if ip_packet.len() < IPV4_MIN_HEADER + TCP_MIN_HEADER {
        return Err(PacketError::Truncated);
    }
    let version = ip_packet[0] >> 4;
    if version != 4 {
        return Err(PacketError::NotIpv4);
    }
    let ihl = (ip_packet[0] & 0x0f) as usize;
    if ihl < IPV4_MIN_IHL {
        return Err(PacketError::BadHeader);
    }
    let ip_hdr_len = ihl * 4;
    if ip_packet.len() < ip_hdr_len + TCP_MIN_HEADER {
        return Err(PacketError::Truncated);
    }
    let total_len = u16::from_be_bytes([ip_packet[2], ip_packet[3]]) as usize;
    if total_len < ip_hdr_len + TCP_MIN_HEADER || total_len > ip_packet.len() {
        return Err(PacketError::Truncated);
    }
    let protocol = ip_packet[9];
    if protocol == IP_PROTO_UDP {
        return Err(PacketError::NotTcp);
    }
    if protocol != IP_PROTO_TCP {
        return Err(PacketError::NotTcp);
    }

    let src = Ipv4Addr::new(ip_packet[12], ip_packet[13], ip_packet[14], ip_packet[15]);
    let dst = Ipv4Addr::new(ip_packet[16], ip_packet[17], ip_packet[18], ip_packet[19]);

    let tcp = &ip_packet[ip_hdr_len..total_len];
    let data_off = ((tcp[12] >> 4) as usize) * 4;
    if data_off < TCP_MIN_HEADER || data_off > tcp.len() {
        return Err(PacketError::BadHeader);
    }
    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
    let flags = tcp[13];
    let window = u16::from_be_bytes([tcp[14], tcp[15]]);
    let payload = tcp[data_off..].to_vec();

    Ok(TcpV4Packet {
        src,
        dst,
        src_port,
        dst_port,
        seq,
        ack,
        flags,
        window,
        payload,
    })
}

fn legacy_udp(ip_packet: &[u8]) -> Result<UdpV4Packet, PacketError> {
    if ip_packet.len() < IPV4_MIN_HEADER + UDP_HEADER {
        return Err(PacketError::Truncated);
    }
    let version = ip_packet[0] >> 4;
    if version != 4 {
        return Err(PacketError::NotIpv4);
    }
    let ihl = (ip_packet[0] & 0x0f) as usize;
    if ihl < IPV4_MIN_IHL {
        return Err(PacketError::BadHeader);
    }
    let ip_hdr_len = ihl * 4;
    if ip_packet.len() < ip_hdr_len + UDP_HEADER {
        return Err(PacketError::Truncated);
    }
    let total_len = u16::from_be_bytes([ip_packet[2], ip_packet[3]]) as usize;
    if total_len < ip_hdr_len + UDP_HEADER || total_len > ip_packet.len() {
        return Err(PacketError::Truncated);
    }
    let protocol = ip_packet[9];
    if protocol == IP_PROTO_TCP {
        return Err(PacketError::NotUdp);
    }
    if protocol != IP_PROTO_UDP {
        return Err(PacketError::NotUdp);
    }

    let src = Ipv4Addr::new(ip_packet[12], ip_packet[13], ip_packet[14], ip_packet[15]);
    let dst = Ipv4Addr::new(ip_packet[16], ip_packet[17], ip_packet[18], ip_packet[19]);

    let udp = &ip_packet[ip_hdr_len..total_len];
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if udp_len < UDP_HEADER || udp_len > udp.len() {
        return Err(PacketError::Truncated);
    }
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    let payload = udp[UDP_HEADER..udp_len].to_vec();

    Ok(UdpV4Packet {
        src,
        dst,
        src_port,
        dst_port,
        payload,
    })
}

fn check(bytes: &[u8]) {
    // P10 intentionally changes the frozen pre-P7 parser's fragment behavior.
    // Keep parity for nonfragments; fragmented input must never expose ports.
    if dodo_core::ipv4_frag::ipv4_frag(bytes).is_some() {
        assert_eq!(view_tcp_v4(bytes).unwrap_err(), PacketError::Fragment);
        assert_eq!(view_udp_v4(bytes).unwrap_err(), PacketError::Fragment);
        return;
    }
    assert_eq!(view_tcp_v4(bytes).map(|p| p.to_owned()), legacy_tcp(bytes));
    assert_eq!(view_udp_v4(bytes).map(|p| p.to_owned()), legacy_udp(bytes));
    if let Ok(p) = view_tcp_v4(bytes) {
        assert!(p.payload.as_ptr() >= bytes.as_ptr());
        assert!(p.payload.as_ptr_range().end <= bytes.as_ptr_range().end);
    }
    if let Ok(p) = view_udp_v4(bytes) {
        assert!(p.payload.as_ptr() >= bytes.as_ptr());
        assert!(p.payload.as_ptr_range().end <= bytes.as_ptr_range().end);
    }
}

#[test]
fn view_matches_legacy_parser_on_generated_corpus() {
    let mut seed = 0x20261110u64;
    for len in 0..512 {
        let mut bytes = vec![0; len];
        for _ in 0..32 {
            for byte in &mut bytes {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                *byte = seed as u8;
            }
            check(&bytes);
        }
    }
    let tcp = dodo_core::build_tcp_v4(&TcpV4Packet {
        src: Ipv4Addr::new(10, 8, 0, 2),
        dst: Ipv4Addr::new(8, 8, 8, 8),
        src_port: 1234,
        dst_port: 443,
        seq: 123456,
        ack: 654321,
        flags: 0x18,
        window: 12345,
        payload: vec![42; 1500],
    })
    .unwrap();
    let udp = dodo_core::build_udp_v4(&UdpV4Packet {
        src: Ipv4Addr::new(10, 8, 0, 2),
        dst: Ipv4Addr::new(8, 8, 8, 8),
        src_port: 1234,
        dst_port: 53,
        payload: vec![43; 1500],
    })
    .unwrap();
    for valid in [tcp, udp] {
        check(&valid);
        for len in 0..valid.len() {
            check(&valid[..len]);
        }
        for offset in 0..40 {
            for value in 0..=255 {
                let mut mutated = valid.clone();
                mutated[offset] = value;
                check(&mutated);
            }
        }
    }
}
