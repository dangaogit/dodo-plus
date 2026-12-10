//! Minimal IPv4 + UDP packet parse/build (L3, no Ethernet).

use std::net::Ipv4Addr;

use thiserror::Error;

/// Parsed or to-be-built IPv4/UDP datagram (payload only; headers rebuilt on encode).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpV4Packet {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: Vec<u8>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PacketError {
    #[error("fragmented IPv4 packet requires reassembly")]
    Fragment,
    #[error("packet truncated")]
    Truncated,
    #[error("not IPv4")]
    NotIpv4,
    #[error("not UDP")]
    NotUdp,
    #[error("not TCP")]
    NotTcp,
    #[error("not ICMP echo")]
    NotIcmp,
    #[error("UDP payload too large")]
    TooLarge,
    #[error("invalid IPv4 header length")]
    BadHeader,
}

const IP_PROTO_UDP: u8 = 17;
const IP_PROTO_TCP: u8 = 6;
const IPV4_MIN_IHL: usize = 5;
const IPV4_MIN_HEADER: usize = 20;
const UDP_HEADER: usize = 8;

/// Borrowed transport header and payload; no payload allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpView<'a> {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

impl UdpV4Packet {
    pub fn as_view(&self) -> UdpView<'_> {
        UdpView {
            src: self.src,
            dst: self.dst,
            src_port: self.src_port,
            dst_port: self.dst_port,
            payload: &self.payload,
        }
    }
}

impl UdpView<'_> {
    pub fn to_owned(self) -> UdpV4Packet {
        UdpV4Packet {
            src: self.src,
            dst: self.dst,
            src_port: self.src_port,
            dst_port: self.dst_port,
            payload: self.payload.to_vec(),
        }
    }
}

pub fn parse_udp_v4(ip_packet: &[u8]) -> Result<UdpV4Packet, PacketError> {
    view_udp_v4(ip_packet).map(UdpView::to_owned)
}

/// Parse an IPv4 packet carrying UDP. Rejects non-IPv4 and non-UDP.
pub fn view_udp_v4(ip_packet: &[u8]) -> Result<UdpView<'_>, PacketError> {
    if crate::ipv4_frag::ipv4_frag(ip_packet).is_some() {
        return Err(PacketError::Fragment);
    }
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
    let payload = &udp[UDP_HEADER..udp_len];

    Ok(UdpView {
        src,
        dst,
        src_port,
        dst_port,
        payload,
    })
}

/// Build a minimal IPv4/UDP packet (20-byte IP header, no options) with correct checksums.
pub fn build_udp_v4(p: &UdpV4Packet) -> Result<Vec<u8>, PacketError> {
    let udp_len = UDP_HEADER
        .checked_add(p.payload.len())
        .ok_or(PacketError::TooLarge)?;
    if udp_len > u16::MAX as usize {
        return Err(PacketError::TooLarge);
    }
    let total_len = IPV4_MIN_HEADER
        .checked_add(udp_len)
        .ok_or(PacketError::TooLarge)?;
    if total_len > u16::MAX as usize {
        return Err(PacketError::TooLarge);
    }

    let mut out = vec![0u8; total_len];

    // IPv4 header
    out[0] = 0x45; // version 4, IHL 5
    out[1] = 0x00; // DSCP/ECN
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    out[4..6].copy_from_slice(&0u16.to_be_bytes()); // identification
    out[6..8].copy_from_slice(&0u16.to_be_bytes()); // flags/fragment
    out[8] = 64; // TTL
    out[9] = IP_PROTO_UDP;
    // checksum at 10..12 filled below
    out[12..16].copy_from_slice(&p.src.octets());
    out[16..20].copy_from_slice(&p.dst.octets());
    let ip_sum = internet_checksum(&out[..IPV4_MIN_HEADER]);
    out[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    // UDP header + payload
    let udp_off = IPV4_MIN_HEADER;
    out[udp_off..udp_off + 2].copy_from_slice(&p.src_port.to_be_bytes());
    out[udp_off + 2..udp_off + 4].copy_from_slice(&p.dst_port.to_be_bytes());
    out[udp_off + 4..udp_off + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    // checksum 0 while computing
    out[udp_off + 8..].copy_from_slice(&p.payload);

    let udp_sum = udp_checksum_v4(p.src, p.dst, &out[udp_off..udp_off + udp_len]);
    out[udp_off + 6..udp_off + 8].copy_from_slice(&udp_sum.to_be_bytes());

    Ok(out)
}

/// RFC 1071 internet checksum (ones' complement). Field being computed should be zeroed.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in chunks.by_ref() {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&b) = chunks.remainder().first() {
        sum += (b as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_checksum_v4(src: Ipv4Addr, dst: Ipv4Addr, udp_segment: &[u8]) -> u16 {
    let mut csum = transport_checksum_v4(src, dst, IP_PROTO_UDP, udp_segment);
    // UDP: checksum value 0 means no checksum; transmitted 0 must become 0xffff.
    if csum == 0 {
        csum = 0xffff;
    }
    csum
}

/// IPv4 pseudo-header + transport segment checksum (ones' complement).
pub fn transport_checksum_v4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, segment: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let s = src.octets();
    let d = dst.octets();
    sum += u16::from_be_bytes([s[0], s[1]]) as u32;
    sum += u16::from_be_bytes([s[2], s[3]]) as u32;
    sum += u16::from_be_bytes([d[0], d[1]]) as u32;
    sum += u16::from_be_bytes([d[2], d[3]]) as u32;
    sum += proto as u32;
    sum += segment.len() as u32;

    let mut chunks = segment.chunks_exact(2);
    for chunk in chunks.by_ref() {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&b) = chunks.remainder().first() {
        sum += (b as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_packet() -> UdpV4Packet {
        UdpV4Packet {
            src: Ipv4Addr::new(10, 0, 0, 1),
            dst: Ipv4Addr::new(8, 8, 8, 8),
            src_port: 53_000,
            dst_port: 53,
            payload: b"ping".to_vec(),
        }
    }

    #[test]
    fn build_parse_roundtrip() {
        let p = sample_packet();
        let bytes = build_udp_v4(&p).expect("build");
        let parsed = parse_udp_v4(&bytes).expect("parse");
        assert_eq!(parsed, p);
    }

    #[test]
    fn build_sets_valid_ip_and_udp_checksums() {
        let p = sample_packet();
        let bytes = build_udp_v4(&p).expect("build");

        // IP header checksum over first 20 bytes must verify to 0xffff (ones' complement).
        assert_eq!(verify_internet_checksum(&bytes[..20]), 0xffff);

        let udp = &bytes[20..];
        assert_eq!(udp_checksum_v4(p.src, p.dst, udp), 0xffff);
    }

    #[test]
    fn parse_rejects_non_ipv4() {
        // IPv6-looking first nibble
        let mut bytes = build_udp_v4(&sample_packet()).unwrap();
        bytes[0] = 0x60;
        assert_eq!(parse_udp_v4(&bytes), Err(PacketError::NotIpv4));
    }

    #[test]
    fn parse_rejects_tcp() {
        let mut bytes = build_udp_v4(&sample_packet()).unwrap();
        bytes[9] = IP_PROTO_TCP;
        // recompute IP checksum so we fail on protocol, not header weirdness
        bytes[10] = 0;
        bytes[11] = 0;
        let sum = internet_checksum(&bytes[..20]);
        bytes[10..12].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(parse_udp_v4(&bytes), Err(PacketError::NotUdp));
    }

    #[test]
    fn parse_rejects_truncated() {
        assert_eq!(parse_udp_v4(&[0x45, 0x00]), Err(PacketError::Truncated));
    }

    /// Ones' complement sum; valid header yields 0xffff.
    fn verify_internet_checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut chunks = data.chunks_exact(2);
        for chunk in chunks.by_ref() {
            sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        if let Some(&b) = chunks.remainder().first() {
            sum += (b as u32) << 8;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum as u16
    }
}
