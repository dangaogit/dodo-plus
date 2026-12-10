//! Minimal IPv4 ICMP Echo Request/Reply parse/build (L3, no Ethernet).

use std::net::Ipv4Addr;

use crate::ipv4_udp::{PacketError, internet_checksum};

const IP_PROTO_ICMP: u8 = 1;
const IPV4_MIN_HEADER: usize = 20;
const ICMP_HEADER: usize = 8; // type, code, checksum, id, seq

/// ICMPv4 destination unreachable / fragmentation needed, quoting the original
/// header and first eight payload bytes. Never answer errors or multicast.
pub fn frag_needed_v4(ip: &[u8], mtu: u16) -> Option<Vec<u8>> {
    if ip.len() < 20 || ip[0] >> 4 != 4 {
        return None;
    }
    let header = usize::from(ip[0] & 15) * 4;
    let len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if header < 20 || len < header || len > ip.len() || len <= usize::from(mtu) {
        return None;
    }
    let flags = u16::from_be_bytes([ip[6], ip[7]]);
    if flags & 0x4000 == 0 || flags & 0x3fff != 0 {
        return None;
    }
    let src = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
    let dst = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
    if src.is_unspecified()
        || src.is_multicast()
        || src.is_broadcast()
        || dst.is_multicast()
        || dst.is_broadcast()
    {
        return None;
    }
    if ip[9] == 1 && matches!(ip.get(header), Some(3 | 4 | 5 | 11 | 12)) {
        return None;
    }
    let quote = (header + 8).min(len);
    let mut out = vec![0; 28 + quote];
    out[0] = 0x45;
    let total = out.len() as u16;
    out[2..4].copy_from_slice(&total.to_be_bytes());
    out[8] = 64;
    out[9] = 1;
    out[12..16].copy_from_slice(&dst.octets());
    out[16..20].copy_from_slice(&src.octets());
    out[20] = 3;
    out[21] = 4;
    out[26..28].copy_from_slice(&mtu.to_be_bytes());
    out[28..].copy_from_slice(&ip[..quote]);
    let sum = internet_checksum(&out[20..]);
    out[22..24].copy_from_slice(&sum.to_be_bytes());
    let sum = internet_checksum(&out[..20]);
    out[10..12].copy_from_slice(&sum.to_be_bytes());
    Some(out)
}

pub const ICMP_ECHO_REPLY: u8 = 0;
pub const ICMP_ECHO_REQUEST: u8 = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcmpEchoV4Packet {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub icmp_type: u8,
    pub code: u8,
    pub identifier: u16,
    pub sequence: u16,
    pub payload: Vec<u8>,
}

/// Parse IPv4 packet carrying ICMP Echo Request or Reply.
pub fn parse_icmp_echo_v4(ip_packet: &[u8]) -> Result<IcmpEchoV4Packet, PacketError> {
    if crate::ipv4_frag::ipv4_frag(ip_packet).is_some() {
        return Err(PacketError::Fragment);
    }
    if ip_packet.len() < IPV4_MIN_HEADER + ICMP_HEADER {
        return Err(PacketError::Truncated);
    }
    let version = ip_packet[0] >> 4;
    if version != 4 {
        return Err(PacketError::NotIpv4);
    }
    let ihl = (ip_packet[0] & 0x0f) as usize;
    if ihl < 5 {
        return Err(PacketError::BadHeader);
    }
    let ip_hdr_len = ihl * 4;
    if ip_packet.len() < ip_hdr_len + ICMP_HEADER {
        return Err(PacketError::Truncated);
    }
    let total_len = u16::from_be_bytes([ip_packet[2], ip_packet[3]]) as usize;
    if total_len < ip_hdr_len + ICMP_HEADER || total_len > ip_packet.len() {
        return Err(PacketError::Truncated);
    }
    if ip_packet[9] != IP_PROTO_ICMP {
        return Err(PacketError::NotIcmp);
    }

    let icmp = &ip_packet[ip_hdr_len..total_len];
    let icmp_type = icmp[0];
    if icmp_type != ICMP_ECHO_REQUEST && icmp_type != ICMP_ECHO_REPLY {
        return Err(PacketError::NotIcmp);
    }
    if internet_checksum(icmp) != 0 {
        return Err(PacketError::BadHeader);
    }
    let code = icmp[1];
    let identifier = u16::from_be_bytes([icmp[4], icmp[5]]);
    let sequence = u16::from_be_bytes([icmp[6], icmp[7]]);
    let payload = icmp[ICMP_HEADER..].to_vec();

    Ok(IcmpEchoV4Packet {
        src: Ipv4Addr::new(ip_packet[12], ip_packet[13], ip_packet[14], ip_packet[15]),
        dst: Ipv4Addr::new(ip_packet[16], ip_packet[17], ip_packet[18], ip_packet[19]),
        icmp_type,
        code,
        identifier,
        sequence,
        payload,
    })
}

/// Build IPv4 + ICMP Echo Request/Reply with correct checksums.
pub fn build_icmp_echo_v4(p: &IcmpEchoV4Packet) -> Result<Vec<u8>, PacketError> {
    let icmp_len = ICMP_HEADER
        .checked_add(p.payload.len())
        .ok_or(PacketError::TooLarge)?;
    let total_len = IPV4_MIN_HEADER
        .checked_add(icmp_len)
        .ok_or(PacketError::TooLarge)?;
    if total_len > u16::MAX as usize {
        return Err(PacketError::TooLarge);
    }

    let mut out = vec![0u8; total_len];
    out[0] = 0x45;
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    out[8] = 64;
    out[9] = IP_PROTO_ICMP;
    out[12..16].copy_from_slice(&p.src.octets());
    out[16..20].copy_from_slice(&p.dst.octets());
    let ip_sum = internet_checksum(&out[..IPV4_MIN_HEADER]);
    out[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    let off = IPV4_MIN_HEADER;
    out[off] = p.icmp_type;
    out[off + 1] = p.code;
    // checksum zeroed
    out[off + 4..off + 6].copy_from_slice(&p.identifier.to_be_bytes());
    out[off + 6..off + 8].copy_from_slice(&p.sequence.to_be_bytes());
    out[off + ICMP_HEADER..].copy_from_slice(&p.payload);
    let csum = internet_checksum(&out[off..]);
    out[off + 2..off + 4].copy_from_slice(&csum.to_be_bytes());

    Ok(out)
}

/// If `ip_packet` is an Echo Request, build a userspace Echo Reply (swap endpoints).
pub fn echo_reply_v4(ip_packet: &[u8]) -> Result<Option<Vec<u8>>, PacketError> {
    let req = match parse_icmp_echo_v4(ip_packet) {
        Ok(p) => p,
        Err(PacketError::NotIcmp) | Err(PacketError::NotUdp) | Err(PacketError::NotTcp) => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    if req.icmp_type != ICMP_ECHO_REQUEST {
        return Ok(None);
    }
    let reply = IcmpEchoV4Packet {
        src: req.dst,
        dst: req.src,
        icmp_type: ICMP_ECHO_REPLY,
        code: 0,
        identifier: req.identifier,
        sequence: req.sequence,
        payload: req.payload,
    };
    Ok(Some(build_icmp_echo_v4(&reply)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_request_reply_roundtrip() {
        let req = IcmpEchoV4Packet {
            src: Ipv4Addr::new(10, 0, 0, 2),
            dst: Ipv4Addr::new(1, 2, 3, 4),
            icmp_type: ICMP_ECHO_REQUEST,
            code: 0,
            identifier: 0x1234,
            sequence: 7,
            payload: b"ping-icmp".to_vec(),
        };
        let bytes = build_icmp_echo_v4(&req).unwrap();
        let parsed = parse_icmp_echo_v4(&bytes).unwrap();
        assert_eq!(parsed, req);

        let reply_ip = echo_reply_v4(&bytes).unwrap().expect("reply");
        let reply = parse_icmp_echo_v4(&reply_ip).unwrap();
        assert_eq!(reply.icmp_type, ICMP_ECHO_REPLY);
        assert_eq!(reply.src, req.dst);
        assert_eq!(reply.dst, req.src);
        assert_eq!(reply.identifier, req.identifier);
        assert_eq!(reply.sequence, req.sequence);
        assert_eq!(reply.payload, req.payload);
    }

    #[test]
    fn non_icmp_returns_none() {
        let mut fake = vec![0u8; 28];
        fake[0] = 0x45;
        fake[2..4].copy_from_slice(&28u16.to_be_bytes());
        fake[8] = 64;
        fake[9] = 17; // UDP
        assert!(echo_reply_v4(&fake).unwrap().is_none());
    }

    #[test]
    fn rejects_fragmented_and_bad_checksum_icmp() {
        let req = IcmpEchoV4Packet {
            src: Ipv4Addr::new(10, 0, 0, 2),
            dst: Ipv4Addr::new(1, 2, 3, 4),
            icmp_type: ICMP_ECHO_REQUEST,
            code: 0,
            identifier: 1,
            sequence: 1,
            payload: b"ping".to_vec(),
        };
        let mut bad_sum = build_icmp_echo_v4(&req).unwrap();
        bad_sum[22] ^= 0xff;
        assert_eq!(parse_icmp_echo_v4(&bad_sum), Err(PacketError::BadHeader));

        let mut frag = build_icmp_echo_v4(&req).unwrap();
        frag[6] = 0x20; // MF=1
        assert_eq!(parse_icmp_echo_v4(&frag), Err(PacketError::Fragment));
    }
}
