//! Rewrite IPv4 source address (SNAT) and fix IP / UDP / TCP checksums.
//! Used by the TUN pump so packets leave the tunnel with the virtual TUN address
//! (`10.8.0.2`) instead of the LAN address, so replies demux correctly on return.

use std::net::Ipv4Addr;

use crate::ipv4_udp::{PacketError, internet_checksum, transport_checksum_v4};

const IPV4_MIN_HEADER: usize = 20;
const IP_PROTO_ICMP: u8 = 1;
const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;

/// In-place SNAT: set IPv4 source to `new_src` and recompute checksums.
pub fn snat_ipv4_source(packet: &mut [u8], new_src: Ipv4Addr) -> Result<(), PacketError> {
    if packet.len() < IPV4_MIN_HEADER {
        return Err(PacketError::Truncated);
    }
    if packet[0] >> 4 != 4 {
        return Err(PacketError::NotIpv4);
    }
    let ihl = (packet[0] & 0x0f) as usize * 4;
    if ihl < IPV4_MIN_HEADER || packet.len() < ihl {
        return Err(PacketError::Truncated);
    }
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total_len < ihl || total_len > packet.len() {
        return Err(PacketError::Truncated);
    }

    let old_src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    if old_src == new_src {
        return Ok(());
    }
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let proto = packet[9];
    let frag = u16::from_be_bytes([packet[6], packet[7]]);

    packet[12..16].copy_from_slice(&new_src.octets());
    // Zero then recompute IP header checksum.
    packet[10] = 0;
    packet[11] = 0;
    let ip_sum = internet_checksum(&packet[..ihl]);
    packet[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    // Non-first fragments carry no transport header.
    if (frag & 0x1fff) != 0 {
        return Ok(());
    }

    // First fragment (MF == 1, offset == 0): incrementally update L4 checksum
    // over the 4-byte source IP change instead of summing a truncated payload.
    if (frag & 0x2000) != 0 {
        match proto {
            IP_PROTO_UDP => {
                if total_len < ihl + 8 {
                    return Err(PacketError::Truncated);
                }
                let old_csum = u16::from_be_bytes([packet[ihl + 6], packet[ihl + 7]]);
                if old_csum != 0 {
                    let mut csum = rfc1624_update_ipv4(old_csum, old_src, new_src);
                    if csum == 0 {
                        csum = 0xffff;
                    }
                    packet[ihl + 6..ihl + 8].copy_from_slice(&csum.to_be_bytes());
                }
            }
            IP_PROTO_TCP => {
                if total_len < ihl + 20 {
                    return Err(PacketError::Truncated);
                }
                let old_csum = u16::from_be_bytes([packet[ihl + 16], packet[ihl + 17]]);
                let mut csum = rfc1624_update_ipv4(old_csum, old_src, new_src);
                if csum == 0 {
                    csum = 0xffff;
                }
                packet[ihl + 16..ihl + 18].copy_from_slice(&csum.to_be_bytes());
            }
            _ => {}
        }
        return Ok(());
    }

    match proto {
        IP_PROTO_UDP => {
            if total_len < ihl + 8 {
                return Err(PacketError::Truncated);
            }
            // Zero UDP checksum, recompute.
            packet[ihl + 6] = 0;
            packet[ihl + 7] = 0;
            let mut csum =
                transport_checksum_v4(new_src, dst, IP_PROTO_UDP, &packet[ihl..total_len]);
            if csum == 0 {
                csum = 0xffff;
            }
            packet[ihl + 6..ihl + 8].copy_from_slice(&csum.to_be_bytes());
        }
        IP_PROTO_TCP => {
            if total_len < ihl + 20 {
                return Err(PacketError::Truncated);
            }
            packet[ihl + 16] = 0;
            packet[ihl + 17] = 0;
            let mut csum =
                transport_checksum_v4(new_src, dst, IP_PROTO_TCP, &packet[ihl..total_len]);
            if csum == 0 {
                csum = 0xffff;
            }
            packet[ihl + 16..ihl + 18].copy_from_slice(&csum.to_be_bytes());
        }
        IP_PROTO_ICMP => {
            // ICMP has no pseudo-header; checksum unchanged when only IP src changes.
        }
        _ => {}
    }
    Ok(())
}

fn rfc1624_update_ipv4(old_csum: u16, old_ip: Ipv4Addr, new_ip: Ipv4Addr) -> u16 {
    let old = old_ip.octets();
    let new = new_ip.octets();
    let mut sum = u32::from(!old_csum);
    sum += u32::from(!u16::from_be_bytes([old[0], old[1]]));
    sum += u32::from(!u16::from_be_bytes([old[2], old[3]]));
    sum += u32::from(u16::from_be_bytes([new[0], new[1]]));
    sum += u32::from(u16::from_be_bytes([new[2], new[3]]));
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipv4_udp::{UdpV4Packet, build_udp_v4, parse_udp_v4};

    #[test]
    fn snat_udp_updates_src_and_parses() {
        let pkt = build_udp_v4(&UdpV4Packet {
            src: "192.168.1.10".parse().unwrap(),
            dst: "1.1.1.1".parse().unwrap(),
            src_port: 53_000,
            dst_port: 53,
            payload: b"hi".to_vec(),
        })
        .unwrap();
        let mut buf = pkt;
        snat_ipv4_source(&mut buf, "10.8.0.2".parse().unwrap()).unwrap();
        let parsed = parse_udp_v4(&buf).unwrap();
        assert_eq!(parsed.src, "10.8.0.2".parse::<Ipv4Addr>().unwrap());
        assert_eq!(parsed.dst, "1.1.1.1".parse::<Ipv4Addr>().unwrap());
        assert_eq!(parsed.payload, b"hi");
    }

    #[test]
    fn snat_fragmented_udp_and_tcp_preserve_reassembled_checksums() {
        use crate::ipv4_frag::Reassembler;
        use crate::ipv4_tcp::{
            TCP_ACK, TcpV4Packet, build_tcp_v4, parse_tcp_v4, verify_tcp_v4_checksums,
        };
        use std::time::Instant;

        fn split_fragments(full: &[u8], split_at: usize, id: u16) -> (Vec<u8>, Vec<u8>) {
            let mut f0 = full[..20].to_vec();
            f0.extend_from_slice(&full[20..20 + split_at]);
            f0[2..4].copy_from_slice(&((20 + split_at) as u16).to_be_bytes());
            f0[4..6].copy_from_slice(&id.to_be_bytes());
            f0[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
            f0[10..12].fill(0);
            let s0 = internet_checksum(&f0[..20]);
            f0[10..12].copy_from_slice(&s0.to_be_bytes());

            let tail_len = full.len() - (20 + split_at);
            let mut f1 = full[..20].to_vec();
            f1.extend_from_slice(&full[20 + split_at..]);
            f1[2..4].copy_from_slice(&((20 + tail_len) as u16).to_be_bytes());
            f1[4..6].copy_from_slice(&id.to_be_bytes());
            f1[6..8].copy_from_slice(&((split_at as u16) / 8).to_be_bytes());
            f1[10..12].fill(0);
            let s1 = internet_checksum(&f1[..20]);
            f1[10..12].copy_from_slice(&s1.to_be_bytes());
            (f0, f1)
        }

        let new_src: Ipv4Addr = "10.8.0.2".parse().unwrap();

        // Fragmented UDP (split after 16 bytes so UDP header is intact in frag 0).
        let udp = build_udp_v4(&UdpV4Packet {
            src: "192.168.1.10".parse().unwrap(),
            dst: "8.8.8.8".parse().unwrap(),
            src_port: 40_001,
            dst_port: 53,
            payload: vec![0xab; 40],
        })
        .unwrap();
        let (mut uf0, mut uf1) = split_fragments(&udp, 16, 100);
        let uf1_payload_before = uf1[20..].to_vec();
        snat_ipv4_source(&mut uf0, new_src).unwrap();
        snat_ipv4_source(&mut uf1, new_src).unwrap();
        assert_eq!(uf1[20..], uf1_payload_before);
        let mut r = Reassembler::new();
        let now = Instant::now();
        assert!(r.push(&uf0, now).is_none());
        let u_joined = r.push(&uf1, now).unwrap();
        assert_eq!(
            transport_checksum_v4(
                new_src,
                "8.8.8.8".parse().unwrap(),
                IP_PROTO_UDP,
                &u_joined[20..],
            ),
            0
        );
        assert_eq!(parse_udp_v4(&u_joined).unwrap().src, new_src);

        // Fragmented TCP (split after 24 bytes so TCP header is intact in frag 0).
        let tcp = build_tcp_v4(&TcpV4Packet {
            src: "192.168.1.10".parse().unwrap(),
            dst: "1.1.1.1".parse().unwrap(),
            src_port: 40_002,
            dst_port: 443,
            seq: 1,
            ack: 2,
            flags: TCP_ACK,
            window: 65535,
            payload: vec![0xcd; 40],
        })
        .unwrap();
        let (mut tf0, mut tf1) = split_fragments(&tcp, 24, 101);
        let tf1_payload_before = tf1[20..].to_vec();
        snat_ipv4_source(&mut tf0, new_src).unwrap();
        snat_ipv4_source(&mut tf1, new_src).unwrap();
        assert_eq!(tf1[20..], tf1_payload_before);
        assert!(r.push(&tf0, now).is_none());
        let t_joined = r.push(&tf1, now).unwrap();
        assert!(verify_tcp_v4_checksums(&t_joined));
        assert_eq!(parse_tcp_v4(&t_joined).unwrap().src, new_src);

        // UDP checksum 0x0000 must stay 0x0000 on first fragment.
        let mut udp_zero_csum = uf0.clone();
        udp_zero_csum[12..16].copy_from_slice(&[192, 168, 1, 10]);
        udp_zero_csum[26] = 0;
        udp_zero_csum[27] = 0;
        snat_ipv4_source(&mut udp_zero_csum, new_src).unwrap();
        assert_eq!(&udp_zero_csum[26..28], &[0, 0]);
    }
}
