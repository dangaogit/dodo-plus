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

    let old_src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    if old_src == new_src {
        return Ok(());
    }
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let proto = packet[9];

    packet[12..16].copy_from_slice(&new_src.octets());
    // Zero then recompute IP header checksum.
    packet[10] = 0;
    packet[11] = 0;
    let ip_sum = internet_checksum(&packet[..ihl]);
    packet[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    match proto {
        IP_PROTO_UDP => {
            if packet.len() < ihl + 8 {
                return Err(PacketError::Truncated);
            }
            // Zero UDP checksum, recompute.
            packet[ihl + 6] = 0;
            packet[ihl + 7] = 0;
            let mut csum = transport_checksum_v4(new_src, dst, IP_PROTO_UDP, &packet[ihl..]);
            if csum == 0 {
                csum = 0xffff;
            }
            packet[ihl + 6..ihl + 8].copy_from_slice(&csum.to_be_bytes());
        }
        IP_PROTO_TCP => {
            if packet.len() < ihl + 20 {
                return Err(PacketError::Truncated);
            }
            packet[ihl + 16] = 0;
            packet[ihl + 17] = 0;
            let mut csum = transport_checksum_v4(new_src, dst, IP_PROTO_TCP, &packet[ihl..]);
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
}
