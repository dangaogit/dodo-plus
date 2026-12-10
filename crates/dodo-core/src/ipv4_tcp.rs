//! Minimal IPv4 + TCP packet parse/build (L3, no Ethernet).
//! SYN/SYN-ACK may carry MSS + window-scale (RFC 7323).

use std::net::Ipv4Addr;

use crate::ipv4_udp::{PacketError, internet_checksum, transport_checksum_v4};

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;

const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;
const IPV4_MIN_IHL: usize = 5;
const IPV4_MIN_HEADER: usize = 20;
const TCP_MIN_HEADER: usize = 20;

/// Payload MSS when utun MTU is 1380 (1380 − 20 − 20).
pub const DEFAULT_MSS: u16 = 1340;
/// Window scale advertised on SYN/SYN-ACK (65535 << 8 ≈ 16 MiB).
pub const DEFAULT_WSCALE: u8 = 8;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TcpOptions {
    pub mss: Option<u16>,
    pub wscale: Option<u8>,
}

/// Effective receive window after RFC 7323 scaling.
pub fn scaled_window(window: u16, wscale: Option<u8>) -> u32 {
    let shift = wscale.unwrap_or(0).min(14);
    (window as u32) << shift
}

/// `DODO_TCP_WSCALE` (0 disables). Default [`DEFAULT_WSCALE`].
pub fn offer_wscale() -> Option<u8> {
    match std::env::var("DODO_TCP_WSCALE") {
        Ok(s) if s == "0" => None,
        Ok(s) => s.parse().ok().filter(|&n| n > 0 && n <= 14),
        Err(_) => Some(DEFAULT_WSCALE),
    }
}

/// `DODO_TCP_MSS` or tun MTU − 40.
pub fn offer_mss() -> u16 {
    std::env::var("DODO_TCP_MSS")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&n| n >= 536)
        .unwrap_or_else(crate::tun_mtu::tcp_mss)
}

pub fn syn_offer_options() -> TcpOptions {
    TcpOptions {
        mss: Some(offer_mss()),
        wscale: offer_wscale(),
    }
}

/// Parsed or to-be-built IPv4/TCP segment (payload only; headers rebuilt on encode).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpV4Packet {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    /// OR of [`TCP_SYN`] / [`TCP_ACK`] / [`TCP_PSH`] / [`TCP_FIN`] / [`TCP_RST`].
    pub flags: u8,
    pub window: u16,
    pub payload: Vec<u8>,
}

/// Borrowed transport header and payload; no payload allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpView<'a> {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    /// OR of [`TCP_SYN`] / [`TCP_ACK`] / [`TCP_PSH`] / [`TCP_FIN`] / [`TCP_RST`].
    pub flags: u8,
    pub window: u16,
    pub payload: &'a [u8],
}

impl TcpView<'_> {
    pub fn to_owned(self) -> TcpV4Packet {
        TcpV4Packet {
            src: self.src,
            dst: self.dst,
            src_port: self.src_port,
            dst_port: self.dst_port,
            seq: self.seq,
            ack: self.ack,
            flags: self.flags,
            window: self.window,
            payload: self.payload.to_vec(),
        }
    }
}

pub fn parse_tcp_v4(ip_packet: &[u8]) -> Result<TcpV4Packet, PacketError> {
    view_tcp_v4(ip_packet).map(TcpView::to_owned)
}

fn slice_tcp_v4(ip_packet: &[u8]) -> Result<(Ipv4Addr, Ipv4Addr, &[u8], usize), PacketError> {
    if crate::ipv4_frag::ipv4_frag(ip_packet).is_some() {
        return Err(PacketError::Fragment);
    }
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
    Ok((src, dst, tcp, data_off))
}

/// Parse an IPv4 packet carrying TCP. Rejects non-IPv4 and non-TCP.
pub fn view_tcp_v4(ip_packet: &[u8]) -> Result<TcpView<'_>, PacketError> {
    let (src, dst, tcp, data_off) = slice_tcp_v4(ip_packet)?;
    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
    let flags = tcp[13];
    let window = u16::from_be_bytes([tcp[14], tcp[15]]);
    let payload = &tcp[data_off..];

    Ok(TcpView {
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

/// Verify IPv4 header checksum and TCP transport checksum over `&ip_packet[..total_len]`.
pub fn verify_tcp_v4_checksums(ip_packet: &[u8]) -> bool {
    if ip_packet.len() < IPV4_MIN_HEADER + TCP_MIN_HEADER || ip_packet[0] >> 4 != 4 {
        return false;
    }
    let ihl = (ip_packet[0] & 0x0f) as usize;
    if ihl < IPV4_MIN_IHL {
        return false;
    }
    let ip_hdr_len = ihl * 4;
    if ip_packet.len() < ip_hdr_len + TCP_MIN_HEADER {
        return false;
    }
    let total_len = u16::from_be_bytes([ip_packet[2], ip_packet[3]]) as usize;
    if total_len < ip_hdr_len + TCP_MIN_HEADER || total_len > ip_packet.len() {
        return false;
    }
    if ip_packet[9] != IP_PROTO_TCP {
        return false;
    }
    if internet_checksum(&ip_packet[..ip_hdr_len]) != 0 {
        return false;
    }
    let src = Ipv4Addr::new(ip_packet[12], ip_packet[13], ip_packet[14], ip_packet[15]);
    let dst = Ipv4Addr::new(ip_packet[16], ip_packet[17], ip_packet[18], ip_packet[19]);
    transport_checksum_v4(src, dst, IP_PROTO_TCP, &ip_packet[ip_hdr_len..total_len]) == 0
}

/// MSS / window-scale from the TCP header (ignore unknown options).
pub fn parse_tcp_options(ip_packet: &[u8]) -> Result<TcpOptions, PacketError> {
    let (_src, _dst, tcp, data_off) = slice_tcp_v4(ip_packet)?;
    Ok(parse_option_bytes(&tcp[TCP_MIN_HEADER..data_off]))
}

fn parse_option_bytes(opts: &[u8]) -> TcpOptions {
    let mut out = TcpOptions::default();
    let mut i = 0;
    while i < opts.len() {
        match opts[i] {
            0 => break,
            1 => i += 1,
            2 if i + 3 < opts.len() && opts[i + 1] == 4 => {
                out.mss = Some(u16::from_be_bytes([opts[i + 2], opts[i + 3]]));
                i += 4;
            }
            3 if i + 2 < opts.len() && opts[i + 1] == 3 => {
                out.wscale = Some(opts[i + 2]);
                i += 3;
            }
            kind => {
                if i + 1 >= opts.len() {
                    break;
                }
                let len = opts[i + 1] as usize;
                if len < 2 {
                    break;
                }
                let _ = kind;
                i += len;
            }
        }
    }
    out
}

fn encode_options(opts: &TcpOptions) -> Vec<u8> {
    let mut raw = Vec::new();
    if let Some(mss) = opts.mss {
        raw.extend_from_slice(&[2, 4]);
        raw.extend_from_slice(&mss.to_be_bytes());
    }
    if let Some(ws) = opts.wscale {
        raw.extend_from_slice(&[3, 3, ws]);
    }
    while raw.len() % 4 != 0 {
        raw.push(1); // NOP pad
    }
    raw
}

/// Build IPv4/TCP with checksums. Empty `opts` → 20-byte header (legacy).
pub fn build_tcp_v4_opts(p: &TcpV4Packet, opts: &TcpOptions) -> Result<Vec<u8>, PacketError> {
    let opt_bytes = encode_options(opts);
    let hdr = TCP_MIN_HEADER
        .checked_add(opt_bytes.len())
        .ok_or(PacketError::TooLarge)?;
    if hdr / 4 > 15 {
        return Err(PacketError::TooLarge);
    }
    let tcp_len = hdr
        .checked_add(p.payload.len())
        .ok_or(PacketError::TooLarge)?;
    let total_len = IPV4_MIN_HEADER
        .checked_add(tcp_len)
        .ok_or(PacketError::TooLarge)?;
    if total_len > u16::MAX as usize {
        return Err(PacketError::TooLarge);
    }

    let mut out = vec![0u8; total_len];

    out[0] = 0x45;
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    out[8] = 64;
    out[9] = IP_PROTO_TCP;
    out[12..16].copy_from_slice(&p.src.octets());
    out[16..20].copy_from_slice(&p.dst.octets());
    let ip_sum = internet_checksum(&out[..IPV4_MIN_HEADER]);
    out[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    let tcp_off = IPV4_MIN_HEADER;
    out[tcp_off..tcp_off + 2].copy_from_slice(&p.src_port.to_be_bytes());
    out[tcp_off + 2..tcp_off + 4].copy_from_slice(&p.dst_port.to_be_bytes());
    out[tcp_off + 4..tcp_off + 8].copy_from_slice(&p.seq.to_be_bytes());
    out[tcp_off + 8..tcp_off + 12].copy_from_slice(&p.ack.to_be_bytes());
    out[tcp_off + 12] = ((hdr / 4) as u8) << 4;
    out[tcp_off + 13] = p.flags;
    out[tcp_off + 14..tcp_off + 16].copy_from_slice(&p.window.to_be_bytes());
    out[tcp_off + 20..tcp_off + 20 + opt_bytes.len()].copy_from_slice(&opt_bytes);
    out[tcp_off + hdr..].copy_from_slice(&p.payload);

    let mut csum = transport_checksum_v4(p.src, p.dst, IP_PROTO_TCP, &out[tcp_off..]);
    if csum == 0 {
        csum = 0xffff;
    }
    out[tcp_off + 16..tcp_off + 18].copy_from_slice(&csum.to_be_bytes());

    Ok(out)
}

/// Build a 20-byte-header IPv4/TCP packet (no options).
pub fn build_tcp_v4(p: &TcpV4Packet) -> Result<Vec<u8>, PacketError> {
    build_tcp_v4_opts(p, &TcpOptions::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipv4_udp::UdpV4Packet;
    use crate::ipv4_udp::build_udp_v4;

    fn sample() -> TcpV4Packet {
        TcpV4Packet {
            src: Ipv4Addr::new(10, 0, 0, 2),
            dst: Ipv4Addr::new(192, 168, 1, 10),
            src_port: 40_000,
            dst_port: 23456,
            seq: 1000,
            ack: 0,
            flags: TCP_SYN,
            window: 65535,
            payload: Vec::new(),
        }
    }

    #[test]
    fn build_parse_roundtrip_syn() {
        let p = sample();
        let bytes = build_tcp_v4(&p).expect("build");
        let parsed = parse_tcp_v4(&bytes).expect("parse");
        assert_eq!(parsed, p);
    }

    #[test]
    fn build_parse_roundtrip_data() {
        let mut p = sample();
        p.flags = TCP_ACK | TCP_PSH;
        p.ack = 5001;
        p.seq = 1001;
        p.payload = b"hello-tcp".to_vec();
        let bytes = build_tcp_v4(&p).expect("build");
        let parsed = parse_tcp_v4(&bytes).expect("parse");
        assert_eq!(parsed, p);
    }

    #[test]
    fn checksums_verify() {
        let p = sample();
        let bytes = build_tcp_v4(&p).unwrap();
        assert_eq!(verify_internet_checksum(&bytes[..20]), 0xffff);
        let tcp = &bytes[20..];
        // Ones' complement over segment including checksum field → 0; map to 0xffff.
        let mut csum = transport_checksum_v4(p.src, p.dst, IP_PROTO_TCP, tcp);
        if csum == 0 {
            csum = 0xffff;
        }
        assert_eq!(csum, 0xffff);
    }

    #[test]
    fn parse_rejects_udp() {
        let udp = build_udp_v4(&UdpV4Packet {
            src: Ipv4Addr::new(1, 1, 1, 1),
            dst: Ipv4Addr::new(2, 2, 2, 2),
            src_port: 1,
            dst_port: 2,
            // Pad so length clears TCP minimum before protocol check would matter;
            // parse_tcp checks IP protocol after size — use oversized UDP body.
            payload: vec![0u8; 32],
        })
        .unwrap();
        assert_eq!(parse_tcp_v4(&udp), Err(PacketError::NotTcp));
    }

    #[test]
    fn parse_rejects_truncated() {
        assert_eq!(parse_tcp_v4(&[0x45, 0x00]), Err(PacketError::Truncated));
    }

    #[test]
    fn syn_mss_wscale_roundtrip() {
        let p = sample();
        let opts = TcpOptions {
            mss: Some(1340),
            wscale: Some(8),
        };
        let bytes = build_tcp_v4_opts(&p, &opts).unwrap();
        let parsed = parse_tcp_v4(&bytes).unwrap();
        assert_eq!(parsed.payload, p.payload);
        assert_eq!(parsed.flags, TCP_SYN);
        let got = parse_tcp_options(&bytes).unwrap();
        assert_eq!(got, opts);
        assert_eq!(scaled_window(65535, got.wscale), 65535u32 << 8);
    }

    #[test]
    fn empty_options_keep_20_byte_header() {
        let p = sample();
        let bytes = build_tcp_v4(&p).unwrap();
        assert_eq!(bytes[20 + 12] >> 4, 5);
        assert_eq!(parse_tcp_options(&bytes).unwrap(), TcpOptions::default());
    }

    #[test]
    fn parse_tcp_options_validates_ip_header_and_fragments() {
        let mut bytes = build_tcp_v4_opts(
            &sample(),
            &TcpOptions {
                mss: Some(1340),
                wscale: Some(8),
            },
        )
        .unwrap();
        assert!(verify_tcp_v4_checksums(&bytes));

        let mut bad_ver = bytes.clone();
        bad_ver[0] = 0x65;
        assert_eq!(parse_tcp_options(&bad_ver), Err(PacketError::NotIpv4));

        let mut bad_ihl = bytes.clone();
        bad_ihl[0] = 0x43;
        assert_eq!(parse_tcp_options(&bad_ihl), Err(PacketError::BadHeader));

        let mut frag = bytes.clone();
        frag[6] = 0x20;
        assert_eq!(parse_tcp_options(&frag), Err(PacketError::Fragment));

        let mut udp = bytes.clone();
        udp[9] = 17;
        assert_eq!(parse_tcp_options(&udp), Err(PacketError::NotTcp));

        bytes[2..4].copy_from_slice(&40u16.to_be_bytes());
        assert_eq!(parse_tcp_options(&bytes), Err(PacketError::BadHeader));
    }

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
