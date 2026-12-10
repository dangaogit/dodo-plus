//! Local rejection of captured IPv6 (not an IPv6 forwarding stack).
//! RFC 4443 error suppression and minimum-MTU quoting; RFC 9293 reset sequencing.

use std::net::Ipv6Addr;
use std::time::{Duration, Instant};

struct Packet<'a> {
    bytes: &'a [u8],
    src: Ipv6Addr,
    dst: Ipv6Addr,
    protocol: u8,
    transport: &'a [u8],
}

fn parse(bytes: &[u8]) -> Option<Packet<'_>> {
    if bytes.len() < 40 || bytes[0] >> 4 != 6 {
        return None;
    }
    let length = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
    // Jumbograms are deliberately unsupported.
    if length == 0 || bytes.len() < 40 + length {
        return None;
    }
    let bytes = &bytes[..40 + length];
    let src = Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[8..24]).ok()?);
    let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[24..40]).ok()?);
    if src.is_unspecified() || src.is_multicast() || dst.is_multicast() || dst.is_unspecified() {
        return None;
    }
    let mut protocol = bytes[6];
    let mut offset = 40;
    for _ in 0..8 {
        let rest = bytes.get(offset..)?;
        let size = match protocol {
            0 | 43 | 60 => (usize::from(*rest.get(1)?) + 1) * 8,
            // Drop all fragments, including first fragments: without reassembly we
            // cannot reliably validate the upper-layer checksum or error type.
            44 | 50 | 51 | 59 => return None,
            _ => {
                return Some(Packet {
                    bytes,
                    src,
                    dst,
                    protocol,
                    transport: rest,
                });
            }
        };
        protocol = *rest.first()?;
        offset = offset.checked_add(size)?;
    }
    None
}

fn checksum(src: Ipv6Addr, dst: Ipv6Addr, protocol: u8, body: &[u8]) -> u16 {
    let mut sum = 0u32;
    for octets in [src.octets(), dst.octets()] {
        for pair in octets.chunks_exact(2) {
            sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
        }
    }
    let length = body.len() as u32;
    sum += (length >> 16) + (length & 0xffff) + u32::from(protocol);
    for pair in body.chunks(2) {
        sum += u16::from_be_bytes([pair[0], pair.get(1).copied().unwrap_or(0)]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn header(p: &Packet<'_>, protocol: u8, length: usize) -> Vec<u8> {
    let mut out = vec![0; 40 + length];
    out[0] = 0x60;
    out[4..6].copy_from_slice(&(length as u16).to_be_bytes());
    out[6] = protocol;
    out[7] = 64;
    out[8..24].copy_from_slice(&p.dst.octets());
    out[24..40].copy_from_slice(&p.src.octets());
    out
}

/// Returns a TCP reset for SYN, otherwise administrative-prohibited ICMPv6.
/// Invalid, fragmented, encrypted, multicast and error packets are silently dropped.
pub fn reject(packet: &[u8]) -> Option<Vec<u8>> {
    let p = parse(packet)?;
    let body = p.transport;
    if p.protocol == 6 {
        if body.len() < 20 || checksum(p.src, p.dst, 6, body) != 0 {
            return None;
        }
        let header_len = usize::from(body[12] >> 4) * 4;
        if header_len < 20 || header_len > body.len() || body[13] & 4 != 0 {
            return None;
        }
        if body[13] & 2 != 0 {
            let mut out = header(&p, 6, 20);
            let tcp = &mut out[40..];
            tcp[..2].copy_from_slice(&body[2..4]);
            tcp[2..4].copy_from_slice(&body[..2]);
            tcp[12] = 5 << 4;
            if body[13] & 0x10 != 0 {
                tcp[4..8].copy_from_slice(&body[8..12]);
                tcp[13] = 4;
            } else {
                let seq = u32::from_be_bytes(body[4..8].try_into().ok()?);
                let size = (body.len() - header_len) as u32 + 1 + u32::from(body[13] & 1);
                tcp[8..12].copy_from_slice(&seq.wrapping_add(size).to_be_bytes());
                tcp[13] = 0x14;
            }
            let c = checksum(p.dst, p.src, 6, tcp);
            tcp[16..18].copy_from_slice(&c.to_be_bytes());
            return Some(out);
        }
    }
    if p.protocol == 58
        && (body.len() < 8
            || body[0] < 128
            || body[0] == 137
            || checksum(p.src, p.dst, 58, body) != 0)
    {
        return None;
    }
    let quote = &p.bytes[..p.bytes.len().min(1232)];
    let mut out = header(&p, 58, 8 + quote.len());
    out[40] = 1;
    out[41] = 1;
    out[48..].copy_from_slice(quote);
    let c = checksum(p.dst, p.src, 58, &out[40..]);
    out[42..44].copy_from_slice(&c.to_be_bytes());
    Some(out)
}

/// A bounded reply budget shared by all IPv6 flows on one TUN pump.
pub struct RejectLimiter {
    start: Instant,
    replies: u32,
}

impl RejectLimiter {
    pub fn new(now: Instant) -> Self {
        Self {
            start: now,
            replies: 0,
        }
    }
    pub fn reply(&mut self, packet: &[u8], now: Instant) -> Option<Vec<u8>> {
        self.reply_with(now, || reject(packet))
    }
    pub fn reply_with(
        &mut self,
        now: Instant,
        make: impl FnOnce() -> Option<Vec<u8>>,
    ) -> Option<Vec<u8>> {
        if now.saturating_duration_since(self.start) >= Duration::from_secs(1) {
            self.start = now;
            self.replies = 0;
        }
        if self.replies >= 100 {
            return None;
        }
        let out = make()?;
        self.replies += 1;
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_independently_generated_wire_fixtures() {
        let fixtures: serde_json::Value =
            serde_json::from_str(include_str!("../../../fixtures/ipv6/rejections.json")).unwrap();
        fn decode(raw: &str) -> Vec<u8> {
            raw.as_bytes()
                .chunks_exact(2)
                .map(|s| u8::from_str_radix(std::str::from_utf8(s).unwrap(), 16).unwrap())
                .collect()
        }
        for fixture in fixtures.as_array().unwrap() {
            let input = decode(fixture["input"].as_str().unwrap());
            let expected = decode(fixture["output"].as_str().unwrap());
            assert_eq!(reject(&input).unwrap(), expected, "{}", fixture["name"]);
        }
    }

    fn packet(protocol: u8, len: usize) -> Vec<u8> {
        let src = "2001:db8::1".parse().unwrap();
        let dst = "2001:db8::2".parse().unwrap();
        header(
            &Packet {
                bytes: &[],
                src: dst,
                dst: src,
                protocol,
                transport: &[],
            },
            protocol,
            len,
        )
    }
    fn seal(p: &mut [u8], offset: usize) {
        let parsed = parse(p).unwrap();
        let c = checksum(parsed.src, parsed.dst, parsed.protocol, parsed.transport);
        p[40 + offset..42 + offset].copy_from_slice(&c.to_be_bytes());
    }
    fn syn() -> Vec<u8> {
        let mut p = packet(6, 20);
        p[40..44].copy_from_slice(&[0xc0, 0x00, 0x01, 0xbb]);
        p[44..48].copy_from_slice(&u32::MAX.to_be_bytes());
        p[52] = 0x50;
        p[53] = 2;
        seal(&mut p, 16);
        p
    }
    #[test]
    fn syn_reset_swaps_endpoints_wraps_sequence_and_checksums() {
        let p = syn();
        let r = reject(&p).unwrap();
        assert_eq!(r.len(), 60);
        assert_eq!(&r[8..24], &p[24..40]);
        assert_eq!(&r[24..40], &p[8..24]);
        assert_eq!(&r[40..44], &[0x01, 0xbb, 0xc0, 0x00]);
        assert_eq!(&r[44..52], &[0; 8]);
        assert_eq!(r[53], 0x14);
        let r = parse(&r).unwrap();
        assert_eq!(checksum(r.src, r.dst, 6, r.transport), 0);
    }
    #[test]
    fn syn_ack_reset_uses_incoming_ack() {
        let mut p = syn();
        p[53] = 0x12;
        p[48..52].copy_from_slice(&123u32.to_be_bytes());
        p[56..58].fill(0);
        seal(&mut p, 16);
        let r = reject(&p).unwrap();
        assert_eq!(&r[44..48], &123u32.to_be_bytes());
        assert_eq!(r[53], 4);
    }
    #[test]
    fn udp_unreachable_quotes_at_most_minimum_mtu() {
        for n in [8, 9, 1232, 65000] {
            let p = packet(17, n);
            let r = reject(&p).unwrap();
            assert_eq!(r.len(), (48 + p.len()).min(1280));
            assert_eq!(&r[40..42], &[1, 1]);
            assert_eq!(&r[48..], &p[..r.len() - 48]);
            let r = parse(&r).unwrap();
            assert_eq!(checksum(r.src, r.dst, 58, r.transport), 0);
        }
    }
    #[test]
    fn suppress_errors_resets_fragments_and_unsafe_addresses() {
        for protocol in [44, 50, 51, 59] {
            assert!(reject(&packet(protocol, 32)).is_none());
        }
        for kind in [1, 2, 3, 4, 137] {
            let mut p = packet(58, 8);
            p[40] = kind;
            seal(&mut p, 2);
            assert!(reject(&p).is_none());
        }
        for range in [8..24, 24..40] {
            let mut p = packet(17, 8);
            p[range.clone()].fill(0);
            assert!(reject(&p).is_none());
            p[range.start] = 0xff;
            assert!(reject(&p).is_none());
        }
        let mut p = syn();
        p[53] |= 4;
        p[56..58].fill(0);
        seal(&mut p, 16);
        assert!(reject(&p).is_none());
    }
    #[test]
    fn malformed_and_extension_headers_are_bounded() {
        let p = syn();
        for n in 0..p.len() {
            assert!(reject(&p[..n]).is_none());
        }
        let mut p = packet(0, 16);
        p[40] = 17;
        assert!(reject(&p).is_some());
        p[41] = 255;
        assert!(reject(&p).is_none());
        let mut p = syn();
        p[44] ^= 1;
        assert!(reject(&p).is_none());
    }
    #[test]
    fn reply_budget_is_shared_and_invalid_packets_do_not_consume_it() {
        let now = Instant::now();
        let mut limiter = RejectLimiter::new(now);
        let p = syn();
        for _ in 0..100 {
            assert!(limiter.reply(&[], now).is_none());
            assert!(limiter.reply(&p, now).is_some());
        }
        assert!(
            limiter
                .reply(&p, now + Duration::from_millis(999))
                .is_none()
        );
        assert!(limiter.reply(&p, now + Duration::from_secs(1)).is_some());
    }
}
