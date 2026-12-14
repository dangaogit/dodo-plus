use dodo_core::ipv4_frag::{Reassembler, ipv4_frag};
use dodo_core::{PacketError, UdpV4Packet, build_udp_v4};
use std::{
    net::Ipv4Addr,
    time::{Duration, Instant},
};

fn packet() -> Vec<u8> {
    build_udp_v4(&UdpV4Packet {
        src: Ipv4Addr::new(10, 8, 0, 2),
        dst: Ipv4Addr::new(198, 18, 0, 1),
        src_port: 40000,
        dst_port: 5202,
        payload: vec![7; 40],
    })
    .unwrap()
}
fn fragment(full: &[u8], offset: usize, len: usize, more: bool) -> Vec<u8> {
    let mut p = full[..20].to_vec();
    p.extend_from_slice(&full[20 + offset..20 + offset + len]);
    p[2..4].copy_from_slice(&((20 + len) as u16).to_be_bytes());
    p[4..6].copy_from_slice(&42u16.to_be_bytes());
    p[6..8].copy_from_slice(&((offset as u16 / 8) | if more { 0x2000 } else { 0 }).to_be_bytes());
    p[10..12].fill(0);
    let sum = dodo_core::ipv4_udp::internet_checksum(&p[..20]);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p
}
#[test]
fn parsers_reject_first_and_nonfirst_fragments() {
    for p in [
        fragment(&packet(), 0, 16, true),
        fragment(&packet(), 16, 32, false),
    ] {
        assert!(ipv4_frag(&p).is_some());
        assert_eq!(
            dodo_core::view_udp_v4(&p).unwrap_err(),
            PacketError::Fragment
        );
        assert_eq!(
            dodo_core::view_tcp_v4(&p).unwrap_err(),
            PacketError::Fragment
        );
    }
}
#[test]
fn reassembly_in_order_and_reverse_recomputes_header() {
    let full = packet();
    for reverse in [false, true] {
        let mut parts = vec![fragment(&full, 0, 16, true), fragment(&full, 16, 32, false)];
        if reverse {
            parts.reverse();
        }
        let mut r = Reassembler::new();
        let now = Instant::now();
        assert!(r.push(&parts[0], now).is_none());
        let joined = r.push(&parts[1], now).unwrap();
        assert!(ipv4_frag(&joined).is_none());
        assert_eq!(
            dodo_core::parse_udp_v4(&joined).unwrap().payload,
            vec![7; 40]
        );
        assert_eq!(dodo_core::ipv4_udp::internet_checksum(&joined[..20]), 0);
        assert_eq!(r.buffered_bytes(), 0);
        assert_eq!(r.stats().reassembled, 1);
    }
}
#[test]
fn overlap_poison_and_timeout_release_slots() {
    let mut r = Reassembler::new();
    let now = Instant::now();
    let first = fragment(&packet(), 0, 16, true);
    let overlapping = fragment(&packet(), 8, 16, true);
    assert!(r.push(&first, now).is_none());
    assert!(r.push(&overlapping, now).is_none());
    assert!(r.push(&fragment(&packet(), 16, 32, false), now).is_none());
    assert_eq!(r.stats().dropped, 1);
    r.expire(now + Duration::from_secs(3));
    assert_eq!(r.buffered_bytes(), 0);
    let later = now + Duration::from_secs(4);
    r.push(&first, later);
    r.expire(later + Duration::from_secs(3));
    assert_eq!(r.stats().timeout, 1);
    assert_eq!(r.buffered_bytes(), 0);
}

#[test]
fn exact_duplicate_fragment_is_ignored_without_poisoning() {
    let full = packet();
    let first = fragment(&full, 0, 16, true);
    let tail = fragment(&full, 16, 32, false);
    let mut r = Reassembler::new();
    let now = Instant::now();
    assert!(r.push(&first, now).is_none());
    assert!(r.push(&first, now).is_none());
    let joined = r.push(&tail, now).expect("duplicate must not poison slot");
    assert_eq!(
        dodo_core::parse_udp_v4(&joined).unwrap().payload,
        vec![7; 40]
    );
    assert_eq!(r.stats().dropped, 0);
    assert_eq!(r.stats().reassembled, 1);
    assert_eq!(r.buffered_bytes(), 0);
}

#[test]
fn budget_evicts_oldest_and_malformed_fragment_is_poisoned() {
    let full = build_udp_v4(&UdpV4Packet {
        src: Ipv4Addr::new(10, 8, 0, 2),
        dst: Ipv4Addr::new(198, 18, 0, 1),
        src_port: 40000,
        dst_port: 5202,
        payload: vec![1; 16000],
    })
    .unwrap();
    let now = Instant::now();
    let mut r = Reassembler::new();
    for id in 0u16..64 {
        let mut part = fragment(&full, 0, 16000, true);
        part[4..6].copy_from_slice(&id.to_be_bytes());
        r.push(&part, now);
        assert!(r.buffered_bytes() <= dodo_core::ipv4_frag::REASSEMBLY_BUDGET);
    }
    assert!(r.stats().dropped > 0);
    let mut oldest_tail = fragment(&full, 16000, 8, false);
    oldest_tail[4..6].copy_from_slice(&0u16.to_be_bytes());
    assert!(
        r.push(&oldest_tail, now).is_none(),
        "oldest first fragment was evicted"
    );
    r.expire(now + Duration::from_secs(3));
    assert_eq!(r.buffered_bytes(), 0);
    let malformed = fragment(&packet(), 0, 15, true);
    assert!(r.push(&malformed, now + Duration::from_secs(4)).is_none());
    assert!(
        r.push(
            &fragment(&packet(), 16, 32, false),
            now + Duration::from_secs(4)
        )
        .is_none()
    );
}

#[test]
fn df_oversize_emits_frag_needed_with_valid_checksums_and_quote() {
    let mut full = packet();
    full[6] = 0x40;
    let reply = dodo_core::ipv4_icmp::frag_needed_v4(&full, 60).unwrap();
    assert_eq!(&reply[20..22], &[3, 4]);
    assert_eq!(&reply[26..28], &60u16.to_be_bytes());
    assert_eq!(&reply[28..], &full[..28]);
    assert_eq!(dodo_core::ipv4_udp::internet_checksum(&reply[..20]), 0);
    assert_eq!(dodo_core::ipv4_udp::internet_checksum(&reply[20..]), 0);
    assert_eq!(&reply[16..20], &full[12..16]);
    assert!(dodo_core::ipv4_icmp::frag_needed_v4(&full, 1500).is_none());
    full[6] = 0;
    assert!(dodo_core::ipv4_icmp::frag_needed_v4(&full, 60).is_none());
}

#[test]
fn slot_limit_and_timeout_are_independent_of_recent_arrivals() {
    let now = Instant::now();
    let mut r = Reassembler::new();
    for id in 0u16..65 {
        let mut first = fragment(&packet(), 0, 16, true);
        first[4..6].copy_from_slice(&id.to_be_bytes());
        r.push(&first, now);
    }
    assert_eq!(r.stats().dropped, 1, "65th datagram evicts oldest slot");
    let mut middle = fragment(&packet(), 16, 16, true);
    middle[4..6].copy_from_slice(&64u16.to_be_bytes());
    r.push(&middle, now + Duration::from_millis(1900));
    r.expire(now + Duration::from_secs(2));
    assert_eq!(
        r.stats().timeout,
        64,
        "new fragment does not extend deadline"
    );
    assert_eq!(r.buffered_bytes(), 0);
}
