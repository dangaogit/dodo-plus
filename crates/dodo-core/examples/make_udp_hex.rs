//! Print a hex-encoded IPv4/UDP packet for `debug_inject`.
//!
//! Usage:
//!   cargo run -p dodo-core --example make_udp_hex -- <dst_ip> <dst_port> <payload>
//!
//! Example:
//!   cargo run -p dodo-core --example make_udp_hex -- 172.18.0.3 12345 ping

use std::env;
use std::net::Ipv4Addr;
use std::process;

use dodo_core::ipv4_udp::{UdpV4Packet, build_udp_v4};

fn main() {
    let mut args = env::args().skip(1);
    let dst_ip = match args.next() {
        Some(s) => s,
        None => {
            eprintln!("usage: make_udp_hex <dst_ip> <dst_port> <payload>");
            process::exit(2);
        }
    };
    let dst_port: u16 = match args.next().and_then(|s| s.parse().ok()) {
        Some(p) => p,
        None => {
            eprintln!("usage: make_udp_hex <dst_ip> <dst_port> <payload>");
            process::exit(2);
        }
    };
    let payload = args.next().unwrap_or_else(|| "ping".into());

    let dst: Ipv4Addr = match dst_ip.parse() {
        Ok(ip) => ip,
        Err(e) => {
            eprintln!("invalid dst_ip {dst_ip}: {e}");
            process::exit(2);
        }
    };

    let pkt = UdpV4Packet {
        src: Ipv4Addr::new(10, 8, 0, 2),
        dst,
        src_port: 40_000,
        dst_port,
        payload: payload.into_bytes(),
    };
    let bytes = match build_udp_v4(&pkt) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("build_udp_v4 failed: {e}");
            process::exit(1);
        }
    };
    for b in &bytes {
        print!("{b:02x}");
    }
    println!();
}
