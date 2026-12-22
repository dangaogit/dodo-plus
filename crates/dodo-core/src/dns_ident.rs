//! Domain identity from DNS answers (name ↔ A). Last writer wins on a shared IP.

use crate::lru::LruMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

const DEFAULT_TTL: Duration = Duration::from_secs(300);
const MAX_IPS: usize = 4096;

#[derive(Debug)]
pub struct DnsIdent {
    by_ip: LruMap<Ipv4Addr, (String, Instant)>,
}

impl Default for DnsIdent {
    fn default() -> Self {
        Self {
            by_ip: LruMap::new(MAX_IPS),
        }
    }
}

impl DnsIdent {
    pub fn new() -> Self {
        Self::default()
    }

    /// Remember A records for `name`. Shared IPs keep the latest name.
    pub fn remember(&mut self, name: &str, ips: &[Ipv4Addr]) {
        let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
        if name.is_empty() {
            return;
        }
        let now = Instant::now();
        for ip in ips {
            self.by_ip.insert(*ip, (name.clone(), now));
        }
    }

    pub fn name_for(&mut self, ip: Ipv4Addr) -> Option<&str> {
        if self
            .by_ip
            .peek(&ip)
            .is_some_and(|(_, t)| t.elapsed() > DEFAULT_TTL)
        {
            self.by_ip.remove(&ip);
            return None;
        }
        self.by_ip.get(&ip).map(|(name, _)| name.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lru_reads_do_not_extend_dns_ttl() {
        let mut ident = DnsIdent::new();
        let old = Ipv4Addr::new(1, 2, 3, 4);
        let live = Ipv4Addr::new(1, 2, 3, 5);
        ident.remember("old.test", &[old]);
        ident.remember("live.test", &[live]);
        ident.by_ip.get_mut(&old).unwrap().1 =
            Instant::now() - DEFAULT_TTL - Duration::from_secs(1);
        assert_eq!(ident.name_for(old), None);
        assert_eq!(ident.name_for(live), Some("live.test"));
    }

    #[test]
    fn dns_ident_lru_evicts_oldest_not_all() {
        let mut ident = DnsIdent::new();
        let address = |n| Ipv4Addr::from(0x01000000u32 + n);
        ident.remember("first.test", &[address(0)]);
        for n in 1..MAX_IPS as u32 {
            ident.remember("other.test", &[address(n)]);
        }
        assert_eq!(ident.name_for(address(0)), Some("first.test"));
        ident.remember("new.test", &[address(MAX_IPS as u32)]);
        assert_eq!(ident.name_for(address(0)), Some("first.test"));
        assert_eq!(ident.name_for(address(1)), None);
        assert_eq!(ident.name_for(address(100)), Some("other.test"));
        assert_eq!(ident.name_for(address(MAX_IPS as u32)), Some("new.test"));
    }

    #[test]
    fn last_writer_wins_on_shared_ip() {
        let mut m = DnsIdent::new();
        let ip = Ipv4Addr::new(1, 2, 3, 4);
        m.remember("a.example", &[ip]);
        m.remember("b.example", &[ip]);
        assert_eq!(m.name_for(ip), Some("b.example"));
    }

    #[test]
    fn keeps_wire_identity_for_internationalized_fake_ip_names() {
        let mut ident = DnsIdent::new();
        let ip = Ipv4Addr::new(198, 18, 0, 2);
        let wire = idna::domain_to_ascii("例子.test").unwrap();
        ident.remember(&format!("{}.", wire.to_ascii_uppercase()), &[ip]);
        assert_eq!(ident.name_for(ip), Some(wire.as_str()));
    }

    #[test]
    fn unknown_ip_has_no_name() {
        let mut m = DnsIdent::new();
        assert_eq!(m.name_for(Ipv4Addr::new(9, 9, 9, 9)), None);
    }
}
