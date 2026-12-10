//! Destination egress policy (SSRF / special-use IPv4 protection).

use std::net::{Ipv4Addr, SocketAddrV4};

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};

/// Configurable server-side exceptions to the default public-only egress policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerEgressSpec {
    pub allow_loopback: bool,
    pub allow_private: bool,
    pub allow_link_local: bool,
    #[serde(with = "cidr_vec_serde")]
    pub allow_cidrs: Vec<Ipv4Net>,
}

mod cidr_vec_serde {
    use ipnet::Ipv4Net;
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

    pub fn serialize<S>(cidrs: &[Ipv4Net], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let strings: Vec<String> = cidrs.iter().map(|c| c.to_string()).collect();
        strings.serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<Ipv4Net>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let strings = Vec::<String>::deserialize(deserializer)?;
        strings
            .into_iter()
            .map(|s| s.parse::<Ipv4Net>().map_err(de::Error::custom))
            .collect()
    }
}

/// Destination validation policy applied before allocating outbound flows/sockets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressPolicy {
    enforce_server_ssrf: bool,
    spec: ServerEgressSpec,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self::client_direct()
    }
}

impl EgressPolicy {
    /// Local client DIRECT policy: only rejects obviously invalid targets
    /// (port 0, `0.0.0.0`, multicast, broadcast) so LAN access keeps working.
    pub fn client_direct() -> Self {
        Self {
            enforce_server_ssrf: false,
            spec: ServerEgressSpec::default(),
        }
    }

    /// Server egress policy built from profile configuration.
    pub fn server_from_spec(spec: &ServerEgressSpec) -> Self {
        Self {
            enforce_server_ssrf: true,
            spec: spec.clone(),
        }
    }

    /// Strict server default: public unicast IPv4 destinations only.
    pub fn server_public_only() -> Self {
        Self::server_from_spec(&ServerEgressSpec::default())
    }

    /// Return `true` if `dst` is permitted under this policy.
    pub fn allows(&self, dst: SocketAddrV4) -> bool {
        let ip = *dst.ip();
        if dst.port() == 0 || ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
            return false;
        }
        if !self.enforce_server_ssrf {
            return true;
        }
        let oct = ip.octets();
        // 240.0.0.0/4 (reserved / future use, includes broadcast already filtered above)
        if oct[0] >= 240 {
            return false;
        }
        if self.spec.allow_cidrs.iter().any(|net| net.contains(&ip)) {
            return true;
        }
        if !self.spec.allow_loopback && (oct[0] == 0 || ip.is_loopback()) {
            return false;
        }
        if !self.spec.allow_link_local && ip.is_link_local() {
            return false;
        }
        if !self.spec.allow_private && is_private_or_special_v4(ip) {
            return false;
        }
        true
    }
}

fn is_private_or_special_v4(ip: Ipv4Addr) -> bool {
    if ip.is_private() {
        return true;
    }
    let [a, b, c, _] = ip.octets();
    // 100.64.0.0/10 (CGNAT / shared address space)
    if a == 100 && (64..=127).contains(&b) {
        return true;
    }
    // 192.0.0.0/24 (IETF protocol assignments)
    if a == 192 && b == 0 && c == 0 {
        return true;
    }
    // TEST-NET-1 (192.0.2.0/24), TEST-NET-2 (198.51.100.0/24), TEST-NET-3 (203.0.113.0/24)
    if (a == 192 && b == 0 && c == 2)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
    {
        return true;
    }
    // 198.18.0.0/15 (benchmarking)
    if a == 198 && (b == 18 || b == 19) {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(ip: &str, port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(ip.parse().unwrap(), port)
    }

    #[test]
    fn client_direct_allows_lan_and_blocks_invalid() {
        let p = EgressPolicy::client_direct();
        assert!(p.allows(addr("127.0.0.1", 80)));
        assert!(p.allows(addr("192.168.1.1", 443)));
        assert!(p.allows(addr("10.0.0.1", 53)));
        assert!(p.allows(addr("1.1.1.1", 443)));
        assert!(!p.allows(addr("1.1.1.1", 0)));
        assert!(!p.allows(addr("0.0.0.0", 443)));
        assert!(!p.allows(addr("224.0.0.1", 5353)));
        assert!(!p.allows(addr("255.255.255.255", 67)));
    }

    #[test]
    fn server_public_only_blocks_ssrf_and_special_ranges() {
        let p = EgressPolicy::server_public_only();
        assert!(p.allows(addr("1.1.1.1", 443)));
        assert!(p.allows(addr("8.8.8.8", 53)));

        for blocked in [
            "0.0.0.0",
            "0.0.0.1",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.169.254",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "192.0.0.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!p.allows(addr(blocked, 443)), "should block {blocked}");
        }
        assert!(!p.allows(addr("1.1.1.1", 0)));
    }

    #[test]
    fn server_from_spec_honors_explicit_allows() {
        let spec = ServerEgressSpec {
            allow_loopback: false,
            allow_private: false,
            allow_link_local: false,
            allow_cidrs: vec!["10.42.0.0/16".parse().unwrap()],
        };
        let p = EgressPolicy::server_from_spec(&spec);
        assert!(p.allows(addr("10.42.1.5", 8080)));
        assert!(!p.allows(addr("10.43.1.5", 8080)));
        assert!(!p.allows(addr("127.0.0.1", 8080)));
        assert!(!p.allows(addr("169.254.169.254", 80)));
        // Even with allow_cidrs covering 0/8 or 240/4, hard invariants still block 0.0.0.0/port 0/240+/multicast/broadcast.
        let broad = ServerEgressSpec {
            allow_loopback: true,
            allow_private: true,
            allow_link_local: true,
            allow_cidrs: vec!["0.0.0.0/0".parse().unwrap()],
        };
        let pb = EgressPolicy::server_from_spec(&broad);
        assert!(pb.allows(addr("127.0.0.1", 80)));
        assert!(pb.allows(addr("169.254.169.254", 80)));
        assert!(!pb.allows(addr("0.0.0.0", 80)));
        assert!(!pb.allows(addr("1.1.1.1", 0)));
        assert!(!pb.allows(addr("224.0.0.1", 80)));
        assert!(!pb.allows(addr("240.0.0.1", 80)));
        assert!(!pb.allows(addr("255.255.255.255", 80)));
    }
}
