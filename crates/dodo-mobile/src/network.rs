//! Android can republish LinkProperties after VpnService.establish, or when
//! validation, metering, or the VPN summary changes. Only network identity and
//! the effective set of underlying prefixes require a transport handover.
use crate::MobileNetworkUpdate;

#[derive(Default)]
pub(super) struct Network {
    pub last: Option<MobileNetworkUpdate>,
    pub fake_ip: bool,
    pub manual_compat: bool,
    pub reliable_udp: bool,
    pub handovers: u64,
    pub resolver_changes: u64,
    pub metadata_updates: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Change {
    Initial,
    Metadata,
    Resolvers,
    Recovered { resolvers_changed: bool },
    Handover,
}

impl Network {
    pub fn resolvers(&self) -> Vec<String> {
        let Some(current) = &self.last else {
            return vec![];
        };
        let mut addresses = current.dns_servers.clone();
        if current.is_droitong || self.manual_compat {
            // Preserve the network's primary for split-horizon domains. Put
            // the domestic hedge ahead of any secondary on the same ISP.
            let mut backups = vec!["223.5.5.5".to_owned(), "119.29.29.29".to_owned()];
            backups.retain(|ip| addresses.first() != Some(ip));
            let pos = addresses.len().min(1);
            addresses.splice(pos..pos, backups);
        }
        addresses
    }

    pub fn update(&mut self, mut next: MobileNetworkUpdate) -> Change {
        next.underlying_ipv4_prefixes.sort_unstable();
        next.underlying_ipv4_prefixes.dedup();
        let old_resolvers = self.resolvers();
        let Some(old) = self.last.replace(next) else {
            return Change::Initial;
        };
        let current = self.last.as_ref().unwrap();
        if old.network_id != current.network_id
            || old.transport_kind != current.transport_kind
            || old.underlying_ipv4_prefixes != current.underlying_ipv4_prefixes
        {
            self.handovers += 1;
            Change::Handover
        } else {
            let resolvers_changed = self.resolvers() != old_resolvers;
            self.resolver_changes += u64::from(resolvers_changed);
            if current.network_id.is_some()
                && ((!old.validated && current.validated) || old.path_epoch != current.path_epoch)
            {
                Change::Recovered { resolvers_changed }
            } else if resolvers_changed {
                Change::Resolvers
            } else {
                self.metadata_updates += 1;
                Change::Metadata
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_does_not_rebind_or_flush_and_compat_prioritizes_an_independent_backup() {
        let mut state = Network::default();
        let mut u = MobileNetworkUpdate {
            network_id: Some("net1".into()),
            transport_kind: "cellular".into(),
            dns_servers: vec!["192.0.2.1".into(), "192.0.2.2".into()],
            underlying_ipv4_prefixes: vec!["192.0.2.0/24".into(), "10.0.0.0/8".into()],
            mtu: Some(1400),
            strict_private_dns: false,
            private_dns_host: None,
            validated: true,
            captive_portal: false,
            metered: true,
            is_droitong: false,
            applied_vpn_summary_json: None,
            path_epoch: 0,
        };
        assert_eq!(state.update(u.clone()), Change::Initial);
        u.validated = false;
        u.applied_vpn_summary_json = Some("{}".into());
        u.underlying_ipv4_prefixes.reverse();
        assert_eq!(state.update(u.clone()), Change::Metadata);
        state.manual_compat = true;
        assert_eq!(
            &state.resolvers()[..3],
            ["192.0.2.1", "223.5.5.5", "119.29.29.29"]
        );
        u.dns_servers = vec!["192.0.2.3".into()];
        assert_eq!(state.update(u.clone()), Change::Resolvers);
        u.network_id = Some("net2".into());
        assert_eq!(state.update(u.clone()), Change::Handover);
        u.underlying_ipv4_prefixes.pop();
        assert_eq!(state.update(u), Change::Handover);
    }
}
