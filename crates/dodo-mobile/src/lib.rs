//! Synchronous UniFFI facade. Call blocking operations from the service's IO dispatcher.
mod network;
mod platform;
mod types;
use dodo_bridge::{
    control::{ControlRequest as Request, ControlResponse as Response},
    diagnostics_bundle::{BundleInputs, assemble_bundle},
    rules,
};
use dodo_client::{control_server::EmbeddedClient, flight_recorder, network_evidence, system_dns};
use dodo_core::{ClientProfile, GeoDb, TlsMode};
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
use tokio::runtime::Runtime;
pub use types::*;

uniffi::setup_scaffolding!();

fn internal(e: impl std::fmt::Display) -> MobileError {
    MobileError::Internal {
        message: e.to_string(),
    }
}
fn invalid(e: impl std::fmt::Display) -> MobileError {
    MobileError::InvalidProfile {
        message: e.to_string(),
    }
}
fn profile(yaml: &str) -> Result<(ClientProfile, String), MobileError> {
    let p = ClientProfile::from_yaml_str(yaml).map_err(invalid)?;
    match p.tls.effective_mode().map_err(invalid)? {
        TlsMode::Files => {
            return Err(invalid(
                "use --issue-client-profile to issue a portable tls.mode=inline profile",
            ));
        }
        TlsMode::Dev => {
            let (host, _) = p.remote_host_port().map_err(invalid)?;
            if host != "localhost"
                && !host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
            {
                return Err(invalid("tls.mode=dev requires loopback"));
            }
        }
        TlsMode::Inline => {}
    }
    if p.rules.is_none() && p.rules_file.is_some() {
        return Err(invalid("embed rules in the mobile profile"));
    }
    let report = p.verify(&Default::default()).map_err(invalid)?;
    Ok((p, report.summary))
}

fn cloud_snapshot(response: Response) -> Result<MobileCloudRulesSnapshot, MobileError> {
    let Response::CloudRules {
        sync_cloud,
        connected,
        authenticated,
        server,
        revision,
        rules,
    } = response
    else {
        return Err(internal("expected cloud rules"));
    };
    Ok(MobileCloudRulesSnapshot {
        sync_cloud,
        connected,
        authenticated,
        server_endpoint: server,
        revision,
        rules: rules
            .into_iter()
            .map(|rule| MobileRuleItem {
                kind: rule.kind,
                payload: rule.payload,
                policy: rule.policy,
            })
            .collect(),
    })
}

#[derive(uniffi::Object)]
pub struct MobileEngine {
    runtime: Runtime,
    client: EmbeddedClient,
    dir: PathBuf,
    network: Mutex<network::Network>,
    protector: Arc<platform::Protector>,
    stopped: AtomicBool,
}
impl MobileEngine {
    fn request(&self, req: Request) -> Result<Response, MobileError> {
        if self.stopped.load(Ordering::Acquire) {
            return Err(MobileError::NotConfigured {
                message: "engine shut down".into(),
            });
        }
        let resp = self.runtime.block_on(self.client.request(req));
        match resp {
            Response::Error { code, message } => {
                let message = flight_recorder::redact(&message);
                Err(match code.as_str() {
                    "no_profile" => MobileError::NotConfigured { message },
                    _ if message.contains("platform TUN") => MobileError::Tun { message },
                    "put_config_failed" | "pin_domain_failed" => {
                        MobileError::InvalidRules { message }
                    }
                    "connect_failed"
                        if ["auth", "password", "credentials", "SESSION"]
                            .iter()
                            .any(|s| message.contains(s)) =>
                    {
                        MobileError::AuthRequired { message }
                    }
                    _ => MobileError::Transport { message },
                })
            }
            other => Ok(other),
        }
    }
    fn change(&self, req: Request) -> Result<MobileStatusSnapshot, MobileError> {
        self.request(req)?;
        Ok(self.get_status())
    }
    fn update_prefs(
        &self,
        mode: Option<MobileTransportMode>,
        prefs: MobileCapacityPrefs,
    ) -> Result<(), MobileError> {
        self.runtime
            .block_on(self.client.preferences(mode.map(Into::into), prefs.into()))
            .map_err(internal)
    }
}
#[uniffi::export]
impl MobileEngine {
    #[uniffi::constructor]
    pub fn new(
        state_dir: String,
        geoip_path: Option<String>,
        protector: Box<dyn MobileSocketProtector>,
        tun_provider: Box<dyn MobileTunProvider>,
    ) -> Result<Arc<Self>, MobileError> {
        let dir = PathBuf::from(state_dir);
        std::fs::create_dir_all(&dir).map_err(internal)?;
        let _ = dodo_core::raise_nofile_soft_limit();
        flight_recorder::init_in(dir.clone());
        system_dns::set_platform_resolvers(vec![], true);
        let runtime = Runtime::new().map_err(internal)?;
        let protector = Arc::new(platform::Protector::new(protector));
        let client = {
            let _entered = runtime.enter();
            EmbeddedClient::new(
                protector.clone(),
                Arc::new(platform::Provider(tun_provider)),
                Default::default(),
                dir.clone(),
            )
        };
        let engine = Arc::new(Self {
            runtime,
            client,
            dir,
            network: Mutex::default(),
            protector,
            stopped: AtomicBool::new(false),
        });
        if let Some(path) = geoip_path {
            engine.reload_geoip(path)?;
        }
        Ok(engine)
    }
    pub fn validate_profile_yaml(&self, yaml: String) -> Result<String, MobileError> {
        Ok(profile(&yaml)?.1)
    }
    pub fn apply_profile(
        &self,
        yaml: String,
        username: Option<String>,
        password: Option<String>,
    ) -> Result<(), MobileError> {
        let (p, _) = profile(&yaml)?;
        self.runtime
            .block_on(self.client.apply_profile(p, username, password))
            .map_err(invalid)
    }
    pub fn set_credentials(&self, username: String, password: String) -> Result<(), MobileError> {
        self.request(Request::SetCredentials { username, password })?;
        Ok(())
    }
    pub fn connect(&self) -> Result<MobileStatusSnapshot, MobileError> {
        self.change(Request::Connect)
    }
    pub fn disconnect(&self) -> Result<MobileStatusSnapshot, MobileError> {
        self.change(Request::Disconnect)
    }
    pub fn reestablish_tun(&self) -> Result<MobileStatusSnapshot, MobileError> {
        self.runtime
            .block_on(self.client.reestablish_tun())
            .map_err(|e| MobileError::Tun {
                message: flight_recorder::redact(&format!("{e:#}")),
            })?;
        Ok(self.get_status())
    }
    pub fn set_routing_mode(
        &self,
        mode: MobileRoutingMode,
    ) -> Result<MobileStatusSnapshot, MobileError> {
        self.change(Request::SetMode { mode: mode.into() })
    }
    pub fn get_status(&self) -> MobileStatusSnapshot {
        let Response::Status {
            state,
            profile_loaded,
            connected,
            mode,
            server,
            tun_name,
            last_error,
            want_connected,
            username,
            bytes_up,
            bytes_down,
            has_password,
            version,
            transport,
            datapath,
            ..
        } = self
            .runtime
            .block_on(self.client.request(Request::GetStatus))
        else {
            unreachable!()
        };
        let phase = if !profile_loaded {
            MobileConnPhase::NoConfig
        } else if connected {
            MobileConnPhase::Connected
        } else if state == "holding" {
            MobileConnPhase::Holding
        } else if want_connected {
            MobileConnPhase::Connecting
        } else if last_error.is_some() {
            MobileConnPhase::Error
        } else {
            MobileConnPhase::Disconnected
        };
        MobileStatusSnapshot {
            phase,
            routing_mode: mode.into(),
            configured_transport: transport.configured.into(),
            active_protocol: transport.protocol,
            tcp_data_channels: transport.data_channels,
            server_endpoint: server,
            username,
            has_password,
            bytes_up,
            bytes_down,
            tun_active: tun_name.is_some(),
            virtual_dns_ip: self
                .runtime
                .block_on(self.client.virtual_dns_ip())
                .map(|ip| ip.to_string()),
            last_error: last_error.map(|s| flight_recorder::redact(&s)),
            version,
            datapath_json: serde_json::to_string(&datapath).unwrap_or_default(),
        }
    }
    pub fn set_dns_preferences(
        &self,
        fake_ip: bool,
        droitong_compat: bool,
        reliable_udp: bool,
    ) -> Result<(), MobileError> {
        if self.stopped.load(Ordering::Acquire) {
            return Err(internal("engine shut down"));
        }
        let mut network = self.network.lock().unwrap();
        let previous = network.resolvers();
        network.fake_ip = fake_ip && !droitong_compat;
        network.manual_compat = droitong_compat;
        network.reliable_udp = reliable_udp;
        let next = network.resolvers();
        let changed = previous != next;
        if changed {
            system_dns::set_platform_resolvers(next, true);
        }
        self.runtime.block_on(self.client.set_dns_preferences(
            network.fake_ip,
            reliable_udp,
            changed,
        ));
        Ok(())
    }

    pub fn repair_dns(&self) -> Result<(), MobileError> {
        self.runtime
            .block_on(self.client.repair_dns())
            .map_err(internal)
    }

    pub fn on_underlying_network_changed(
        &self,
        update: MobileNetworkUpdate,
    ) -> Result<(), MobileError> {
        let mut snapshot = serde_json::to_value(&update).map_err(internal)?;
        if let Some(summary) = &update.applied_vpn_summary_json {
            snapshot["applied_vpn_summary_json"] =
                serde_json::from_str(summary).unwrap_or(serde_json::Value::Null);
        }
        network_evidence::set_platform_network_snapshot(Some(snapshot));
        let mut net = self.network.lock().unwrap();
        let change = net.update(update);
        if change == network::Change::Metadata {
            return Ok(());
        }
        flight_recorder::record(
            "mobile_network_change",
            serde_json::json!({"kind":format!("{change:?}"),"handovers":net.handovers,
                "resolver_changes":net.resolver_changes}),
        );
        system_dns::set_platform_resolvers(net.resolvers(), true);
        if let network::Change::Recovered { resolvers_changed } = change {
            self.runtime.block_on(async {
                if resolvers_changed {
                    self.client
                        .set_dns_preferences(net.fake_ip, net.reliable_udp, true)
                        .await;
                }
                self.client.network_recovered().await;
            });
            return Ok(());
        }
        if change == network::Change::Resolvers {
            self.runtime.block_on(self.client.set_dns_preferences(
                net.fake_ip,
                net.reliable_udp,
                true,
            ));
            return Ok(());
        }
        let prefixes = net.last.as_ref().unwrap().underlying_ipv4_prefixes.clone();
        self.runtime
            .block_on(
                self.client
                    .network_changed(prefixes, change == network::Change::Handover),
            )
            .map_err(internal)
    }
    pub fn probe_tunnel_latency(&self, target_ipv4: Option<String>) -> Result<u64, MobileError> {
        let dst = target_ipv4.unwrap_or_else(|| "1.1.1.1".into());
        let start = Instant::now();
        self.request(Request::DebugIcmpProbe { dst })?;
        Ok(start.elapsed().as_millis() as u64)
    }
    pub fn trace_path(&self, target: String) -> Result<MobilePathTrace, MobileError> {
        let Response::PathTrace {
            target,
            kind,
            delivery,
            outbound,
            ip,
            country,
            rule_kind,
            rule,
            rule_source,
            dns_via,
            dns_via_tunnel,
            elapsed_ms,
            error,
            ..
        } = self.request(Request::TracePath { target })?
        else {
            return Err(internal("expected path trace"));
        };
        Ok(MobilePathTrace {
            target,
            kind,
            delivery,
            outbound,
            ip,
            country,
            rule_kind,
            rule,
            rule_source,
            dns_via,
            dns_via_tunnel,
            elapsed_ms,
            error,
        })
    }
    pub fn tunnel_ping(&self, target: String) -> Result<MobileProbeResult, MobileError> {
        let start = Instant::now();
        let resolved_ip = if target.parse::<std::net::Ipv4Addr>().is_ok() {
            Some(target.clone())
        } else {
            let result = self.resolve_dns(target.clone())?;
            if !result.ok {
                return Ok(result);
            }
            result.resolved_ip
        };
        let result = self.probe_tunnel_latency(resolved_ip.clone());
        Ok(MobileProbeResult {
            target,
            resolved_ip,
            ok: result.is_ok(),
            detail: match result {
                Ok(ms) => format!("{ms} ms"),
                Err(e) => e.to_string(),
            },
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }
    pub fn resolve_dns(&self, host: String) -> Result<MobileProbeResult, MobileError> {
        let start = Instant::now();
        let (resolved_ip, detail) = match self.request(Request::DnsQuery {
            name: host.clone(),
            dns_epoch: None,
        }) {
            Ok(Response::DnsQueryResult {
                ips,
                upstream,
                outbound,
                ..
            }) => (ips.into_iter().next(), format!("{outbound} {upstream}")),
            Err(e) => (None, e.to_string()),
            _ => return Err(internal("expected DNS result")),
        };
        Ok(MobileProbeResult {
            target: host,
            ok: resolved_ip.is_some(),
            resolved_ip,
            detail,
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }
    pub fn get_dns_log(&self) -> MobileDnsLogSnapshot {
        let Response::DnsLog {
            entries,
            domain_rule_count,
            domain_rule_soft,
            domain_rule_max,
        } = self
            .runtime
            .block_on(self.client.request(Request::GetDnsLog))
        else {
            unreachable!()
        };
        MobileDnsLogSnapshot {
            entries: entries.into_iter().map(Into::into).collect(),
            domain_rule_count,
            domain_rule_soft,
            domain_rule_max,
        }
    }
    pub fn clear_dns_log(&self) {
        let _ = self.request(Request::ClearDnsLog);
    }
    pub fn pin_domain(
        &self,
        suffix: String,
        outbound: String,
    ) -> Result<MobileDnsLogSnapshot, MobileError> {
        self.request(Request::PinDomain { suffix, outbound })?;
        Ok(self.get_dns_log())
    }
    pub fn get_cloud_rules(&self) -> MobileCloudRulesSnapshot {
        let response = self
            .runtime
            .block_on(self.client.request(Request::GetCloudRules));
        cloud_snapshot(response).unwrap_or_else(|_| MobileCloudRulesSnapshot {
            sync_cloud: rules::sync_cloud_from_config_yaml(
                &self.get_rules_yaml().unwrap_or_default(),
            ),
            connected: false,
            authenticated: false,
            server_endpoint: None,
            revision: 0,
            rules: Vec::new(),
        })
    }
    pub fn set_sync_cloud(&self, enabled: bool) -> Result<MobileCloudRulesSnapshot, MobileError> {
        let snapshot = cloud_snapshot(self.request(Request::SetSyncCloud { enabled })?)?;
        if snapshot.sync_cloud == enabled {
            return Ok(snapshot);
        }
        // Older embedded clients only echo the current snapshot. Patch the top-level
        // flag in their canonical Config YAML without rebuilding DNS or outbounds.
        let mut yaml = self.get_rules_yaml()?;
        let old = format!("sync-cloud: {}", snapshot.sync_cloud);
        let start = yaml
            .match_indices(&old)
            .find(|(i, _)| *i == 0 || yaml[..*i].ends_with('\n'))
            .map(|(i, _)| i)
            .ok_or_else(|| internal("missing sync-cloud in engine configuration"))?;
        yaml.replace_range(start..start + old.len(), &format!("sync-cloud: {enabled}"));
        self.apply_rules_yaml(yaml)?;
        let saved = cloud_snapshot(self.request(Request::GetCloudRules)?)?;
        if saved.sync_cloud != enabled {
            return Err(internal("sync-cloud change was not applied"));
        }
        Ok(saved)
    }
    pub fn get_rules(&self) -> Vec<MobileRuleItem> {
        rules::rules_from_config_yaml(&self.get_rules_yaml().unwrap_or_default())
            .into_iter()
            .map(|r| MobileRuleItem {
                kind: r.kind.as_tag().into(),
                payload: r.payload,
                policy: r.policy.as_clash().into(),
            })
            .collect()
    }
    pub fn get_rules_yaml(&self) -> Result<String, MobileError> {
        match self.request(Request::GetConfigYaml)? {
            Response::ConfigYaml { yaml } => Ok(yaml),
            _ => Err(internal("expected rules YAML")),
        }
    }
    pub fn apply_rules_yaml(&self, yaml: String) -> Result<(), MobileError> {
        rules::validate_sync_cloud_yaml(&yaml)
            .map_err(|message| MobileError::InvalidRules { message })?;
        self.request(Request::PutConfigYaml { yaml })?;
        Ok(())
    }
    pub fn apply_rules_preset(&self, bypass_domestic: bool) -> Result<String, MobileError> {
        let draft = if bypass_domestic {
            rules::draft_bypass_domestic()
        } else {
            rules::draft_global_proxy()
        };
        let sync_cloud = rules::sync_cloud_from_config_yaml(&self.get_rules_yaml()?);
        let mode = self.get_status().routing_mode.into();
        let yaml = rules::rules_to_clash_yaml_with_sync(&draft, mode, sync_cloud);
        self.apply_rules_yaml(yaml.clone())?;
        Ok(yaml)
    }
    pub fn update_transport_prefs(
        &self,
        mode: MobileTransportMode,
        tcp_channels: Option<u32>,
    ) -> Result<(), MobileError> {
        self.update_prefs(
            Some(mode),
            MobileCapacityPrefs {
                tcp_channels,
                ..self.get_capacity_prefs()
            },
        )
    }
    pub fn get_capacity_prefs(&self) -> MobileCapacityPrefs {
        self.runtime.block_on(self.client.capacity()).into()
    }
    pub fn update_capacity_prefs(&self, prefs: MobileCapacityPrefs) -> Result<(), MobileError> {
        self.update_prefs(None, prefs)
    }
    pub fn reload_geoip(&self, geoip_path: String) -> Result<bool, MobileError> {
        let Ok(db) = GeoDb::open(geoip_path) else {
            return Ok(false);
        };
        self.runtime.block_on(self.client.reload_geoip(db));
        Ok(true)
    }
    pub fn export_diagnostic_bundle(
        &self,
        extra_ui_logs: Vec<String>,
    ) -> Result<String, MobileError> {
        let get = |req| self.request(req).map_err(|e| e.to_string());
        let snapshot = network_evidence::platform_network_snapshot().to_string();
        let policy = {
            let net = self.network.lock().unwrap();
            serde_json::json!({
                "fake_ip_enabled":net.fake_ip,
                "manual_droitong_compat":net.manual_compat,
                "reliable_udp_preference":net.reliable_udp,
                "network_handovers":net.handovers,
                "resolver_changes":net.resolver_changes,
                "metadata_only_updates":net.metadata_updates,
                "socket_protect_attempts":self.protector.attempts.load(Ordering::Relaxed),
                "socket_protect_failures":self.protector.failures.load(Ordering::Relaxed),
            })
            .to_string()
        };
        let bundle = assemble_bundle(BundleInputs {
            version: dodo_core::VERSION,
            sock_path: None,
            state_dir: &self.dir,
            status: get(Request::GetStatus),
            diagnostics: get(Request::GetDiagnostics { live: true }),
            netcfg: None,
            dns_log: get(Request::GetDnsLog),
            config_yaml: get(Request::GetConfigYaml),
            recent_logs: &extra_ui_logs,
            extra_sections: &[
                ("platform_network", &snapshot),
                ("mobile_network_policy", &policy),
            ],
        });
        Ok(flight_recorder::redact(&bundle))
    }
    pub fn shutdown(&self) {
        if !self.stopped.swap(true, Ordering::AcqRel) {
            self.runtime.block_on(self.client.shutdown());
            system_dns::clear_platform_resolvers();
            network_evidence::set_platform_network_snapshot(None);
        }
    }
}
impl Drop for MobileEngine {
    fn drop(&mut self) {
        self.shutdown()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dodo_bridge::control::{CloudRuleInfo, DnsLogEntry};

    #[test]
    fn maps_authenticated_cloud_rules_and_dns_provenance() {
        let cloud = cloud_snapshot(Response::CloudRules {
            sync_cloud: true,
            connected: true,
            authenticated: true,
            server: Some("edge.test:443".into()),
            revision: u64::MAX,
            rules: vec![CloudRuleInfo {
                kind: "DOMAIN-SUFFIX".into(),
                payload: "example.org".into(),
                policy: "Proxy".into(),
            }],
        })
        .unwrap();
        assert!(cloud.sync_cloud && cloud.connected && cloud.authenticated);
        assert_eq!(cloud.server_endpoint.as_deref(), Some("edge.test:443"));
        assert_eq!(cloud.revision, u64::MAX);
        assert_eq!(
            cloud.rules,
            [MobileRuleItem {
                kind: "DOMAIN-SUFFIX".into(),
                payload: "example.org".into(),
                policy: "Proxy".into(),
            }]
        );

        let entry: DnsLogEntry = serde_json::from_value(serde_json::json!({
            "name": "api.example.org", "suffix": "example.org", "ip": "192.0.2.1",
            "outbound": "PROXY", "via_tunnel": true, "upstream": "", "via": "",
            "hits": 1, "last_unix": 0, "rule_source": "cloud",
            "matched_rule": "DOMAIN-SUFFIX,example.org"
        }))
        .unwrap();
        let hit = MobileDnsHit::from(entry);
        assert_eq!(hit.rule_source.as_deref(), Some("cloud"));
        assert_eq!(
            hit.matched_rule.as_deref(),
            Some("DOMAIN-SUFFIX,example.org")
        );
    }
}
