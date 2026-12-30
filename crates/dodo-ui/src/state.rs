//! Fine-grained reactive UI state for Dodo Plus (strictly real `dodo-client` control-socket features).

use crate::client::{ClientBridge, PrefSaveKind, RequestTag, WorkerEvent};
use crate::i18n::{Locale, format_bytes, format_speed};
pub use crate::rules::{DnsOutboundFilter, RuleSourceFilter};
use crate::rules::{
    RuleKind, RulePolicy, RuleSource, UiRule, draft_bypass_domestic, draft_global_proxy,
    remote_from_profile_yaml, rules_from_config_yaml, rules_to_clash_yaml_with_sync,
    sync_cloud_from_config_yaml, username_from_profile_yaml, validate_sync_cloud_yaml,
};
use dodo_bridge::control::{CloudRuleInfo, ControlRequest, ControlResponse, DatapathHealth, DnsLogEntry};
pub use dodo_bridge::control::ProfileSummary;
use dodo_core::Mode;
use dodo_core::capacity::ClientCapacity;
use dodo_core::profile::TransportMode;
use oxiview::ReactiveError;
use oxiview::style::AppearanceMode;
use oxiview::{Signal, signal};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::time::{Duration, Instant};

/// Top-level navigation tabs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MainTab {
    #[default]
    Status,
    Rules,
    Advanced,
    Settings,
}

/// Visual vs. YAML editor sub-view on the Rules screen.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RulesSubTab {
    #[default]
    Visual,
    Yaml,
}

/// Settings sub-navigation sections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SettingsSection {
    #[default]
    TransportCapacity,
    ProfileSystem,
}

/// Real diagnostic tools wired in the desktop client (`path`, `ping`, `dns` only).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DiagTool {
    #[default]
    Path,
    Ping,
    Dns,
}

/// Connection lifecycle state derived from `get_status`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConnState {
    #[default]
    NoConfig,
    Disconnected,
    Connecting,
    Connected,
    Holding,
    Stale,
    Error,
}

impl ConnState {
    pub(crate) fn can_disconnect(self) -> bool {
        match self {
            Self::Connected | Self::Connecting | Self::Holding => true,
            Self::NoConfig | Self::Disconnected | Self::Error | Self::Stale => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Latency {
    Millis(u64),
    Timeout,
    ControlUnavailable,
    Failed,
}

/// One UI log entry shown in the Core Live Console.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiLogEntry {
    pub id: u64,
    pub timestamp: String,
    pub level: LogLevel,
    pub module: LogModule,
    pub message: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LogLevel {
    #[default]
    Info,
    Warning,
    Error,
    Debug,
}

impl LogLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warning => "WARNING",
            Self::Error => "ERROR",
            Self::Debug => "DEBUG",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LogModule {
    #[default]
    Core,
    Tun,
    Dns,
    Proxy,
    Rule,
}

impl LogModule {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Core => "CORE",
            Self::Tun => "TUN",
            Self::Dns => "DNS",
            Self::Proxy => "PROXY",
            Self::Rule => "RULE",
        }
    }
}

/// Structured result of `trace_path`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathTraceView {
    pub target: String,
    pub delivery: String,
    pub outbound: String,
    pub ip: Option<String>,
    pub country: Option<String>,
    pub rule: Option<String>,
    pub rule_source: Option<String>,
    pub dns_via: Option<String>,
    pub elapsed_ms: u64,
    pub error: Option<String>,
}

/// Pending platform action requested by a UI button (processed by `WindowHost`).
#[derive(Clone, Debug)]
pub enum PlatformIntent {
    CopyText(String),
    PickProfileYaml,
    SaveDiagnosticBundle(String),
}

/// Compiler feedback shown in the YAML Rules sidebar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YamlFeedback {
    pub ok: bool,
    pub message: String,
    compiled: bool,
}

// Status samples arrive at different intervals in the foreground and in the tray.
#[derive(Clone, Copy)]
struct TrafficSample {
    at: Instant,
    uptime: Duration,
    up: u64,
    down: u64,
}

// The worker returns requests in order. A failed transport/vault operation may
// have committed, so wait for an authoritative catalog before unlocking writes.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum ProfileRefresh {
    #[default]
    Idle,
    AwaitingCatalog,
    AwaitingPrefs,
    RetryOnPoll,
}

/// Complete reactive model owned by the window thread.
#[derive(Clone)]
pub struct AppModel {
    pub bridge: ClientBridge,
    pub dark: Signal<bool>,
    pub appearance: Signal<AppearanceMode>,
    pub tab: Signal<MainTab>,
    pub locale: Signal<Locale>,
    pub viewport_width: Signal<f64>,

    // Connection & live metrics
    pub conn_state: Signal<ConnState>,
    pub routing_mode: Signal<Mode>,
    pub endpoint: Signal<Option<String>>,
    pub protocol_label: Signal<String>,
    pub tun_name: Signal<Option<String>>,
    pub latency: Signal<Option<Latency>>,
    poll_failures: Rc<std::cell::Cell<u8>>,
    pub latency_testing: Signal<bool>,
    pub want_connected: Signal<bool>,
    pub last_error: Signal<Option<String>>,
    pub uptime_secs: Signal<u64>,
    pub dl_kibs: Signal<f64>,
    pub ul_kibs: Signal<f64>,
    pub dl_history: Signal<Vec<f64>>,
    pub ul_history: Signal<Vec<f64>>,
    pub datapath: Signal<Option<DatapathHealth>>,
    pub client_version: Signal<String>,
    prev_bytes: Rc<RefCell<Option<TrafficSample>>>,

    // Rules
    pub rules_subtab: Signal<RulesSubTab>,
    pub rules: Signal<Vec<UiRule>>,
    pub sync_cloud: Signal<bool>,
    pub cloud_authenticated: Signal<bool>,
    pub cloud_server: Signal<Option<String>>,
    pub cloud_revision: Signal<u64>,
    pub cloud_rules: Signal<Vec<CloudRuleInfo>>,
    pub rule_source_filter: Signal<RuleSourceFilter>,
    pub dns_outbound_filter: Signal<DnsOutboundFilter>,
    pub rule_search: Signal<String>,
    pub new_rule_kind: Signal<RuleKind>,
    pub new_rule_payload: Signal<String>,
    pub new_rule_policy: Signal<RulePolicy>,
    pub yaml_text: Signal<String>,
    pub yaml_feedback: Signal<Option<YamlFeedback>>,

    // Advanced: DNS hit log, Network Toolbox, Core Logs, Diagnostic Bundle
    pub dns_entries: Signal<Vec<DnsLogEntry>>,
    pub dns_rule_count: Signal<u32>,
    pub dns_rule_soft: Signal<u32>,
    pub dns_rule_max: Signal<u32>,
    pub dns_search: Signal<String>,
    pub dns_err: Signal<Option<String>>,
    pub diag_tool: Signal<DiagTool>,
    pub diag_host: Signal<String>,
    pub diag_running: Signal<bool>,
    pub path_trace: Signal<Option<PathTraceView>>,
    pub diag_output: Signal<Vec<String>>,
    pub logs: Signal<Vec<UiLogEntry>>,
    pub log_auto_scroll: Signal<bool>,
    pub log_level_filter: Signal<Option<LogLevel>>,
    pub log_module_filter: Signal<Option<LogModule>>,
    pub log_search: Signal<String>,
    pub bundle_open: Signal<bool>,
    pub bundle_busy: Signal<bool>,
    pub bundle_text: Signal<String>,
    pub bundle_status: Signal<Option<String>>,
    next_log_id: Rc<RefCell<u64>>,

    // Settings
    pub settings_section: Signal<SettingsSection>,
    pub transport_mode: Signal<TransportMode>,
    pub tcp_available: Signal<bool>,
    pub active_transport_label: Signal<String>,
    pub tcp_channels_choice: Signal<String>,
    pub tcp_channels_custom: Signal<String>,
    pub tcp_server_max: Signal<Option<u32>>,
    pub tcp_effective: Signal<u32>,
    pub tcp_reserved: Signal<u32>,
    pub transport_msg: Signal<Option<String>>,

    pub cap_proxy_flows: Signal<String>,
    pub cap_proxy_queue: Signal<String>,
    pub cap_proxy_budget: Signal<String>,
    pub cap_main_queue: Signal<String>,
    pub cap_main_budget: Signal<String>,
    pub cap_stream_win: Signal<String>,
    pub cap_conn_win: Signal<String>,
    pub capacity_msg: Signal<Option<String>>,

    pub profiles: Signal<Vec<ProfileSummary>>,
    pub profile_name: Signal<String>,
    pub profile_busy: Signal<bool>,
    profile_refresh: Rc<std::cell::Cell<ProfileRefresh>>,
    pub profile_yaml: Signal<String>,
    loaded_profile_yaml: Rc<RefCell<String>>,
    pub profile_msg: Signal<Option<String>>,
    pub auth_user: Signal<String>,
    pub auth_pass: Signal<String>,
    pub has_password: Signal<bool>,
    pub auth_msg: Signal<Option<String>>,
    pub flush_dns_on_start: Signal<bool>,
    pub flush_dns_msg: Signal<Option<String>>,

    // Platform intent queue consumed by WindowHost::flush_platform
    pub platform_intents: Rc<RefCell<VecDeque<PlatformIntent>>>,
}

impl AppModel {
    pub fn new(bridge: ClientBridge, dark_initial: bool) -> Result<Self, ReactiveError> {
        let appearance_init = if dark_initial {
            AppearanceMode::Dark
        } else {
            AppearanceMode::Light
        };
        Ok(Self {
            bridge,
            dark: signal(dark_initial)?,
            appearance: signal(appearance_init)?,
            tab: signal(MainTab::Status)?,
            locale: signal(Locale::Zh)?,
            viewport_width: signal(1180.0)?,
            conn_state: signal(ConnState::NoConfig)?,
            routing_mode: signal(Mode::Rule)?,
            endpoint: signal(None)?,
            protocol_label: signal(String::from("Dodo"))?,
            tun_name: signal(None)?,
            latency: signal(None)?,
            poll_failures: Rc::default(),
            latency_testing: signal(false)?,
            want_connected: signal(false)?,
            last_error: signal(None)?,
            uptime_secs: signal(0)?,
            dl_kibs: signal(0.0)?,
            ul_kibs: signal(0.0)?,
            dl_history: signal(vec![0.0; 30])?,
            ul_history: signal(vec![0.0; 30])?,
            datapath: signal(None)?,
            client_version: signal(dodo_core::VERSION.to_string())?,
            prev_bytes: Rc::new(RefCell::new(None)),

            rules_subtab: signal(RulesSubTab::Visual)?,
            rules: signal(Vec::new())?,
            sync_cloud: signal(true)?,
            cloud_authenticated: signal(false)?,
            cloud_server: signal(None)?,
            cloud_revision: signal(0)?,
            cloud_rules: signal(Vec::new())?,
            rule_source_filter: signal(RuleSourceFilter::All)?,
            dns_outbound_filter: signal(DnsOutboundFilter::All)?,
            rule_search: signal(String::new())?,
            new_rule_kind: signal(RuleKind::DomainSuffix)?,
            new_rule_payload: signal(String::new())?,
            new_rule_policy: signal(RulePolicy::Proxy)?,
            yaml_text: signal(rules_to_clash_yaml_with_sync(&[], Mode::Rule, true))?,
            yaml_feedback: signal(None)?,

            dns_entries: signal(Vec::new())?,
            dns_rule_count: signal(0)?,
            dns_rule_soft: signal(80)?,
            dns_rule_max: signal(100)?,
            dns_search: signal(String::new())?,
            dns_err: signal(None)?,
            diag_tool: signal(DiagTool::Path)?,
            diag_host: signal(String::from("cursor.sh"))?,
            diag_running: signal(false)?,
            path_trace: signal(None)?,
            diag_output: signal(Vec::new())?,
            logs: signal(Vec::new())?,
            log_auto_scroll: signal(true)?,
            log_level_filter: signal(None)?,
            log_module_filter: signal(None)?,
            log_search: signal(String::new())?,
            bundle_open: signal(false)?,
            bundle_busy: signal(false)?,
            bundle_text: signal(String::new())?,
            bundle_status: signal(None)?,
            next_log_id: Rc::new(RefCell::new(1)),

            settings_section: signal(SettingsSection::TransportCapacity)?,
            transport_mode: signal(TransportMode::Quic)?,
            tcp_available: signal(false)?,
            active_transport_label: signal(String::from("—"))?,
            tcp_channels_choice: signal(String::from("auto"))?,
            tcp_channels_custom: signal(String::from("4"))?,
            tcp_server_max: signal(None)?,
            tcp_effective: signal(0)?,
            tcp_reserved: signal(0)?,
            transport_msg: signal(None)?,

            cap_proxy_flows: signal(String::new())?,
            cap_proxy_queue: signal(String::new())?,
            cap_proxy_budget: signal(String::new())?,
            cap_main_queue: signal(String::new())?,
            cap_main_budget: signal(String::new())?,
            cap_stream_win: signal(String::new())?,
            cap_conn_win: signal(String::new())?,
            capacity_msg: signal(None)?,

            profiles: signal(vec![])?,
            profile_name: signal(String::new())?,
            profile_busy: signal(false)?,
            profile_refresh: Rc::default(),
            profile_yaml: signal(String::new())?,
            loaded_profile_yaml: Rc::default(),
            profile_msg: signal(None)?,
            auth_user: signal(String::new())?,
            auth_pass: signal(String::new())?,
            has_password: signal(false)?,
            auth_msg: signal(None)?,
            flush_dns_on_start: signal(true)?,
            flush_dns_msg: signal(None)?,

            platform_intents: Rc::new(RefCell::new(VecDeque::new())),
        })
    }

    /// Populates realistic representative runtime state for headless rendering/tests.
    pub fn seed_headless_snapshot(&self) {
        if self.bridge.is_live() {
            return;
        }
        let _ = self.client_version.set(format!("v{}", dodo_core::PKG_VERSION));
        let _ = self.conn_state.set(ConnState::Connected);
        let _ = self.routing_mode.set(Mode::Rule);
        let _ = self.endpoint.set(Some("hk.dodo.plus:4433".into()));
        let _ = self.protocol_label.set("HTTP/3".into());
        let _ = self.tun_name.set(Some("utun4".into()));
        let _ = self.latency.set(Some(Latency::Millis(18)));
        let _ = self.uptime_secs.set(5058);
        let _ = self.dl_kibs.set(3480.0);
        let _ = self.ul_kibs.set(312.0);
        let _ = self.dl_history.set(vec![
            420.0, 680.0, 910.0, 1240.0, 1180.0, 1650.0, 2120.0, 1980.0, 2400.0, 2850.0, 2600.0,
            2950.0, 3100.0, 3420.0, 2980.0, 3250.0, 3600.0, 3390.0, 3120.0, 3540.0, 3810.0, 3450.0,
            3290.0, 3680.0, 3520.0, 3410.0, 3720.0, 3590.0, 3460.0, 3480.0,
        ]);
        let _ = self.ul_history.set(vec![
            90.0, 120.0, 145.0, 180.0, 160.0, 210.0, 260.0, 240.0, 290.0, 310.0, 275.0, 295.0,
            320.0, 340.0, 285.0, 305.0, 330.0, 315.0, 290.0, 325.0, 350.0, 318.0, 300.0, 335.0,
            322.0, 310.0, 340.0, 328.0, 315.0, 312.0,
        ]);
        let _ = self.datapath.set(Some(DatapathHealth {
            fd_open: Some(142),
            fd_soft: 2048,
            fd_hard: 4096,
            proxy_flows: 38,
            proxy_flows_max: 240,
            proxy_budget_used: 2_516_582,
            proxy_budget_total: 16 * 1024 * 1024,
            main_budget_used: 131_072,
            main_budget_total: 1024 * 1024,
            main_queued: 0,
            ..Default::default()
        }));

        let mut rules = draft_bypass_domestic();
        rules[0].payload = "cursor.sh".into();
        let _ = self.cloud_server.set(self.endpoint.get().unwrap_or_default());
        let _ = self.cloud_authenticated.set(true);
        let _ = self.cloud_revision.set(12);
        let _ = self.cloud_rules.set(
            ["baidu.com", "qq.com"]
                .into_iter()
                .map(|domain| CloudRuleInfo {
                    kind: "DOMAIN-SUFFIX".into(),
                    payload: domain.into(),
                    policy: "Direct".into(),
                })
                .collect(),
        );
        let _ = self
            .yaml_text
            .set(rules_to_clash_yaml_with_sync(&rules, Mode::Rule, true));
        let _ = self.rules.set(rules);
        self.compile_feedback();
        let _ = self.dns_entries.set(vec![
            DnsLogEntry {
                rule_source: Some("custom".into()),
                matched_rule: Some("DOMAIN-SUFFIX,cursor.sh".into()),
                name: "api2.cursor.sh".into(),
                suffix: "cursor.sh".into(),
                ip: "18.233.55.148".into(),
                country: Some("US".into()),
                outbound: "TUNNEL".into(),
                via_tunnel: true,
                upstream: "8.8.8.8:53".into(),
                via: "capture:8.8.8.8:53".into(),
                hits: 14,
                last_unix: 0,
                pinned_suffix: None,
                pinned_outbound: None,
            },
            DnsLogEntry {
                rule_source: Some("cloud".into()),
                matched_rule: Some("DOMAIN-SUFFIX,baidu.com".into()),
                name: "www.baidu.com".into(),
                suffix: "baidu.com".into(),
                ip: "180.101.50.188".into(),
                country: Some("CN".into()),
                outbound: "DIRECT".into(),
                via_tunnel: false,
                upstream: "192.168.0.101:53".into(),
                via: "direct:192.168.0.101:53".into(),
                hits: 6,
                last_unix: 0,
                pinned_suffix: None,
                pinned_outbound: None,
            },
        ]);
        let _ = self.dns_rule_count.set(2);
        let _ = self.path_trace.set(Some(PathTraceView {
            target: "cursor.sh".into(),
            delivery: "TUNNEL".into(),
            outbound: "TUNNEL".into(),
            ip: Some("18.233.55.148".into()),
            country: Some("US".into()),
            rule: Some("DOMAIN-SUFFIX,cursor.sh".into()),
            rule_source: Some("custom".into()),
            dns_via: Some("capture:8.8.8.8:53".into()),
            elapsed_ms: 14,
            error: None,
        }));
        self.push_log(LogLevel::Info, LogModule::Core, "Connected via HTTP/3 (utun4)");
        self.push_log(
            LogLevel::Info,
            LogModule::Rule,
            "path cursor.sh -> TUNNEL 18.233.55.148 (DOMAIN-SUFFIX)",
        );
        let _ = self.tcp_available.set(true);
        let _ = self.active_transport_label.set("HTTP/3".into());
        let _ = self
            .profile_yaml
            .set("kind: client\nremote: hk.dodo.plus:4433\ntls:\n  mode: inline\nauth:\n  username: alice\n".into());
        let _ = self.profiles.set(
            [("香港 · 工作", "hk"), ("新加坡", "sg"), ("东京 · 备用", "jp")]
                .into_iter()
                .map(|(name, region)| ProfileSummary {
                    id: region.into(),
                    name: name.into(),
                    remote: format!("{region}.dodo.plus:4433"),
                    active: region == "hk",
                })
                .collect(),
        );
        let _ = self.profile_name.set("香港 · 工作".into());
        let _ = self.auth_user.set("alice".into());
        let _ = self.has_password.set(true);
    }

    pub fn push_log(&self, level: LogLevel, module: LogModule, message: impl Into<String>) {
        let mut id_ref = self.next_log_id.borrow_mut();
        let id = *id_ref;
        *id_ref += 1;
        let secs = self.uptime_secs.get().unwrap_or(0);
        let entry = UiLogEntry {
            id,
            timestamp: crate::i18n::format_uptime(secs),
            level,
            module,
            message: message.into(),
        };
        let mut list = self.logs.get().unwrap_or_default();
        list.push(entry);
        if list.len() > 500 {
            let drain = list.len() - 500;
            list.drain(0..drain);
        }
        let _ = self.logs.set(list);
    }

    pub fn request_initial_sync(&self) {
        self.bridge.send(RequestTag::ListProfiles, ControlRequest::ListProfiles);
        // Restore this user's credentials before displaying service status.
        #[cfg(windows)]
        self.bridge
            .send(RequestTag::InitialProfile, ControlRequest::GetProfile);
        self.bridge
            .send(RequestTag::InitialStatus, ControlRequest::GetStatus);
        #[cfg(unix)]
        self.bridge
            .send(RequestTag::InitialProfile, ControlRequest::GetProfile);
        self.bridge
            .send(RequestTag::InitialConfig, ControlRequest::GetConfigYaml);
        self.bridge
            .send(RequestTag::InitialCloudRules, ControlRequest::GetCloudRules);
        self.bridge
            .send(RequestTag::InitialPrefs, ControlRequest::GetPrefs);
        self.bridge
            .send(RequestTag::PollDnsLog, ControlRequest::GetDnsLog);
    }

    fn sample_traffic(&self, at: Instant, up: u64, down: u64) {
        let mut prev = self.prev_bytes.borrow_mut();
        let mut uptime = Duration::from_secs(self.uptime_secs.get().unwrap_or(0));
        if let Some(last) = *prev {
            let elapsed = at.saturating_duration_since(last.at);
            // Coalesce back-to-back status responses from an action and a scheduled poll.
            if elapsed < Duration::from_millis(100) {
                return;
            }
            uptime = last.uptime.saturating_add(elapsed);
            let _ = self.uptime_secs.set_if_changed(uptime.as_secs());
            let divisor = 1024.0 * elapsed.as_secs_f64();
            let ul = up.saturating_sub(last.up) as f64 / divisor;
            let dl = down.saturating_sub(last.down) as f64 / divisor;
            let _ = self.ul_kibs.set(ul);
            let _ = self.dl_kibs.set(dl);
            for (history, rate) in [(self.dl_history, dl), (self.ul_history, ul)] {
                let mut samples = history.get().unwrap_or_else(|_| vec![0.0; 30]);
                if !samples.is_empty() {
                    samples.remove(0);
                }
                samples.push(rate);
                let _ = history.set(samples);
            }
        }
        *prev = Some(TrafficSample { at, uptime, up, down });
    }

    pub fn poll_tick(&self, poll_dns: bool) {
        self.bridge
            .send(RequestTag::PollStatus, ControlRequest::GetStatus);
        self.bridge
            .send(RequestTag::PollCloudRules, ControlRequest::GetCloudRules);
        if poll_dns && self.tab.get().unwrap_or(MainTab::Status) == MainTab::Advanced {
            self.bridge.send(RequestTag::PollDnsLog, ControlRequest::GetDnsLog);
        }
    }

    pub fn toggle_connect(&self) {
        let state = self.conn_state.get().unwrap_or(ConnState::NoConfig);
        match state {
            ConnState::Connected | ConnState::Holding => self.disconnect(),
            ConnState::Connecting => {}
            ConnState::Stale if cfg!(unix) => {}
            ConnState::Disconnected | ConnState::Error | ConnState::NoConfig | ConnState::Stale => {
                self.connect();
            }
        }
    }

    pub(crate) fn connect(&self) {
        if self.profile_busy.get().unwrap_or(false) {
            return;
        }
        let _ = self.conn_state.set(ConnState::Connecting);
        self.bridge.send(RequestTag::Connect, ControlRequest::Connect);
        self.push_log(LogLevel::Info, LogModule::Core, "Connecting to Dodo server…");
    }

    pub(crate) fn disconnect(&self) {
        self.bridge.send(RequestTag::Disconnect, ControlRequest::Disconnect);
        self.push_log(LogLevel::Warning, LogModule::Core, "Disconnecting tunnel…");
    }

    pub fn set_mode(&self, mode: Mode) {
        if self.profile_busy.get().unwrap_or(false) {
            return;
        }
        let _ = self.routing_mode.set_if_changed(mode);
        self.bridge.send(RequestTag::SetMode, ControlRequest::SetMode { mode });
        self.push_log(LogLevel::Info, LogModule::Rule, format!("Mode -> {mode:?}"));
    }

    pub fn probe_latency(&self) {
        if matches!(self.conn_state.get(), Ok(ConnState::Stale)) {
            let _ = self.latency.set(Some(Latency::ControlUnavailable));
            return;
        }
        if self.latency_testing.get().unwrap_or(false) {
            return;
        }
        if self.conn_state.get().unwrap_or(ConnState::NoConfig) != ConnState::Connected {
            return;
        }
        let _ = self.latency_testing.set(true);
        self.bridge.send(
            RequestTag::IcmpLatency,
            ControlRequest::DebugIcmpProbe {
                dst: "1.1.1.1".into(),
            },
        );
    }

    pub fn add_rule_from_form(&self) {
        if self.profile_busy.get().unwrap_or(false) {
            return;
        }
        let kind = self.new_rule_kind.get().unwrap_or(RuleKind::DomainSuffix);
        let raw_payload = self.new_rule_payload.get().unwrap_or_default();
        let payload = if kind == RuleKind::Match {
            "*".to_string()
        } else {
            raw_payload.trim().to_string()
        };
        if payload.is_empty() {
            return;
        }
        let policy = self.new_rule_policy.get().unwrap_or(RulePolicy::Proxy);
        let mut current = self.rules.get().unwrap_or_default();
        let duplicate = current.iter().any(|r| {
            r.kind == kind && r.payload.eq_ignore_ascii_case(&payload)
        });
        if duplicate {
            self.push_log(
                LogLevel::Warning,
                LogModule::Rule,
                format!("Duplicate rule skipped: {}, {}", kind.as_tag(), payload),
            );
            return;
        }

        let item = UiRule {
            id: format!(
                "r-custom-{}",
                current
                    .iter()
                    .filter_map(|r| r.id.strip_prefix("r-custom-")?.parse::<usize>().ok())
                    .max()
                    .unwrap_or(0)
                    + 1
            ),
            kind,
            payload: payload.clone(),
            policy,
        };
        if let Some(match_idx) = current.iter().position(|r| r.kind == RuleKind::Match) {
            current.insert(match_idx, item);
        } else {
            current.push(item);
        }
        let mode = self.routing_mode.get().unwrap_or(Mode::Rule);
        let yaml = rules_to_clash_yaml_with_sync(&current, mode, self.sync_cloud.get().unwrap_or(true));
        let _ = self.yaml_feedback.set(None);
        let _ = self.rules.set(current);
        let _ = self.yaml_text.set(yaml.clone());
        let _ = self.new_rule_payload.set(String::new());
        self.bridge.send(RequestTag::PutConfigYaml, ControlRequest::PutConfigYaml { yaml });
        self.push_log(
            LogLevel::Info,
            LogModule::Rule,
            format!("Added rule {}, {} -> {}", kind.as_tag(), payload, policy.as_clash()),
        );
    }

    pub fn delete_rule(&self, id: &str) {
        if self.profile_busy.get().unwrap_or(false) {
            return;
        }
        let mut current = self.rules.get().unwrap_or_default();
        let Some(index) = current.iter().position(|r| r.id == id) else {
            return;
        };
        current.remove(index);
        let mode = self.routing_mode.get().unwrap_or(Mode::Rule);
        let yaml = rules_to_clash_yaml_with_sync(&current, mode, self.sync_cloud.get().unwrap_or(true));
        let _ = self.yaml_feedback.set(None);
        let _ = self.rules.set(current);
        let _ = self.yaml_text.set(yaml.clone());
        self.bridge.send(RequestTag::PutConfigYaml, ControlRequest::PutConfigYaml { yaml });
        self.push_log(LogLevel::Info, LogModule::Rule, format!("Removed rule {id}"));
    }

    fn update_sync_cloud(&self, enabled: bool) {
        if !self.sync_cloud.set_if_changed(enabled).unwrap_or(false) {
            return;
        }
        // Keep unsaved editor changes and comments when a switch or remote update arrives.
        let yaml = self.yaml_text.get().unwrap_or_default();
        let mut updated = String::new();
        let mut found = false;
        for line in yaml.split_inclusive('\n') {
            if let Some((key, value)) = line.split_once(':')
                && matches!(key.trim_end(), "sync-cloud" | "sync_cloud")
            {
                updated.push_str(&format!("sync-cloud: {enabled}"));
                if let Some((_, comment)) = value.split_once('#') {
                    updated.push_str(" #");
                    updated.push_str(comment);
                } else if line.ends_with('\n') {
                    updated.push('\n');
                }
                found = true;
            } else {
                updated.push_str(line);
            }
        }
        if !found {
            let start = if yaml.starts_with("---\n") { 4 } else { 0 };
            updated.insert_str(start, &format!("sync-cloud: {enabled}\n"));
        }
        let _ = self.yaml_text.set_if_changed(updated);
    }

    pub fn set_sync_cloud(&self, enabled: bool) {
        if self.profile_busy.get().unwrap_or(false) {
            return;
        }
        self.update_sync_cloud(enabled);
        let _ = self.yaml_feedback.set(None);
        self.bridge.send(
            RequestTag::SetSyncCloud { enabled },
            ControlRequest::SetSyncCloud { enabled },
        );
        let loc = self.locale.get().unwrap_or_default();
        self.push_log(
            LogLevel::Info,
            LogModule::Rule,
            format!("{} sync-cloud: {enabled}", loc.pick("请求设置", "Requested")),
        );
    }

    fn compile_feedback(&self) {
        let count = self.rules.with(Vec::len).unwrap_or_default();
        let cloud = self.cloud_rules.with(Vec::len).unwrap_or_default();
        let rev = self.cloud_revision.get().unwrap_or_default();
        let zh = self.locale.get().unwrap_or_default() == Locale::Zh;
        let mut message = if zh {
            format!("编译成功！已加载 {count} 条自定义规则。")
        } else {
            format!("Compiled {count} custom rules.")
        };
        if self.sync_cloud.get().unwrap_or(true) && cloud > 0 {
            message.push_str(&if zh {
                format!("已合并 {cloud} 条云端域名规则（rev #{rev}）。")
            } else {
                format!(" Merged {cloud} cloud domain rules (rev #{rev}).")
            });
        }
        let _ = self.yaml_feedback.set_if_changed(Some(YamlFeedback {
            ok: true,
            compiled: true,
            message,
        }));
    }

    pub fn sync_visual_to_yaml(&self) {
        let current = self.rules.get().unwrap_or_default();
        let mode = self.routing_mode.get().unwrap_or(Mode::Rule);
        let yaml = rules_to_clash_yaml_with_sync(&current, mode, self.sync_cloud.get().unwrap_or(true));
        let _ = self.yaml_text.set(yaml);
        let loc = self.locale.get().unwrap_or(Locale::Zh);
        let _ = self.yaml_feedback.set(Some(YamlFeedback {
            compiled: false,
            ok: true,
            message: loc
                .pick("已从可视化表同步 YAML 配置。", "Synced YAML from visual rule table.")
                .into(),
        }));
    }

    pub fn apply_yaml_rules(&self) {
        if self.profile_busy.get().unwrap_or(false) {
            return;
        }
        let yaml = self.yaml_text.get().unwrap_or_default();
        let loc = self.locale.get().unwrap_or(Locale::Zh);
        let Ok(enabled) = validate_sync_cloud_yaml(&yaml) else {
            let _ = self.yaml_feedback.set(Some(YamlFeedback {
                compiled: false,
                ok: false,
                message: loc
                    .pick(
                        "YAML 无效，请检查语法并将 sync-cloud 设为 true 或 false。",
                        "Invalid YAML. Check syntax and set sync-cloud to true or false.",
                    )
                    .into(),
            }));
            return;
        };
        if !yaml.lines().any(|l| l.trim() == "rules:") {
            let _ = self.yaml_feedback.set(Some(YamlFeedback {
                compiled: false,
                ok: false,
                message: loc
                    .pick("语法错误：缺少必填根节点 rules:。", "Syntax error: missing required 'rules:' block.")
                    .into(),
            }));
            return;
        }
        let parsed = rules_from_config_yaml(&yaml);
        if parsed.is_empty() {
            let _ = self.yaml_feedback.set(Some(YamlFeedback {
                compiled: false,
                ok: false,
                message: loc
                    .pick("未解析到任何规则。", "No rules parsed from YAML.")
                    .into(),
            }));
            return;
        }
        if self.bridge.is_live() {
            let _ = self.yaml_feedback.set(None);
            self.bridge.send(
                RequestTag::ApplyYaml { yaml: yaml.clone() },
                ControlRequest::PutConfigYaml { yaml },
            );
        } else {
            let _ = self.rules.set(parsed);
            let _ = self.sync_cloud.set(enabled);
            self.compile_feedback();
        }
    }

    pub fn load_draft_rules(&self, global: bool) {
        let draft = if global {
            draft_global_proxy()
        } else {
            draft_bypass_domestic()
        };
        let mode = self.routing_mode.get().unwrap_or(Mode::Rule);
        let yaml = rules_to_clash_yaml_with_sync(&draft, mode, self.sync_cloud.get().unwrap_or(true));
        let _ = self.yaml_feedback.set(None);
        let _ = self.yaml_text.set(yaml);
        self.push_log(
            LogLevel::Info,
            LogModule::Rule,
            "Loaded sample draft into YAML editor (not pushed until Apply)",
        );
    }

    pub fn run_diagnostics(&self) {
        let host = self.diag_host.get().unwrap_or_default().trim().to_string();
        if host.is_empty() || self.diag_running.get().unwrap_or(false) {
            return;
        }
        let tool = self.diag_tool.get().unwrap_or(DiagTool::Path);
        let _ = self.diag_running.set(true);
        let _ = self.path_trace.set(None);
        match tool {
            DiagTool::Path => {
                let _ = self.diag_output.set(vec![format!("PATH TRACE {host}")]);
                self.bridge
                    .send(RequestTag::DiagPath, ControlRequest::TracePath { target: host });
            }
            DiagTool::Dns => {
                let _ = self.diag_output.set(vec![format!("DNS RESOLVE {host}")]);
                self.bridge.send(
                    RequestTag::DiagDns { host: host.clone() },
                    ControlRequest::ResolveDns {
                        name: host,
                        system: true,
                    },
                );
            }
            DiagTool::Ping => {
                let _ = self.diag_output.set(vec![format!("PING {host}")]);
                if host.parse::<std::net::Ipv4Addr>().is_ok() {
                    self.bridge.send(
                        RequestTag::DiagPing {
                            target: host.clone(),
                        },
                        ControlRequest::DebugIcmpProbe { dst: host },
                    );
                } else {
                    self.bridge.send(
                        RequestTag::DiagPingResolve { host: host.clone() },
                        ControlRequest::ResolveDns {
                            name: host,
                            system: true,
                        },
                    );
                }
            }
        }
    }

    pub fn pin_dns_domain(&self, suffix: String, outbound: &'static str) {
        if self.profile_busy.get().unwrap_or(false) {
            return;
        }
        self.bridge.send(
            RequestTag::PinDomain {
                suffix: suffix.clone(),
                outbound: outbound.into(),
            },
            ControlRequest::PinDomain {
                suffix,
                outbound: outbound.into(),
            },
        );
    }

    pub fn clear_dns_log(&self) {
        self.bridge
            .send(RequestTag::ClearDnsLog, ControlRequest::ClearDnsLog);
    }

    pub fn open_diagnostic_bundle(&self) {
        let _ = self.bundle_open.set(true);
        let _ = self.bundle_busy.set(true);
        let _ = self.bundle_status.set(None);
        let _ = self.bundle_text.set(String::new());
        let recent: Vec<String> = self
            .logs
            .get()
            .unwrap_or_default()
            .into_iter()
            .map(|l| {
                format!(
                    "[{}] [{}] {} {}",
                    l.timestamp,
                    l.module.as_str(),
                    l.level.as_str(),
                    l.message
                )
            })
            .collect();
        self.bridge.collect_bundle(recent);
    }

    pub fn save_transport_prefs(&self) {
        if self.profile_busy.get().unwrap_or(false) {
            return;
        }
        let mode = self.transport_mode.get().unwrap_or(TransportMode::Quic);
        let flush = self.flush_dns_on_start.get().unwrap_or(true);
        let choice = self.tcp_channels_choice.get().unwrap_or_else(|_| "auto".into());
        let custom = self.tcp_channels_custom.get().unwrap_or_default();
        let tcp_channels = if choice == "auto" {
            None
        } else if choice == "custom" {
            match custom.trim().parse::<u32>() {
                Ok(n) if (1..=64).contains(&n) => Some(n),
                _ => {
                    let loc = self.locale.get().unwrap_or(Locale::Zh);
                    let _ = self.transport_msg.set(Some(
                        loc.pick("请输入 1–64 的整数。", "Enter an integer from 1 to 64.")
                            .into(),
                    ));
                    return;
                }
            }
        } else {
            choice.parse::<u32>().ok()
        };
        let mut cap = self.build_capacity_from_inputs().unwrap_or_default();
        cap.tcp_channels = tcp_channels;
        self.bridge.send(
            RequestTag::SetPrefs {
                kind: PrefSaveKind::Transport,
            },
            ControlRequest::SetPrefs {
                flush_dns_on_start: flush,
                transport_mode: Some(mode),
                capacity: Some(cap),
            },
        );
    }

    pub fn save_capacity_prefs(&self) {
        if self.profile_busy.get().unwrap_or(false) {
            return;
        }
        let loc = self.locale.get().unwrap_or(Locale::Zh);
        let mut cap = match self.build_capacity_from_inputs() {
            Ok(c) => c,
            Err(err) => {
                let _ = self.capacity_msg.set(Some(err));
                return;
            }
        };
        if let Err(err) = cap.validate() {
            let _ = self.capacity_msg.set(Some(err.to_string()));
            return;
        }
        let choice = self.tcp_channels_choice.get().unwrap_or_else(|_| "auto".into());
        cap.tcp_channels = if choice == "auto" {
            None
        } else if choice == "custom" {
            self.tcp_channels_custom.get().unwrap_or_default().trim().parse().ok()
        } else {
            choice.parse().ok()
        };
        let flush = self.flush_dns_on_start.get().unwrap_or(true);
        let mode = self.transport_mode.get().unwrap_or(TransportMode::Quic);
        let _ = self
            .capacity_msg
            .set(Some(loc.pick("保存中…", "Saving…").into()));
        self.bridge.send(
            RequestTag::SetPrefs {
                kind: PrefSaveKind::Capacity,
            },
            ControlRequest::SetPrefs {
                flush_dns_on_start: flush,
                transport_mode: Some(mode),
                capacity: Some(cap),
            },
        );
    }

    pub fn reset_capacity_auto(&self) {
        let _ = self.cap_proxy_flows.set(String::new());
        let _ = self.cap_proxy_queue.set(String::new());
        let _ = self.cap_proxy_budget.set(String::new());
        let _ = self.cap_main_queue.set(String::new());
        let _ = self.cap_main_budget.set(String::new());
        let _ = self.cap_stream_win.set(String::new());
        let _ = self.cap_conn_win.set(String::new());
        let _ = self.capacity_msg.set(None);
    }

    fn build_capacity_from_inputs(&self) -> Result<ClientCapacity, String> {
        let parse_opt = |sig: &Signal<String>, name: &str| -> Result<Option<u32>, String> {
            let raw = sig.get().unwrap_or_default();
            let t = raw.trim();
            if t.is_empty() {
                return Ok(None);
            }
            t.parse::<u32>()
                .map(Some)
                .map_err(|_| format!("{name}: invalid integer"))
        };
        Ok(ClientCapacity {
            tcp_channels: None,
            proxy_flows: parse_opt(&self.cap_proxy_flows, "proxy_flows")?,
            proxy_queue_packets: parse_opt(&self.cap_proxy_queue, "proxy_queue_packets")?,
            proxy_budget_mib: parse_opt(&self.cap_proxy_budget, "proxy_budget_mib")?,
            main_queue_packets: parse_opt(&self.cap_main_queue, "main_queue_packets")?,
            main_budget_mib: parse_opt(&self.cap_main_budget, "main_budget_mib")?,
            stream_window_kib: parse_opt(&self.cap_stream_win, "stream_window_kib")?,
            connection_window_mib: parse_opt(&self.cap_conn_win, "connection_window_mib")?,
        })
    }

    fn refresh_after_profile_change(&self, catalog: Option<Vec<ProfileSummary>>) {
        self.profile_refresh.set(if catalog.is_some() {
            ProfileRefresh::AwaitingPrefs
        } else {
            ProfileRefresh::AwaitingCatalog
        });
        let _ = self.profile_busy.set(self.bridge.is_live());
        let profiles = catalog.unwrap_or_default();
        let active = profiles.iter().find(|p| p.active);
        let _ = self.endpoint.set(active.map(|p| p.remote.clone()));
        let _ = self.profile_name.set(active.map(|p| p.name.clone()).unwrap_or_default());
        let _ = self.profiles.set_if_changed(profiles);
        let _ = self.auth_user.set(String::new());
        let _ = self.auth_pass.set(String::new());
        let _ = self.has_password.set(false);
        let _ = self.auth_msg.set(None);
        self.loaded_profile_yaml.borrow_mut().clear();
        let _ = self.profile_yaml.set(String::new());
        let _ = self.latency.set(None);
        let _ = self.cloud_rules.set(vec![]);
        let _ = self.rules.set(vec![]);
        let _ = self.yaml_text.set(String::new());
        let _ = self.last_error.set(None);
        self.request_initial_sync();
    }

    fn change_profile(&self, tag: RequestTag, request: ControlRequest) {
        if self.profile_busy.get().unwrap_or(false) {
            return;
        }
        if self.want_connected.get().unwrap_or(false)
            || self.conn_state.get().unwrap_or_default().can_disconnect()
        {
            let loc = self.locale.get().unwrap_or(Locale::Zh);
            let _ = self.profile_msg.set(Some(
                loc.pick("请先断开连接，再管理配置。", "Disconnect before managing profiles.").into(),
            ));
            return;
        }
        let _ = self.profile_busy.set(self.bridge.is_live());
        let _ = self.profile_msg.set(None);
        self.bridge.send(tag, request);
    }

    pub fn switch_profile(&self, id: String) {
        self.change_profile(RequestTag::SelectProfile, ControlRequest::SelectProfile { id });
    }

    pub fn delete_profile(&self, id: String) {
        self.change_profile(RequestTag::DeleteProfile, ControlRequest::DeleteProfile { id });
    }

    pub fn import_profile_yaml(&self) {
        self.save_profile(None);
    }

    pub fn update_profile_yaml(&self) {
        if let Some(profile) = self.profiles.get().unwrap_or_default().iter().find(|p| p.active) {
            self.save_profile(Some(profile.id.clone()));
        }
    }

    fn save_profile(&self, id: Option<String>) {
        let yaml = self.profile_yaml.get().unwrap_or_default();
        let trimmed = yaml.trim().to_string();
        if trimmed.is_empty() {
            let loc = self.locale.get().unwrap_or(Locale::Zh);
            let _ = self.profile_msg.set(Some(
                loc.pick("请先粘贴或选择客户端 Profile YAML。", "Paste or choose a client Profile YAML first.")
                    .into(),
            ));
            return;
        }
        let name = self.profile_name.get().unwrap_or_default();
        // A name-only update must not restore an outdated rules snapshot from
        // the editor. Read after all queued rule edits, without touching drafts.
        if let Some(id) = &id
            && yaml == *self.loaded_profile_yaml.borrow()
        {
            self.change_profile(
                RequestTag::RulesForProfileUpdate { id: id.clone(), name },
                ControlRequest::GetConfigYaml,
            );
            return;
        }
        self.change_profile(
            if id.is_some() { RequestTag::UpdateProfile } else { RequestTag::ImportProfile },
            ControlRequest::SaveProfile { id, name, yaml: trimmed },
        );
    }

    fn finish_profile_update(
        &self,
        id: String,
        name: String,
        response: Result<ControlResponse, String>,
    ) -> Result<(), String> {
        let loc = self.locale.get().unwrap_or_default();
        let draft = self.profile_yaml.get().unwrap_or_default();
        if draft != *self.loaded_profile_yaml.borrow()
            || self.profile_name.get().unwrap_or_default() != name
            || !self.profiles.with(|ps| ps.iter().any(|p| p.active && p.id == id)).unwrap_or(false)
        {
            return Err(loc.pick("配置已变更，请检查后重新保存。", "Profile changed. Review and save again.").into());
        }
        let rules = match response? {
            ControlResponse::ConfigYaml { yaml } => yaml,
            ControlResponse::Error { message, .. } => return Err(message),
            _ => return Err(loc.pick("无法读取最新规则。", "Could not read the latest rules.").into()),
        };
        let mut profile = dodo_core::ClientProfile::from_yaml_str(&draft).map_err(|e| e.to_string())?;
        profile.rules = Some(dodo_core::parse_config_yaml(&rules).map_err(|e| e.to_string())?);
        let yaml = dodo_core::client_profile_to_yaml(&profile).map_err(|e| e.to_string())?;
        self.change_profile(
            RequestTag::UpdateProfile,
            ControlRequest::SaveProfile { id: Some(id), name, yaml },
        );
        Ok(())
    }

    pub fn save_credentials(&self) {
        if self.profile_busy.get().unwrap_or(false) {
            return;
        }
        let user = self.auth_user.get().unwrap_or_default().trim().to_string();
        let pass = self.auth_pass.get().unwrap_or_default();
        if user.is_empty() || pass.is_empty() {
            let loc = self.locale.get().unwrap_or(Locale::Zh);
            let _ = self.auth_msg.set(Some(
                loc.pick("请填写用户名和密码。", "Username and password are required.")
                    .into(),
            ));
            return;
        }
        self.bridge.send(
            RequestTag::SetCredentials {
                username: user.clone(),
            },
            ControlRequest::SetCredentials {
                username: user,
                password: pass,
                #[cfg(windows)]
                session_token: None,
                #[cfg(windows)]
                expected_profile_target: None,
            },
        );
    }

    pub fn toggle_flush_dns(&self, on: bool) {
        if self.profile_busy.get().unwrap_or(false) {
            return;
        }
        let _ = self.flush_dns_on_start.set(on);
        let mode = self.transport_mode.get().unwrap_or(TransportMode::Quic);
        self.bridge.send(
            RequestTag::SetPrefs {
                kind: PrefSaveKind::FlushDns,
            },
            ControlRequest::SetPrefs {
                flush_dns_on_start: on,
                transport_mode: Some(mode),
                capacity: None,
            },
        );
    }

    pub fn purge_ui_state(&self) {
        self.bridge
            .send(RequestTag::Disconnect, ControlRequest::Disconnect);
        let _ = self.conn_state.set(ConnState::NoConfig);
        let _ = self.endpoint.set(None);
        let _ = self.tun_name.set(None);
        let _ = self.latency.set(None);
        let _ = self.uptime_secs.set(0);
        *self.prev_bytes.borrow_mut() = None;
        let _ = self.dl_kibs.set(0.0);
        let _ = self.ul_kibs.set(0.0);
        self.push_log(
            LogLevel::Warning,
            LogModule::Core,
            "Cleared UI endpoint state; disk files in ~/.config/dodo-plus/ untouched.",
        );
    }

    pub fn queue_platform(&self, intent: PlatformIntent) {
        self.platform_intents.borrow_mut().push_back(intent);
    }

    /// Processes all pending responses delivered from the background socket worker.
    pub fn drain_worker_events(&self) -> bool {
        let events = self.bridge.drain_events();
        if events.is_empty() {
            return false;
        }
        for evt in events {
            match evt {
                WorkerEvent::BundleReady(res) => {
                    let _ = self.bundle_busy.set(false);
                    match res {
                        Ok(report) => {
                            let _ = self.bundle_text.set(report);
                            self.push_log(LogLevel::Info, LogModule::Core, "Diagnostic bundle collected");
                        }
                        Err(err) => {
                            let _ = self.bundle_status.set(Some(err.clone()));
                            self.push_log(LogLevel::Error, LogModule::Core, format!("Bundle failed: {err}"));
                        }
                    }
                }
                WorkerEvent::Response {
                    tag,
                    elapsed_ms,
                    result,
                } => self.handle_response(tag, elapsed_ms, result.map(|r| *r)),
            }
        }
        true
    }

    pub(crate) fn handle_response(&self, tag: RequestTag, elapsed_ms: u64, res: Result<ControlResponse, String>) {
        let loc = self.locale.get().unwrap_or(Locale::Zh);
        if matches!(
            tag,
            RequestTag::Connect
                | RequestTag::Reconnect
                | RequestTag::Disconnect
                | RequestTag::PutConfigYaml
                | RequestTag::ApplyYaml { .. }
                | RequestTag::SetSyncCloud { .. }
        ) {
            self.bridge
                .send(RequestTag::PollCloudRules, ControlRequest::GetCloudRules);
        }
        if let RequestTag::RulesForProfileUpdate { id, name } = tag {
            let _ = self.profile_busy.set(false);
            if let Err(message) = self.finish_profile_update(id, name, res) {
                let _ = self.profile_msg.set(Some(message));
            }
            return;
        }
        let profile_change = matches!(
            tag,
            RequestTag::ImportProfile | RequestTag::UpdateProfile
                | RequestTag::SelectProfile | RequestTag::DeleteProfile
        );
        if profile_change {
            match &res {
                // The service can commit before a Windows vault operation or IPC reply fails.
                Err(_) => self.refresh_after_profile_change(None),
                Ok(ControlResponse::Profiles { .. }) => {}
                // A definite service rejection leaves the draft available for correction.
                Ok(_) => { let _ = self.profile_busy.set(false); }
            }
        } else if matches!(tag, RequestTag::InitialPrefs) {
            match self.profile_refresh.get() {
                ProfileRefresh::AwaitingPrefs => {
                    self.profile_refresh.set(ProfileRefresh::Idle);
                    let _ = self.profile_busy.set(false);
                }
                ProfileRefresh::AwaitingCatalog => {
                    self.profile_refresh.set(ProfileRefresh::RetryOnPoll);
                }
                _ => {}
            }
        } else if matches!(tag, RequestTag::PollStatus)
            && matches!(&res, Ok(ControlResponse::Status { .. }))
            && self.profile_refresh.get() == ProfileRefresh::RetryOnPoll
        {
            self.refresh_after_profile_change(None);
        }
        if let Err(message) | Ok(ControlResponse::Error { message, .. }) = &res {
            if profile_change || (matches!(tag, RequestTag::ListProfiles)
                && self.profile_refresh.get() == ProfileRefresh::Idle)
            {
                let _ = self.profile_msg.set(Some(message.clone()));
            }
            match tag {
                RequestTag::ApplyYaml { .. } => {
                    let _ = self.yaml_feedback.set(Some(YamlFeedback {
                        ok: false,
                        compiled: false,
                        message: message.clone(),
                    }));
                }
                RequestTag::PutConfigYaml => self
                    .bridge
                    .send(RequestTag::GetConfigYaml, ControlRequest::GetConfigYaml),
                RequestTag::SetSyncCloud { enabled } => self.update_sync_cloud(!enabled),
                RequestTag::PollCloudRules => return,
                _ => {}
            }
        }
        if matches!(tag, RequestTag::PollStatus) && !matches!(res, Ok(ControlResponse::Status { .. })) {
            let failures = self.poll_failures.get();
            self.poll_failures.set(failures.saturating_add(1));
            if failures == 2 {
                // A missing service requires an explicit click to start on Windows.
                let next = if cfg!(windows)
                    && !matches!(
                        self.conn_state.get(),
                        Ok(ConnState::Connected | ConnState::Holding)
                    ) {
                    ConnState::Error
                } else {
                    ConnState::Stale
                };
                let _ = self.conn_state.set(next);
                *self.prev_bytes.borrow_mut() = None;
                self.push_log(
                    LogLevel::Warning,
                    LogModule::Core,
                    loc.pick(
                        "状态轮询失败，吞吐数据已暂停",
                        "Status polling failed, throughput updates paused",
                    ),
                );
            }
            return;
        }
        match res {
            Err(err) => {
                match tag {
                    RequestTag::PollStatus | RequestTag::PollDnsLog => {}
                    RequestTag::IcmpLatency => {
                        let _ = self.latency_testing.set(false);
                        let _ = self.latency.set(Some(Latency::ControlUnavailable));
                    }
                    RequestTag::DiagPath
                    | RequestTag::DiagPing { .. }
                    | RequestTag::DiagPingResolve { .. }
                    | RequestTag::DiagDns { .. } => {
                        let _ = self.diag_running.set(false);
                        let mut out = self.diag_output.get().unwrap_or_default();
                        out.push(format!("{} ({err})", loc.control_unavailable()));
                        let _ = self.diag_output.set(out);
                    }
                    RequestTag::SetCredentials { .. } => {
                        let _ = self.auth_msg.set(Some(err.clone()));
                    }
                    RequestTag::SetPrefs { kind } => match kind {
                        PrefSaveKind::Transport => {
                            let _ = self.transport_msg.set(Some(err.clone()));
                        }
                        PrefSaveKind::Capacity => {
                            let _ = self.capacity_msg.set(Some(err.clone()));
                        }
                        PrefSaveKind::FlushDns => {
                            let _ = self.flush_dns_msg.set(Some(err.clone()));
                        }
                    },
                    RequestTag::Connect => {
                        let _ = self.conn_state.set(ConnState::Error);
                        let _ = self.last_error.set(Some(err.clone()));
                    }
                    _ => {}
                }
                if !matches!(tag, RequestTag::PollStatus | RequestTag::PollDnsLog) {
                    self.push_log(LogLevel::Error, LogModule::Core, err);
                }
            }
            Ok(ControlResponse::Error { code, message }) => {
                if code == dodo_bridge::control::ERR_NO_PROFILE {
                    let _ = self.conn_state.set(ConnState::NoConfig);
                } else if matches!(tag, RequestTag::Connect) {
                    let _ = self.conn_state.set(ConnState::Error);
                    let _ = self.last_error.set(Some(message.clone()));
                }
                match tag {
                    RequestTag::IcmpLatency => {
                        let _ = self.latency_testing.set(false);
                        let _ = self.latency.set(Some(if code == "icmp_timeout" {
                            Latency::Timeout
                        } else {
                            Latency::Failed
                        }));
                    }
                    RequestTag::DiagPath
                    | RequestTag::DiagPing { .. }
                    | RequestTag::DiagPingResolve { .. }
                    | RequestTag::DiagDns { .. } => {
                        let _ = self.diag_running.set(false);
                        let mut out = self.diag_output.get().unwrap_or_default();
                        if code == "icmp_timeout" {
                            out.push(loc.pick("超时", "Timeout").into());
                        } else {
                            out.push(format!("error ({code}): {message}"));
                        }
                        let _ = self.diag_output.set(out);
                    }
                    RequestTag::SetCredentials { .. } => {
                        let _ = self.auth_msg.set(Some(message.clone()));
                    }
                    RequestTag::SetPrefs { kind } => match kind {
                        PrefSaveKind::Transport => {
                            let _ = self.transport_msg.set(Some(message.clone()));
                        }
                        PrefSaveKind::Capacity => {
                            let _ = self.capacity_msg.set(Some(message.clone()));
                        }
                        PrefSaveKind::FlushDns => {
                            let _ = self.flush_dns_msg.set(Some(message.clone()));
                        }
                    },
                    _ => {}
                }
                self.push_log(LogLevel::Error, LogModule::Core, format!("{code}: {message}"));
            }
            Ok(ControlResponse::Status {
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
            }) => {
                if self.poll_failures.replace(0) >= 3 {
                    self.push_log(
                        LogLevel::Info,
                        LogModule::Core,
                        loc.pick("状态更新已恢复", "Status updates resumed"),
                    );
                }
                let _ = self.routing_mode.set_if_changed(mode);
                let _ = self.want_connected.set_if_changed(want_connected);
                let _ = self.last_error.set(last_error.clone());
                let _ = self.tun_name.set(tun_name);
                if server.is_some() {
                    let _ = self.endpoint.set(server);
                }
                if !version.is_empty() {
                    let _ = self.client_version.set_if_changed(version);
                }
                // A profile can suggest a different username than this user's vault.
                let restored =
                    cfg!(windows) && has_password && !self.has_password.get().unwrap_or(false);
                if let Some(u) = username.filter(|s| !s.is_empty())
                    && (restored || self.auth_user.get().unwrap_or_default().is_empty())
                {
                    let _ = self.auth_user.set(u);
                }
                let _ = self.has_password.set_if_changed(has_password);

                let proto = match (transport.protocol.as_deref(), transport.active) {
                    (Some("h3"), _) => "HTTP/3".to_string(),
                    (Some("dodo/0"), _) => "QUIC (dodo/0)".to_string(),
                    (_, Some(TransportMode::TlsTcp)) => "HTTP/2 / TLS".to_string(),
                    (_, Some(TransportMode::Quic)) => "QUIC".to_string(),
                    _ => "Dodo".to_string(),
                };
                let _ = self.protocol_label.set_if_changed(proto.clone());
                let _ = self
                    .active_transport_label
                    .set_if_changed(if connected { proto } else { "—".into() });
                let _ = self
                    .tcp_effective
                    .set_if_changed(if connected { transport.data_channels } else { 0 });
                let _ = self
                    .tcp_reserved
                    .set_if_changed(if connected { transport.reserved_channels } else { 0 });
                let server_max = if connected && transport.active == Some(TransportMode::TlsTcp) {
                    Some(
                        datapath
                            .capacity
                            .as_ref()
                            .map_or(0, |c| c.peer_tcp_channels),
                    )
                } else {
                    None
                };
                let _ = self.tcp_server_max.set_if_changed(server_max);
                let _ = self.datapath.set(Some(datapath));

                let next_state = if state == "holding" {
                    ConnState::Holding
                } else if connected {
                    ConnState::Connected
                } else if want_connected {
                    ConnState::Connecting
                } else if !profile_loaded && self.endpoint.get().unwrap_or(None).is_none() {
                    ConnState::NoConfig
                } else if last_error.is_some() {
                    ConnState::Error
                } else {
                    ConnState::Disconnected
                };
                let _ = self.conn_state.set_if_changed(next_state);

                if connected {
                    self.sample_traffic(Instant::now(), bytes_up, bytes_down);
                } else {
                    *self.prev_bytes.borrow_mut() = None;
                    let _ = self.dl_kibs.set(0.0);
                    let _ = self.ul_kibs.set(0.0);
                    let _ = self.uptime_secs.set(0);
                }
            }
            Ok(ControlResponse::State {
                mode,
                connected,
                tun_name,
                want_connected,
                ..
            }) => {
                let _ = self.routing_mode.set_if_changed(mode);
                let _ = self.want_connected.set_if_changed(want_connected);
                if tun_name.is_some() {
                    let _ = self.tun_name.set(tun_name);
                }
                if connected {
                    let _ = self.conn_state.set_if_changed(ConnState::Connected);
                    self.bridge.send(RequestTag::PollStatus, ControlRequest::GetStatus);
                } else if matches!(tag, RequestTag::Disconnect) {
                    let _ = self.conn_state.set_if_changed(ConnState::Disconnected);
                }
            }
            Ok(ControlResponse::Profiles { profiles, .. }) => {
                if profile_change {
                    self.refresh_after_profile_change(Some(profiles));
                    let message = match tag {
                        RequestTag::SelectProfile => loc.pick("配置已切换。", "Profile selected."),
                        RequestTag::UpdateProfile => loc.pick("配置已更新。", "Profile updated."),
                        RequestTag::DeleteProfile => loc.pick("配置已删除。", "Profile removed."),
                        _ => loc.pick("配置已导入。", "Profile imported."),
                    };
                    let _ = self.profile_msg.set(Some(message.into()));
                } else {
                    let active = profiles.iter().find(|p| p.active);
                    if self.profile_refresh.get() == ProfileRefresh::AwaitingCatalog {
                        self.profile_refresh.set(ProfileRefresh::AwaitingPrefs);
                        let _ = self.endpoint.set(active.map(|p| p.remote.clone()));
                    }
                    let _ = self.profile_name.set(active.map(|p| p.name.clone()).unwrap_or_default());
                    let _ = self.profiles.set_if_changed(profiles);
                }
            }
            Ok(ControlResponse::ProfileYaml { yaml, .. }) => {
                if !yaml.trim().is_empty() {
                    if let Some(remote) = remote_from_profile_yaml(&yaml) {
                        let _ = self.endpoint.set(Some(remote));
                    }
                    if let Some(user) = username_from_profile_yaml(&yaml)
                        && self.auth_user.get().unwrap_or_default().is_empty() {
                            let _ = self.auth_user.set(user);
                        }
                    if let Some(active) = self.profiles.get().unwrap_or_default().iter().find(|p| p.active) {
                        let _ = self.profile_name.set(active.name.clone());
                    }
                    // Legacy profiles may still carry inline secrets. Do not
                    // duplicate them into a second profile through the editor.
                    let yaml = if let Ok(mut profile) = dodo_core::ClientProfile::from_yaml_str(&yaml)
                        && (profile.auth.password.is_some() || profile.auth.session_token.is_some())
                    {
                        profile.auth.password = None;
                        profile.auth.session_token = None;
                        dodo_core::client_profile_to_yaml(&profile).unwrap_or_default()
                    } else {
                        yaml
                    };
                    self.loaded_profile_yaml.replace(yaml.clone());
                    let _ = self.profile_yaml.set(yaml);
                }
            }
            Ok(ControlResponse::CloudRules {
                sync_cloud,
                connected,
                authenticated,
                server,
                revision,
                rules,
            }) => {
                if let RequestTag::SetSyncCloud { enabled } = tag
                    && enabled != sync_cloud
                {
                    self.push_log(
                        LogLevel::Warning,
                        LogModule::Rule,
                        loc.pick(
                            "客户端未应用 sync-cloud 设置。",
                            "Client did not apply sync-cloud.",
                        ),
                    );
                }
                self.update_sync_cloud(sync_cloud);
                let _ = self
                    .cloud_authenticated
                    .set_if_changed(connected && authenticated);
                let _ = self.cloud_server.set_if_changed(server);
                let _ = self.cloud_revision.set_if_changed(revision);
                let _ = self.cloud_rules.set_if_changed(rules);
                if self
                    .yaml_feedback
                    .get()
                    .ok()
                    .flatten()
                    .is_some_and(|fb| fb.compiled)
                {
                    self.compile_feedback();
                }
            }
            Ok(ControlResponse::ConfigYaml { yaml }) => {
                if !yaml.trim().is_empty() {
                    let parsed = rules_from_config_yaml(&yaml);
                    let mode = self.routing_mode.get().unwrap_or(Mode::Rule);
                    let enabled = sync_cloud_from_config_yaml(&yaml);
                    let _ = self.sync_cloud.set_if_changed(enabled);
                    let normalized = rules_to_clash_yaml_with_sync(&parsed, mode, enabled);
                    let _ = self.yaml_feedback.set(None);
                    let _ = self.rules.set(parsed);
                    let _ = self.yaml_text.set(normalized);
                }
            }
            Ok(ControlResponse::Prefs {
                flush_dns_on_start,
                transport_mode,
                tcp_available,
                capacity,
            }) => {
                let _ = self.flush_dns_on_start.set_if_changed(flush_dns_on_start);
                let _ = self.transport_mode.set_if_changed(transport_mode);
                let _ = self.tcp_available.set_if_changed(tcp_available);
                match capacity.tcp_channels {
                    None => {
                        let _ = self.tcp_channels_choice.set("auto".into());
                    }
                    Some(n) if [1, 2, 4, 8, 16, 32, 64].contains(&n) => {
                        let _ = self.tcp_channels_choice.set(n.to_string());
                        let _ = self.tcp_channels_custom.set(n.to_string());
                    }
                    Some(n) => {
                        let _ = self.tcp_channels_choice.set("custom".into());
                        let _ = self.tcp_channels_custom.set(n.to_string());
                    }
                }
                let set_opt = |sig: &Signal<String>, v: Option<u32>| {
                    let _ = sig.set(v.map_or_else(String::new, |n| n.to_string()));
                };
                set_opt(&self.cap_proxy_flows, capacity.proxy_flows);
                set_opt(&self.cap_proxy_queue, capacity.proxy_queue_packets);
                set_opt(&self.cap_proxy_budget, capacity.proxy_budget_mib);
                set_opt(&self.cap_main_queue, capacity.main_queue_packets);
                set_opt(&self.cap_main_budget, capacity.main_budget_mib);
                set_opt(&self.cap_stream_win, capacity.stream_window_kib);
                set_opt(&self.cap_conn_win, capacity.connection_window_mib);

                if let RequestTag::SetPrefs { kind } = tag {
                    match kind {
                        PrefSaveKind::Transport => {
                            let _ = self.transport_msg.set(Some(
                                loc.pick("已保存，下次连接生效。", "Saved. Applies on next connection.")
                                    .into(),
                            ));
                        }
                        PrefSaveKind::Capacity => {
                            let _ = self.capacity_msg.set(Some(
                                loc.pick("已保存，下次连接时应用。", "Saved. Applies on next connection.")
                                    .into(),
                            ));
                        }
                        PrefSaveKind::FlushDns => {
                            let _ = self
                                .flush_dns_msg
                                .set(Some(loc.pick("已保存", "Saved").into()));
                        }
                    }
                }
            }
            Ok(ControlResponse::DnsLog {
                entries,
                domain_rule_count,
                domain_rule_soft,
                domain_rule_max,
            }) => {
                let _ = self.dns_entries.set(entries);
                let _ = self.dns_rule_count.set_if_changed(domain_rule_count);
                let _ = self.dns_rule_soft.set_if_changed(domain_rule_soft);
                let _ = self.dns_rule_max.set_if_changed(domain_rule_max);
                let _ = self.dns_err.set(None);
            }
            Ok(ControlResponse::PinResult {
                suffix,
                outbound,
                domain_rule_count,
                domain_rule_soft,
                domain_rule_max,
            }) => {
                let _ = self.dns_rule_count.set_if_changed(domain_rule_count);
                let _ = self.dns_rule_soft.set_if_changed(domain_rule_soft);
                let _ = self.dns_rule_max.set_if_changed(domain_rule_max);
                self.push_log(
                    LogLevel::Info,
                    LogModule::Rule,
                    format!("Pinned DOMAIN-SUFFIX {suffix} -> {outbound}"),
                );
                self.bridge.send(RequestTag::PollDnsLog, ControlRequest::GetDnsLog);
                self.bridge
                    .send(RequestTag::GetConfigYaml, ControlRequest::GetConfigYaml);
            }
            Ok(ControlResponse::PathTrace {
                target,
                delivery,
                outbound,
                ip,
                country,
                rule_kind,
                rule_source,
                rule,
                dns_via,
                elapsed_ms: ms,
                error,
                ..
            }) => {
                let _ = self.diag_running.set(false);
                let rule_desc = match (rule_kind, rule) {
                    // Engine explanations may already include the directive or native kind.
                    (Some(k), Some(r)) if !r.contains(',') && !r.starts_with(&format!("{k}:")) => {
                        Some(format!("{k},{r}"))
                    }
                    (Some(_), Some(r)) => Some(r),
                    (None, Some(r)) => Some(r),
                    (Some(k), None) => Some(k),
                    _ => None,
                };
                let lines = vec![
                    format!("PATH TRACE {target} -> {delivery} ({outbound})"),
                    format!("  IP: {}  GeoIP: {}", ip.as_deref().unwrap_or("—"), country.as_deref().unwrap_or("—")),
                    format!("  DNS: {}", dns_via.as_deref().unwrap_or("—")),
                    format!(
                        "  Rule: [{}] {}",
                        RuleSource::from_rpc(rule_source.as_deref(), false).label(Locale::En),
                        rule_desc.as_deref().unwrap_or("—")
                    ),
                    format!("  Elapsed: {ms} ms"),
                ];
                let _ = self.diag_output.set(lines);
                let _ = self.path_trace.set(Some(PathTraceView {
                    target: target.clone(),
                    delivery,
                    outbound: outbound.clone(),
                    ip,
                    country,
                    rule: rule_desc,
                    rule_source,
                    dns_via,
                    elapsed_ms: ms,
                    error,
                }));
                self.push_log(LogLevel::Info, LogModule::Rule, format!("path {target} -> {outbound}"));
            }
            Ok(ControlResponse::DnsResult { name, ip, via }) => match tag {
                RequestTag::DiagDns { .. } => {
                    let _ = self.diag_running.set(false);
                    let via_s = via.unwrap_or_else(|| "udp".into());
                    let _ = self.diag_output.set(vec![
                        format!("{name}.  IN  A  {ip}"),
                        format!(";; via: {via_s}"),
                    ]);
                    self.push_log(LogLevel::Info, LogModule::Dns, format!("resolve {name} -> {ip}"));
                }
                RequestTag::DiagPingResolve { host } => {
                    let mut out = self.diag_output.get().unwrap_or_default();
                    out.push(format!("Resolved {host} -> {ip}"));
                    let _ = self.diag_output.set(out);
                    self.bridge.send(
                        RequestTag::DiagPing { target: ip.clone() },
                        ControlRequest::DebugIcmpProbe { dst: ip },
                    );
                }
                _ => {}
            },
            Ok(ControlResponse::Injected { .. }) => match tag {
                RequestTag::IcmpLatency => {
                    let _ = self.latency_testing.set(false);
                    let _ = self.latency.set(Some(Latency::Millis(elapsed_ms.max(1))));
                }
                RequestTag::DiagPing { target } => {
                    let _ = self.diag_running.set(false);
                    let mut out = self.diag_output.get().unwrap_or_default();
                    let ms = elapsed_ms.max(1);
                    out.push(format!("Reply from {target}: icmp_seq=1 time={ms} ms"));
                    let _ = self.diag_output.set(out);
                    self.push_log(LogLevel::Info, LogModule::Core, format!("ICMP {target} {ms}ms"));
                }
                _ => {}
            },
            Ok(ControlResponse::Ok) => match tag {
                RequestTag::ApplyYaml { yaml } => {
                    let _ = self.rules.set(rules_from_config_yaml(&yaml));
                    let _ = self.sync_cloud.set_if_changed(sync_cloud_from_config_yaml(&yaml));
                    self.compile_feedback();
                }
                RequestTag::SetCredentials { username } => {
                    let _ = self.auth_pass.set(String::new());
                    let _ = self.has_password.set(true);
                    let _ = self.auth_msg.set(Some(
                        loc.pick("凭据已保存。", "Credentials saved.").into(),
                    ));
                    self.push_log(
                        LogLevel::Info,
                        LogModule::Core,
                        format!("Saved credentials for {username}"),
                    );
                }
                _ => {}
            },
            Ok(_) => {}
        }
    }

    pub fn format_live_rates(&self) -> (String, String) {
        (
            format_speed(self.ul_kibs.get().unwrap_or(0.0)),
            format_speed(self.dl_kibs.get().unwrap_or(0.0)),
        )
    }

    pub fn datapath_alerts(&self) -> Vec<(bool, String)> {
        let loc = self.locale.get().unwrap_or(Locale::Zh);
        let Some(health) = self.datapath.get().unwrap_or(None) else {
            return Vec::new();
        };
        let mut alerts = Vec::new();
        let want = self.want_connected.get().unwrap_or(false);
        let state = self.conn_state.get().unwrap_or(ConnState::NoConfig);
        if want && state == ConnState::Disconnected {
            alerts.push((
                true,
                loc.pick(
                    "仍想保持隧道，但数据面已断开。",
                    "Tunnel desired, but datapath is disconnected.",
                )
                .to_string(),
            ));
        }
        let fd_r = health
            .fd_open
            .filter(|_| health.fd_soft > 0)
            .map_or(0.0, |o| o as f64 / health.fd_soft as f64);
        if health.fd_pressure || fd_r >= 0.8 {
            alerts.push((
                true,
                loc.pick(
                    "FD 已超过软限 80%，可能触发 EMFILE / 隧道掉线。",
                    "FD usage >= 80% of soft limit; EMFILE risk.",
                )
                .to_string(),
            ));
        } else if fd_r >= 0.5 {
            alerts.push((
                false,
                loc.pick("FD 占用过半软限，留意长稳泄漏。", "FD usage above 50% of soft limit.")
                    .to_string(),
            ));
        }
        let emfile = health.udp_nat_emfile + health.tcp_connect_emfile;
        if emfile > 0 {
            alerts.push((
                true,
                if loc == Locale::Zh {
                    format!("已累计 {emfile} 次 EMFILE（UDP NAT 或 TCP connect）。")
                } else {
                    format!("{emfile} EMFILE errors recorded.")
                },
            ));
        }
        let flow_r = if health.proxy_flows_max > 0 {
            health.proxy_flows as f64 / health.proxy_flows_max as f64
        } else {
            0.0
        };
        if flow_r >= 0.9 {
            alerts.push((
                true,
                if loc == Locale::Zh {
                    format!("TCP 流槽接近当前 {} 上限，新连接会被拒。", health.proxy_flows_max)
                } else {
                    format!("TCP flow slots near cap ({}).", health.proxy_flows_max)
                },
            ));
        }
        if health.proxy_packet_drops > 0 {
            alerts.push((
                false,
                if loc == Locale::Zh {
                    format!("PROXY 队列丢包 {} 次。", health.proxy_packet_drops)
                } else {
                    format!("{} PROXY queue packet drops.", health.proxy_packet_drops)
                },
            ));
        }
        if health.main_packet_drops > 0 {
            alerts.push((
                false,
                if loc == Locale::Zh {
                    format!("主泵丢包 {} 次。", health.main_packet_drops)
                } else {
                    format!("{} main pump packet drops.", health.main_packet_drops)
                },
            ));
        }
        if let Some(err) = self.last_error.get().unwrap_or(None) {
            alerts.push((false, err));
        }
        alerts
    }

    pub fn format_gauge_values(health: &DatapathHealth) -> [(String, f64); 4] {
        let fd_val = match (health.fd_open, health.fd_soft) {
            (Some(o), s) if s > 0 => (format!("{o} / {s}"), o as f64 / s as f64),
            _ => ("—".into(), 0.0),
        };
        let flow_pct = if health.proxy_flows_max > 0 {
            health.proxy_flows as f64 / health.proxy_flows_max as f64
        } else {
            0.0
        };
        let flow_val = (
            format!("{} / {}", health.proxy_flows, health.proxy_flows_max),
            flow_pct,
        );
        let p_pct = if health.proxy_budget_total > 0 {
            health.proxy_budget_used as f64 / health.proxy_budget_total as f64
        } else {
            0.0
        };
        let p_val = (
            format!(
                "{} / {}",
                format_bytes(health.proxy_budget_used),
                format_bytes(health.proxy_budget_total)
            ),
            p_pct,
        );
        let m_pct = {
            let b = if health.main_budget_total > 0 {
                health.main_budget_used as f64 / health.main_budget_total as f64
            } else {
                0.0
            };
            let cap_q = health
                .capacity
                .as_ref()
                .map_or(256, |c| c.main_queue_packets)
                .max(1);
            b.max(health.main_queued as f64 / cap_q as f64)
        };
        let m_val = (
            format!(
                "{} / {} · q {}",
                format_bytes(health.main_budget_used),
                format_bytes(health.main_budget_total),
                health.main_queued
            ),
            m_pct,
        );
        [fd_val, flow_val, p_val, m_val]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_poll_interval_preserves_rates_and_uptime() {
        let _tree = oxiview::UiTree::new().unwrap();
        let model = AppModel::new(ClientBridge::offline(), false).unwrap();
        let start = Instant::now();
        model.sample_traffic(start, 0, 0);
        model.sample_traffic(start + Duration::from_secs(2), 2048, 4096);
        assert_eq!(model.ul_kibs.get().unwrap(), 1.0);
        assert_eq!(model.dl_kibs.get().unwrap(), 2.0);
        model.sample_traffic(start + Duration::from_secs(3), 3072, 6144);
        assert_eq!(model.dl_kibs.get().unwrap(), 2.0);
        assert_eq!(model.uptime_secs.get().unwrap(), 3);
    }

    #[test]
    fn stale_status_and_probe_errors_recover_independently() {
        let _tree = oxiview::UiTree::new().unwrap();
        let model = AppModel::new(ClientBridge::offline(), false).unwrap();
        model.conn_state.set(ConnState::Connected).unwrap();
        for _ in 0..2 {
            model.handle_response(RequestTag::PollStatus, 1, Err("socket missing".into()));
        }
        assert_eq!(model.conn_state.get().unwrap(), ConnState::Connected);
        let before = model.logs.get().unwrap().len();
        for _ in 0..4 {
            model.handle_response(RequestTag::PollStatus, 1, Err("socket missing".into()));
        }
        assert_eq!(model.conn_state.get().unwrap(), ConnState::Stale);
        assert_eq!(model.logs.get().unwrap().len(), before + 1);
        let status = serde_json::from_value(serde_json::json!({
            "op":"status", "connected":true, "mode":"rule", "profile_loaded":true
        }))
        .unwrap();
        model.handle_response(RequestTag::PollStatus, 1, Ok(status));
        assert_eq!(model.conn_state.get().unwrap(), ConnState::Connected);
        assert_eq!(model.logs.get().unwrap().len(), before + 2);
        model.handle_response(RequestTag::IcmpLatency, 1, Err("socket missing".into()));
        assert_eq!(
            model.latency.get().unwrap(),
            Some(Latency::ControlUnavailable)
        );
        for (code, result) in [
            ("icmp_timeout", Latency::Timeout),
            ("debug_icmp_probe_failed", Latency::Failed),
        ] {
            model.handle_response(
                RequestTag::IcmpLatency,
                1,
                Ok(ControlResponse::Error {
                    code: code.into(),
                    message: String::new(),
                }),
            );
            assert_eq!(model.latency.get().unwrap(), Some(result));
        }
    }
}

#[cfg(test)]
mod cloud_tests {
    use super::*;
    use crate::client::WorkerCommand;
    use crate::rules::visible_rules;

    #[test]
    fn priority_and_source_filter_preserve_custom_deletion_ids() {
        use RuleSourceFilter::*;
        let _tree = oxiview::UiTree::new().unwrap();
        let model = AppModel::new(ClientBridge::offline(), false).unwrap();
        model.seed_headless_snapshot();
        model.new_rule_kind.set(RuleKind::IpCidr).unwrap();
        model.new_rule_payload.set("192.0.2.0/24".into()).unwrap();
        model.add_rule_from_form();
        let rows = |filter, query| {
            visible_rules(
                model.rules.get().unwrap(),
                model.cloud_rules.get().unwrap(),
                model.sync_cloud.get().unwrap(),
                filter,
                query,
            )
        };
        let all = rows(All, "");
        assert_eq!(
            all.iter().map(|(_, r)| r.payload.as_str()).collect::<Vec<_>>(),
            [
                "cursor.sh",
                "github.com",
                "192.0.2.0/24",
                "baidu.com",
                "qq.com",
                "CN",
                "*"
            ]
        );
        assert!(all[3].1.local_id.is_none());
        assert_eq!(rows(Cloud, "direct").len(), 2);
        assert_eq!(rows(All, "云端").len(), 2);
        assert!(rows(Custom, "cloud").is_empty());
        let geo = rows(Custom, "geoip");
        assert_eq!(geo[0].0, 5);
        model.delete_rule(geo[0].1.local_id.as_deref().unwrap());
        assert!(rows(All, "geoip").is_empty());
        assert_eq!(rows(All, "match").len(), 1);
        assert_eq!(rows(Cloud, "").len(), 2);
        model.new_rule_payload.set("198.51.100.0/24".into()).unwrap();
        model.add_rule_from_form();
        model.delete_rule(all[2].1.local_id.as_deref().unwrap());
        assert_eq!(rows(Custom, "ip-cidr")[0].1.payload, "198.51.100.0/24");
        assert!(!model.yaml_text.get().unwrap().contains("baidu.com"));
        model.set_sync_cloud(false);
        assert!(rows(Cloud, "").is_empty());
        assert_eq!(rows(All, "").len(), model.rules.get().unwrap().len());
    }

    #[test]
    fn yaml_boolean_validation_defaults_and_drafts() {
        let _tree = oxiview::UiTree::new().unwrap();
        let model = AppModel::new(ClientBridge::offline(), false).unwrap();
        model.seed_headless_snapshot();
        model.set_sync_cloud(false);
        let initial = model.rules.get().unwrap();
        for global in [false, true] {
            model.load_draft_rules(global);
            assert!(model.yaml_text.get().unwrap().contains("sync-cloud: false"));
            assert_eq!(model.rules.get().unwrap(), initial);
        }
        model.sync_visual_to_yaml();
        assert!(model.yaml_text.get().unwrap().contains("sync-cloud: false"));
        for value in ["yes", "1", "\"true\""] {
            model
                .yaml_text
                .set(format!("sync-cloud: {value}\nrules:\n  - MATCH,Proxy\n"))
                .unwrap();
            model.apply_yaml_rules();
            let fb = model.yaml_feedback.get().unwrap().unwrap();
            assert!(!fb.ok && fb.message.contains("sync-cloud"));
            assert!(!model.sync_cloud.get().unwrap());
            assert_eq!(model.rules.get().unwrap(), initial);
        }
        model.yaml_text.set("rules:\n  - MATCH,Proxy\n".into()).unwrap();
        model.apply_yaml_rules();
        assert!(model.sync_cloud.get().unwrap());
        let fb = model.yaml_feedback.get().unwrap().unwrap();
        assert!(
            fb.ok
                && fb.message.contains("1 条自定义")
                && fb.message.contains("2 条云端")
                && fb.message.contains("rev #12")
        );
        model
            .yaml_text
            .set("sync-cloud: false\nrules:\n  - MATCH,Direct\n".into())
            .unwrap();
        model.apply_yaml_rules();
        assert!(!model.sync_cloud.get().unwrap());
        assert!(
            !model
                .yaml_feedback
                .get()
                .unwrap()
                .unwrap()
                .message
                .contains("rev #")
        );
    }

    #[test]
    fn path_trace_preserves_complete_cloud_directive_and_source() {
        let _tree = oxiview::UiTree::new().unwrap();
        let model = AppModel::new(ClientBridge::offline(), false).unwrap();
        let trace = serde_json::from_value(serde_json::json!({
            "op":"path_trace", "target":"www.baidu.com", "kind":"domain", "mode":"rule",
            "connected":true, "delivery":"DIRECT", "outbound":"DIRECT",
            "rule_kind":"domain", "rule_source":"cloud", "rule":"DOMAIN-SUFFIX,baidu.com"
        }))
        .unwrap();
        model.handle_response(RequestTag::DiagPath, 1, Ok(trace));
        let view = model.path_trace.get().unwrap().unwrap();
        assert_eq!(view.rule.as_deref(), Some("DOMAIN-SUFFIX,baidu.com"));
        assert_eq!(view.rule_source.as_deref(), Some("cloud"));
        assert!(
            model
                .diag_output
                .get()
                .unwrap()
                .join("\n")
                .contains("[Cloud] DOMAIN-SUFFIX,baidu.com")
        );
    }

    #[test]
    fn cloud_rpc_round_trip_preserves_drafts_and_tracks_real_replies() {
        let _tree = oxiview::UiTree::new().unwrap();
        let (bridge, rx) = ClientBridge::recording();
        let model = AppModel::new(bridge, false).unwrap();
        model.request_initial_sync();
        assert!(rx.try_iter().any(|cmd| matches!(
            cmd,
            WorkerCommand::Request {
                tag: RequestTag::InitialCloudRules,
                request: ControlRequest::GetCloudRules
            }
        )));
        model.tab.set(MainTab::Rules).unwrap();
        model.poll_tick(false);
        assert!(rx.try_iter().any(|cmd| matches!(
            cmd,
            WorkerCommand::Request {
                tag: RequestTag::PollCloudRules,
                request: ControlRequest::GetCloudRules
            }
        )));
        let draft = "sync-cloud: true # test\nrules:\n  - DOMAIN,test.com,Direct\n";
        model.yaml_text.set(draft.into()).unwrap();
        model.set_sync_cloud(false);
        assert!(matches!(
            rx.try_recv().unwrap(),
            WorkerCommand::Request {
                tag: RequestTag::SetSyncCloud { enabled: false },
                request: ControlRequest::SetSyncCloud { enabled: false },
            }
        ));
        assert_eq!(model.yaml_text.get().unwrap(), draft.replace("true", "false"));
        model.handle_response(
            RequestTag::SetSyncCloud { enabled: false },
            1,
            Ok(ControlResponse::CloudRules {
                connected: true,
                authenticated: true,
                sync_cloud: true,
                server: Some("edge:443".into()),
                revision: 21,
                rules: vec![CloudRuleInfo {
                    kind: "DOMAIN".into(),
                    payload: "remote.test".into(),
                    policy: "Direct".into(),
                }],
            }),
        );
        assert_eq!(model.cloud_revision.get().unwrap(), 21);
        assert_eq!(model.cloud_server.get().unwrap().as_deref(), Some("edge:443"));
        assert!(model.cloud_authenticated.get().unwrap());
        assert_eq!(model.yaml_text.get().unwrap(), draft);
        model.apply_yaml_rules();
        assert!(rx.try_iter().any(|cmd| matches!(cmd, WorkerCommand::Request {
            request: ControlRequest::PutConfigYaml { yaml }, ..
        } if yaml == draft)));
        assert!(model.rules.get().unwrap().is_empty());
        model.handle_response(
            RequestTag::ApplyYaml { yaml: draft.into() },
            1,
            Ok(ControlResponse::Ok),
        );
        assert_eq!(model.rules.get().unwrap()[0].payload, "test.com");
        assert!(
            model
                .yaml_feedback
                .get()
                .unwrap()
                .unwrap()
                .message
                .contains("rev #21")
        );
    }
}
