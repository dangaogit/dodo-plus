//! Shared domain types and rule matching (scaffold).
//!
//! Product intent: IP/CIDR, domain, GeoIP → outbound selection
//! (DIRECT / TUNNEL / REJECT), aligned with legacy dodo semantics.

pub mod auth;
pub mod bind_device;
pub mod camouflage;
pub mod capacity;
pub mod capsule;
pub mod clash_compat;
pub mod classify;
pub mod cloud_rules;
pub mod config;
pub mod dns_ident;
pub mod dns_route;
pub mod egress;
pub mod fd_pressure;
pub mod geoip;
pub mod ipv4_frag;
pub mod ipv4_icmp;
pub mod ipv4_snat;
pub mod ipv4_tcp;
pub mod ipv4_udp;
pub mod ipv6;
pub mod lru;
pub mod profile;
pub mod protect;
pub mod quic_limits;
pub mod quic_tls;
pub mod rule;
pub mod sni;
pub mod sweep;
pub mod tcp_relay;
pub mod tun_mtu;
pub mod tunnel_frame;
pub mod udp_nat;
pub mod version;
pub mod vpn_routes;

pub use auth::{
    AuthError, MAX_PASSWORD_LEN, MAX_TOKEN_LEN, hash_password, is_placeholder_token,
    is_weak_production_token, verify_password, verify_password_constant_time,
    verify_token_constant_time,
};
pub use bind_device::{bind_ipv4_ifindex, encode_windows_ipv4_unicast_if};
pub use camouflage::{
    CamouflageStrategy, ChromeQuicV1Camouflage, FingerprintSummary, HttpLookalikeCamouflage,
    NoOpCamouflage, SniHintCamouflage, from_env as camouflage_from_env, parse as camouflage_parse,
};
pub use clash_compat::{
    config_from_clash_yaml, config_to_clash_rules, config_to_clash_yaml, parse_config_yaml,
};
pub use classify::{
    ClassifyExplain, Delivery, classify, classify_explain, classify_geo, classify_geo_explain,
    ipv4_l3_dest,
};
pub use cloud_rules::{
    CloudDomainRule, CloudRuleKind, CloudRulesError, CloudRulesFile, CloudRulesWireSnapshot,
    MAX_CLOUD_RULES, MAX_CLOUD_WIRE_BYTES, RuleSource,
};
pub use config::{Config, ConfigError, DnsConfig, DnsUpstream, Mode, Outbound, OutboundKind};
pub use dns_ident::DnsIdent;
pub use dns_route::{
    DnsRoute, explain_domain_match, likely_cn_domain, normalize_dns_server, resolve_dns_route,
    resolve_dns_route_with,
};
pub use egress::{EgressPolicy, ServerEgressSpec};
pub use fd_pressure::{FdSnapshot, process_fd_snapshot, prometheus_fd_metrics};
pub use geoip::{GeoDb, GeoError, default_geoip_path};
pub use ipv4_icmp::{
    ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, IcmpEchoV4Packet, build_icmp_echo_v4, echo_reply_v4,
    parse_icmp_echo_v4,
};
pub use ipv4_snat::snat_ipv4_source;
pub use ipv4_tcp::{
    TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, TcpOptions, TcpV4Packet, build_tcp_v4,
    build_tcp_v4_opts, offer_mss, parse_tcp_options, parse_tcp_v4, scaled_window,
    syn_offer_options, verify_tcp_v4_checksums,
};
pub use ipv4_udp::{PacketError, UdpV4Packet, build_udp_v4, parse_udp_v4};
pub use profile::{
    AuthUser, ClientAuthSpec, ClientProfile, Datapath, EchSpec, IssueClientOpts, Profile,
    ProfileError, ResolvedAuth, ServerAuthSpec, ServerProfile, TlsMode, TlsSpec, UsersFile,
    VerifyOptions, VerifyReport, client_profile_to_yaml, default_alpn, issue_client_profile,
    load_profile_path, load_profile_yaml, parse_host_port, verify_pair, verify_profile,
};
pub use protect::{
    AsNativeSocket, NativeSocket, NoopProtector, SocketProtector, raise_nofile_soft_limit,
};
#[cfg(feature = "quic")]
pub use quic_limits::apply_quic_speed_limits;
pub use quic_limits::{
    DEFAULT_STREAM_WINDOW, quic_conn_window_bytes, quic_max_bidi_streams, quic_stream_window_bytes,
};
pub use rule::{MatchInput, RuleEngine, RuleError, RuleMatchExplain, RuleOutcome, RuleSpec};
pub use sni::client_hello_sni;
pub use tcp_relay::{Egress as TcpEgress, TcpRelay};
pub use tun_mtu::{DEFAULT_TUN_MTU, tcp_mss, tun_mtu};
pub use tunnel_frame::{FRAME_TYPE_IP, FrameError, MAX_FRAME_BODY, decode, encode};
pub use udp_nat::UdpNat;
pub use version::{GIT_DIRTY, GIT_SHA, GIT_SHA_SHORT, LONG_VERSION, PKG_VERSION, VERSION};
pub use vpn_routes::{
    AndroidRoutePlan, TunSubnet, WindowsRoutePlan, allocate_tun_subnet, plan_android_routes,
    plan_windows_routes, subtract_ipv4_nets,
};

pub use ipv4_tcp::{TcpView, view_tcp_v4};
pub use ipv4_udp::{UdpView, view_udp_v4};
