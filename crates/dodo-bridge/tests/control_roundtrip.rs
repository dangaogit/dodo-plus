use dodo_bridge::control::{ControlRequest, ControlResponse};

#[test]
fn connect_roundtrip() {
    let raw = r#"{"op":"connect"}"#;
    let req: ControlRequest = serde_json::from_str(raw).unwrap();
    assert!(matches!(req, ControlRequest::Connect));
    let res = ControlResponse::State {
        mode: dodo_core::Mode::Rule,
        connected: true,
        server: Some("127.0.0.1:4433".into()),
        tun_name: None,
        want_connected: true,
    };
    let s = serde_json::to_string(&res).unwrap();
    assert!(s.contains("\"op\":\"state\""));
    assert!(s.contains("\"connected\":true"));
    assert!(s.contains("\"want_connected\":true"));
    assert!(!s.contains("tun_name"), "tun_name skipped when None");

    let with_tun = ControlResponse::State {
        mode: dodo_core::Mode::Rule,
        connected: true,
        server: Some("127.0.0.1:4433".into()),
        tun_name: Some("mock0".into()),
        want_connected: true,
    };
    let s2 = serde_json::to_string(&with_tun).unwrap();
    assert!(s2.contains("\"tun_name\":\"mock0\""));
}

#[test]
fn debug_inject_roundtrip() {
    let raw = r#"{"op":"debug_inject","hex":"4500dead"}"#;
    let req: ControlRequest = serde_json::from_str(raw).unwrap();
    match req {
        ControlRequest::DebugInject { hex } => assert_eq!(hex, "4500dead"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn debug_tcp_probe_roundtrip() {
    let raw = r#"{"op":"debug_tcp_probe","dst":"10.0.0.1:23456","payload":"ping"}"#;
    let req: ControlRequest = serde_json::from_str(raw).unwrap();
    match req {
        ControlRequest::DebugTcpProbe { dst, payload } => {
            assert_eq!(dst, "10.0.0.1:23456");
            assert_eq!(payload, "ping");
        }
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn dns_query_roundtrip() {
    let raw = r#"{"op":"dns_query","name":"www.google.com"}"#;
    let req: ControlRequest = serde_json::from_str(raw).unwrap();
    match req {
        ControlRequest::DnsQuery {
            name,
            dns_epoch: None,
        } => assert_eq!(name, "www.google.com"),
        other => panic!("unexpected: {other:?}"),
    }
    let res = ControlResponse::DnsQueryResult {
        name: "www.google.com".into(),
        ips: vec!["8.8.8.8".into()],
        outbound: "PROXY".into(),
        upstream: "8.8.8.8:53".into(),
        via_tunnel: true,
    };
    let s = serde_json::to_string(&res).unwrap();
    assert!(s.contains("\"op\":\"dns_query_result\""));
    assert!(s.contains("\"via_tunnel\":true"));
}

#[test]
fn notify_dns_answers_roundtrip() {
    let raw = r#"{"op":"notify_dns_answers","domain":"www.google.com","ips":["142.251.45.14"]}"#;
    let req: ControlRequest = serde_json::from_str(raw).unwrap();
    match req {
        ControlRequest::NotifyDnsAnswers { domain, ips } => {
            assert_eq!(domain, "www.google.com");
            assert_eq!(ips, vec!["142.251.45.14"]);
        }
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn eval_rule_roundtrip() {
    let raw = r#"{"op":"eval_rule","domain":"www.example.com"}"#;
    let req: ControlRequest = serde_json::from_str(raw).unwrap();
    match req {
        ControlRequest::EvalRule {
            domain,
            ip,
            country,
        } => {
            assert_eq!(domain.as_deref(), Some("www.example.com"));
            assert!(ip.is_none());
            assert!(country.is_none());
        }
        other => panic!("unexpected: {other:?}"),
    }
    let res = ControlResponse::RuleResult {
        outbound: "TUNNEL".into(),
    };
    let s = serde_json::to_string(&res).unwrap();
    assert!(s.contains("\"op\":\"rule_result\""));
    assert!(s.contains("\"outbound\":\"TUNNEL\""));
}

#[test]
fn debug_icmp_probe_roundtrip() {
    let raw = r#"{"op":"debug_icmp_probe","dst":"1.2.3.4"}"#;
    let req: ControlRequest = serde_json::from_str(raw).unwrap();
    match req {
        ControlRequest::DebugIcmpProbe { dst } => assert_eq!(dst, "1.2.3.4"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn trace_path_roundtrip() {
    let req: ControlRequest =
        serde_json::from_str(r#"{"op":"trace_path","target":"cursor.sh"}"#).unwrap();
    match req {
        ControlRequest::TracePath { target } => assert_eq!(target, "cursor.sh"),
        other => panic!("unexpected {other:?}"),
    }
    let res = ControlResponse::PathTrace {
        target: "cursor.sh".into(),
        kind: "domain".into(),
        mode: dodo_core::Mode::Rule,
        connected: true,
        delivery: "tunnel".into(),
        outbound: "TUNNEL".into(),
        ip: Some("1.2.3.4".into()),
        country: Some("US".into()),
        reserved: false,
        reserved_why: None,
        rule_kind: Some("default".into()),
        rule_source: Some("default".into()),
        rule: Some("default_outbound: TUNNEL".into()),
        likely_cn: false,
        likely_cn_override: false,
        dns_outbound: Some("TUNNEL".into()),
        dns_upstream: Some("8.8.8.8:53".into()),
        dns_via: Some("capture:8.8.8.8:53".into()),
        dns_via_tunnel: Some(true),
        system_dns: Some("192.168.0.101:53".into()),
        elapsed_ms: 180,
        error: None,
    };
    let s = serde_json::to_string(&res).unwrap();
    assert!(s.contains("\"op\":\"path_trace\""));
    assert!(s.contains("\"delivery\":\"tunnel\""));
    assert!(s.contains("\"dns_upstream\":\"8.8.8.8:53\""));
}

#[test]
fn dns_log_and_pin_roundtrip() {
    let get: ControlRequest = serde_json::from_str(r#"{"op":"get_dns_log"}"#).unwrap();
    assert!(matches!(get, ControlRequest::GetDnsLog));
    let clear: ControlRequest = serde_json::from_str(r#"{"op":"clear_dns_log"}"#).unwrap();
    assert!(matches!(clear, ControlRequest::ClearDnsLog));
    let pin: ControlRequest =
        serde_json::from_str(r#"{"op":"pin_domain","suffix":"cursor.sh","outbound":"TUNNEL"}"#)
            .unwrap();
    match pin {
        ControlRequest::PinDomain { suffix, outbound } => {
            assert_eq!(suffix, "cursor.sh");
            assert_eq!(outbound, "TUNNEL");
        }
        other => panic!("{other:?}"),
    }
    let res = ControlResponse::DnsLog {
        entries: vec![dodo_bridge::control::DnsLogEntry {
            rule_source: None,
            matched_rule: None,
            name: "api2.cursor.sh".into(),
            suffix: "cursor.sh".into(),
            ip: "1.2.3.4".into(),
            country: Some("US".into()),
            outbound: "TUNNEL".into(),
            via_tunnel: true,
            upstream: "8.8.8.8:53".into(),
            via: "capture:8.8.8.8:53".into(),
            hits: 3,
            last_unix: 1,
            pinned_suffix: None,
            pinned_outbound: None,
        }],
        domain_rule_count: 4,
        domain_rule_soft: 80,
        domain_rule_max: 100,
    };
    let s = serde_json::to_string(&res).unwrap();
    assert!(s.contains("\"op\":\"dns_log\""));
    assert!(s.contains("api2.cursor.sh"));
    assert!(!s.contains("rule_source") && !s.contains("matched_rule"));
    let ControlResponse::DnsLog { entries, .. } = serde_json::from_str(&s).unwrap() else {
        panic!()
    };
    assert_eq!(entries[0].rule_source, None);
    assert_eq!(entries[0].matched_rule, None);
}

#[test]
fn prefs_roundtrip() {
    let req: ControlRequest = serde_json::from_str(r#"{"op":"get_prefs"}"#).unwrap();
    assert!(matches!(req, ControlRequest::GetPrefs));
    let set: ControlRequest =
        serde_json::from_str(r#"{"op":"set_prefs","flush_dns_on_start":false}"#).unwrap();
    match set {
        ControlRequest::SetPrefs {
            flush_dns_on_start,
            capacity,
            ..
        } => {
            assert!(!flush_dns_on_start);
            assert!(capacity.is_none());
        }
        other => panic!("unexpected {other:?}"),
    }
    let res = ControlResponse::Prefs {
        transport_mode: Default::default(),
        tcp_available: false,
        flush_dns_on_start: true,
        capacity: Default::default(),
    };
    let s = serde_json::to_string(&res).unwrap();
    assert!(s.contains("\"op\":\"prefs\""));
    assert!(s.contains("\"flush_dns_on_start\":true"));
}

#[test]
fn injected_response_roundtrip() {
    let res = ControlResponse::Injected {
        reply_hex: "4500cafe".into(),
    };
    let s = serde_json::to_string(&res).unwrap();
    assert!(s.contains("\"op\":\"injected\""));
    assert!(s.contains("\"reply_hex\":\"4500cafe\""));
    let back: ControlResponse = serde_json::from_str(&s).unwrap();
    match back {
        ControlResponse::Injected { reply_hex } => assert_eq!(reply_hex, "4500cafe"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn status_includes_git_version() {
    let res = ControlResponse::Status {
        state: "connected".into(),
        profile_loaded: false,
        diagnostics_schema: 1,
        transport: Default::default(),
        connected: false,
        mode: dodo_core::Mode::Off,
        server: None,
        tun_name: None,
        last_error: None,
        session_gen: 0,
        can_reconnect: true,
        want_connected: false,
        camouflage: None,
        tls_mode: None,
        ech_enabled: false,
        username: None,
        bytes_up: 0,
        bytes_down: 0,
        has_password: false,
        version: "abc1234def56".into(),
        git_sha: "abc1234def56deadbeef".into(),
        git_dirty: true,
        datapath: Default::default(),
    };
    let s = serde_json::to_string(&res).unwrap();
    assert!(s.contains("\"op\":\"status\""));
    assert!(s.contains("\"version\":\"abc1234def56\""));
    assert!(s.contains("\"git_sha\":\"abc1234def56deadbeef\""));
    assert!(s.contains("\"git_dirty\":true"));

    let legacy = r#"{"op":"status","connected":false,"mode":"off"}"#;
    let back: ControlResponse = serde_json::from_str(legacy).unwrap();
    match back {
        ControlResponse::Status {
            version,
            git_sha,
            git_dirty,
            want_connected,
            datapath,
            ..
        } => {
            assert!(version.is_empty());
            assert!(git_sha.is_empty());
            assert!(!git_dirty);
            assert!(!want_connected);
            assert_eq!(datapath, Default::default());
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn cloud_rules_control_contract() {
    assert!(matches!(
        serde_json::from_str(r#"{"op":"get_cloud_rules"}"#).unwrap(),
        ControlRequest::GetCloudRules
    ));
    assert!(matches!(
        serde_json::from_str(r#"{"op":"set_sync_cloud","enabled":false}"#).unwrap(),
        ControlRequest::SetSyncCloud { enabled: false }
    ));
    let response = r#"{"op":"cloud_rules","sync_cloud":true,"connected":true,"authenticated":true,"revision":42,"rules":[{"kind":"DOMAIN","payload":"foo.com","policy":"Proxy"}]}"#;
    let parsed: ControlResponse = serde_json::from_str(response).unwrap();
    assert_eq!(serde_json::to_string(&parsed).unwrap(), response);
    let old = r#"{"op":"path_trace","target":"foo.com","kind":"domain","mode":"rule","connected":true,"delivery":"tunnel","outbound":"TUNNEL"}"#;
    assert!(matches!(
        serde_json::from_str(old).unwrap(),
        ControlResponse::PathTrace {
            rule_source: None,
            ..
        }
    ));
}
