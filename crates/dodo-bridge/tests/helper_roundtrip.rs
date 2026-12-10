use dodo_bridge::helper::{HELPER_VERSION, HelperRequest, HelperResponse};

#[test]
fn create_tun_roundtrip() {
    let raw = r#"{"op":"create_tun"}"#;
    let req: HelperRequest = serde_json::from_str(raw).unwrap();
    assert!(matches!(req, HelperRequest::CreateTun { mtu: None }));

    let with_mtu: HelperRequest =
        serde_json::from_str(r#"{"op":"create_tun","mtu":1380}"#).unwrap();
    assert!(matches!(
        with_mtu,
        HelperRequest::CreateTun { mtu: Some(1380) }
    ));

    let res = HelperResponse::TunCreated {
        tun_name: "mock0".into(),
    };
    let s = serde_json::to_string(&res).unwrap();
    assert!(s.contains("\"op\":\"tun_created\""));
    assert!(s.contains("\"tun_name\":\"mock0\""));

    let back: HelperResponse = serde_json::from_str(&s).unwrap();
    match back {
        HelperResponse::TunCreated { tun_name } => assert_eq!(tun_name, "mock0"),
        _ => panic!("expected tun_created"),
    }
}

#[test]
fn hello_roundtrip() {
    let req = HelperRequest::Hello {
        helper: HELPER_VERSION,
    };
    let s = serde_json::to_string(&req).unwrap();
    assert!(s.contains("\"op\":\"hello\""));
    assert!(s.contains("\"helper\":0"));

    let back: HelperRequest = serde_json::from_str(&s).unwrap();
    match back {
        HelperRequest::Hello { helper } => assert_eq!(helper, HELPER_VERSION),
        _ => panic!("expected hello"),
    }

    let res = HelperResponse::HelloOk {
        helper: HELPER_VERSION,
        caps: vec!["create_tun".into()],
        version: Some("abc1234def56".into()),
        git_sha: Some("abc1234def56deadbeef".into()),
    };
    let s = serde_json::to_string(&res).unwrap();
    assert!(s.contains("\"version\":\"abc1234def56\""));
    let back: HelperResponse = serde_json::from_str(&s).unwrap();
    match back {
        HelperResponse::HelloOk {
            helper,
            caps,
            version,
            git_sha,
        } => {
            assert_eq!(helper, 0);
            assert!(caps.contains(&"create_tun".into()));
            assert_eq!(version.as_deref(), Some("abc1234def56"));
            assert_eq!(git_sha.as_deref(), Some("abc1234def56deadbeef"));
        }
        _ => panic!("expected hello_ok"),
    }
}

#[test]
fn hello_ok_legacy_json_defaults_empty_version() {
    let raw = r#"{"op":"hello_ok","helper":0,"caps":["ping"]}"#;
    let res: HelperResponse = serde_json::from_str(raw).unwrap();
    match res {
        HelperResponse::HelloOk {
            helper,
            caps,
            version,
            git_sha,
        } => {
            assert_eq!(helper, 0);
            assert_eq!(caps, vec!["ping".to_string()]);
            assert!(version.is_none());
            assert!(git_sha.is_none());
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn ensure_global_routes_legacy_json_defaults_empty_cidrs() {
    let raw = r#"{"op":"ensure_global_routes","tun":"utun4","server":"1.2.3.4","gateway":"192.168.12.1"}"#;
    let req: HelperRequest = serde_json::from_str(raw).unwrap();
    match req {
        HelperRequest::EnsureGlobalRoutes {
            tun,
            server,
            gateway,
            direct_cidrs,
            tunnel_cidrs,
        } => {
            assert_eq!(tun, "utun4");
            assert_eq!(server, "1.2.3.4");
            assert_eq!(gateway, "192.168.12.1");
            assert!(direct_cidrs.is_empty());
            assert!(tunnel_cidrs.is_empty());
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn reset_netcfg_roundtrip() {
    let raw = r#"{"op":"reset_netcfg"}"#;
    let req: HelperRequest = serde_json::from_str(raw).unwrap();
    assert!(matches!(req, HelperRequest::ResetNetcfg));
}

#[test]
fn flush_dns_cache_roundtrip() {
    let raw = r#"{"op":"flush_dns_cache"}"#;
    let req: HelperRequest = serde_json::from_str(raw).unwrap();
    assert!(matches!(req, HelperRequest::FlushDnsCache));
    assert_eq!(
        dodo_bridge::helper::helper_op_cap(&req),
        Some("flush_dns_cache")
    );
}

#[test]
fn netcfg_ops_roundtrip() {
    let raw = r#"{"op":"hijack_dns","ifaces":["mock-iface"],"servers":["127.0.0.1"]}"#;
    let req: HelperRequest = serde_json::from_str(raw).unwrap();
    match req {
        HelperRequest::HijackDns { ifaces, servers } => {
            assert_eq!(ifaces, vec!["mock-iface"]);
            assert_eq!(servers, vec!["127.0.0.1"]);
        }
        other => panic!("unexpected {other:?}"),
    }

    let res = HelperResponse::Netcfg {
        mock: true,
        dns: [("mock-iface".into(), vec!["127.0.0.1".into()])]
            .into_iter()
            .collect(),
        routes: vec!["1.2.3.4".into()],
    };
    let s = serde_json::to_string(&res).unwrap();
    assert!(s.contains("\"op\":\"netcfg\""));
    assert!(s.contains("\"mock\":true"));
    let back: HelperResponse = serde_json::from_str(&s).unwrap();
    match back {
        HelperResponse::Netcfg { mock, dns, routes } => {
            assert!(mock);
            assert_eq!(dns["mock-iface"], vec!["127.0.0.1".to_string()]);
            assert_eq!(routes, vec!["1.2.3.4".to_string()]);
        }
        other => panic!("unexpected {other:?}"),
    }
}
