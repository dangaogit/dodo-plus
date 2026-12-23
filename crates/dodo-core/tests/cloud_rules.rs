use dodo_core::{
    CloudDomainRule, CloudRuleKind, CloudRulesFile, CloudRulesWireSnapshot, Config, Delivery,
    MAX_CLOUD_RULES, MAX_CLOUD_WIRE_BYTES, MatchInput, Mode, RuleEngine, RuleSource, ServerProfile,
    VerifyOptions, classify, classify::ClassifyInput, classify_explain, config_from_clash_yaml,
    config_to_clash_yaml, explain_domain_match, parse_config_yaml, resolve_dns_route,
};

#[test]
fn yaml_dialects_normalize_to_one_ordered_snapshot() {
    let file = CloudRulesFile::from_yaml_str(include_str!("support/cloud_rules.yaml")).unwrap();
    let objects = CloudRulesFile::from_yaml_str(
        "- {domain: baidu.com, outbound: Direct}\n- {kind: DOMAIN, payload: ip.cn, policy: Tunnel}\n- {kind: DOMAIN-KEYWORD, domain: alicdn, policy: Reject}",
    ).unwrap();
    assert_eq!(file, objects);
    assert_eq!(file.rules[0].display_rule(), "DOMAIN-SUFFIX,baidu.com");
    assert_eq!(file.rules[1].engine_outbound(), "PROXY");
    assert_eq!(file.rules[2].engine_outbound(), "REJECT");
    assert_eq!(file.sha256_hex(), objects.sha256_hex());
    assert_eq!(
        CloudRulesWireSnapshot::empty().sha256,
        "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
    );
    let snapshot = CloudRulesWireSnapshot::from_file(17, &file);
    let frame = snapshot.encode_frame().unwrap();
    assert_eq!(
        u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize,
        frame.len() - 4
    );
    assert_eq!(
        CloudRulesWireSnapshot::decode_frame_body(&frame[4..]).unwrap(),
        snapshot
    );
    for yaml in ["", "# empty", "rules: []", "[]"] {
        assert!(
            CloudRulesFile::from_yaml_str(yaml)
                .unwrap()
                .rules
                .is_empty()
        );
    }
}

#[test]
fn reject_bad_documents_rows_and_wire_payloads() {
    for row in [
        "IP-CIDR,0.0.0.0/0,Direct",
        "IP-CIDR,0.0.0.0/1,Direct",
        "IP-CIDR,128.0.0.0/1,Direct",
        "IP-CIDR,0.0.0.0/8,Direct",
        "IP-CIDR,224.0.0.0/4,Direct",
        "IP-CIDR,240.0.0.0/4,Direct",
        "IP-CIDR,198.18.0.0/15,Direct",
        "IP-CIDR,198.18.0.1/32,Proxy",
        "IP-CIDR,198.19.255.0/30,Direct",
        "IP-CIDR,10.8.0.0/30,Direct",
        "IP-CIDR,10.8.0.1/32,Direct",
        "IP-CIDR,172.31.255.0/30,Direct",
        "IP-CIDR,100.64.255.0/30,Direct",
        "IP-CIDR,::/0,Direct",
        "IP-CIDR,ff00::/8,Direct",
        "IP-CIDR,not-a-cidr,Direct",
        "{kind: DOMAIN, ip-cidr: 10.0.0.0/8, policy: Direct}",
        "GEOIP,CN,Direct",
        "MATCH,Proxy",
        "BOGUS,x,Reject",
        "DOMAIN,x,wrong",
        "DOMAIN,x,Direct,extra",
        "DOMAIN,1.2.3.4,Direct",
        "DOMAIN-SUFFIX,---,Proxy",
        "DOMAIN,a..b,Proxy",
        "DOMAIN,a b,Proxy",
        "DOMAIN,,Proxy",
        "DOMAIN-KEYWORD,a/b,Proxy",
        "DOMAIN,foo:443,Direct",
        "{kind: GEOIP, domain: us, policy: Direct}",
        "{kind: DOMAIN, payload: x}",
        "{domain: x, outbound: Direct, typo: bad}",
        "null",
    ] {
        let yaml = format!("rules:\n  - DOMAIN,good.test,Direct\n  - {row}");
        let err = CloudRulesFile::from_yaml_str(&yaml).unwrap_err();
        assert!(err.to_string().contains("#2"), "{row}: {err}");
    }
    for invalid in ["rules: [", "rules: null", "rulez: []", "null", "rules: {}"] {
        assert!(CloudRulesFile::from_yaml_str(invalid).is_err(), "{invalid}");
    }
    let rows = "- DOMAIN,x,Direct\n".repeat(MAX_CLOUD_RULES);
    assert_eq!(
        CloudRulesFile::from_yaml_str(&rows).unwrap().rules.len(),
        MAX_CLOUD_RULES
    );
    assert!(CloudRulesFile::from_yaml_str(&(rows + "- DOMAIN,y,Proxy")).is_err());
    let mut snapshot = CloudRulesWireSnapshot::empty();
    snapshot
        .rules
        .push(CloudDomainRule::new(CloudRuleKind::Domain, "x", "proxy").unwrap());
    snapshot.rules[0].payload = "1.2.3.4".into();
    assert!(
        CloudRulesWireSnapshot::decode_frame_body(&serde_json::to_vec(&snapshot).unwrap()).is_err()
    );
    snapshot.rules[0].payload = "x".repeat(MAX_CLOUD_WIRE_BYTES);
    assert!(snapshot.encode_frame().is_err());
    assert!(CloudRulesWireSnapshot::decode_frame_body(&vec![0; MAX_CLOUD_WIRE_BYTES + 1]).is_err());
}

#[test]
fn config_preserves_switch_and_exact_vs_suffix() {
    assert!(Config::default().sync_cloud && Config::example().sync_cloud);
    for parse in [parse_config_yaml, config_from_clash_yaml] {
        for key in ["sync_cloud", "sync-cloud"] {
            for rows in ["[]", "\n  - DOMAIN,foo.com,Direct"] {
                let yaml = format!("mode: rule\nrules: {rows}\n{key}: false");
                assert!(!parse(&yaml).unwrap().sync_cloud);
                assert!(parse(&yaml.replace("false", "invalid")).is_err());
                assert!(parse(&yaml.replace("false", "'false'")).is_err());
            }
        }
    }
    let cfg = parse_config_yaml("mode: rule\nsync-cloud: false\nrules:\n  - DOMAIN,foo.com,Direct\n  - DOMAIN-SUFFIX,bar.com,Reject\n  - MATCH,Proxy").unwrap();
    let native = serde_yaml::to_string(&cfg).unwrap();
    let cfg = Config::from_yaml_str(&native).unwrap();
    let yaml = config_to_clash_yaml(&cfg);
    assert!(yaml.starts_with("mode: rule\nsync-cloud: false\nrules:\n"));
    let engine = RuleEngine::from_config(&parse_config_yaml(&yaml).unwrap()).unwrap();
    for (domain, ob) in [
        ("foo.com", "DIRECT"),
        ("x.foo.com", "PROXY"),
        ("x.bar.com", "REJECT"),
    ] {
        assert_eq!(explain_domain_match(&engine, domain).outbound, ob);
    }
}

#[test]
fn match_order_and_provenance_are_shared_by_fast_and_explain() {
    let mut cfg = parse_config_yaml("mode: rule\nrules:\n  - DOMAIN,local.test,Direct\n  - DOMAIN-KEYWORD,ads,Reject\n  - IP-CIDR,1.2.3.0/24,Reject\n  - GEOIP,CN,Direct\n  - MATCH,Proxy").unwrap();
    let cloud = CloudRulesFile::from_yaml_str("- DOMAIN-KEYWORD,first,Reject\n- DOMAIN-SUFFIX,test,Proxy\n- DOMAIN,x.test,Direct\n- DOMAIN,only.cn,Reject").unwrap();
    let engine = RuleEngine::from_config_with_cloud(&cfg, &cloud.rules).unwrap();
    use RuleSource::{Cloud, Custom, Default};
    for (host, ip, country, expected, source) in [
        ("LOCAL.TEST.", "1.2.3.4", "CN", "DIRECT", Custom),
        ("ads.test", "9.9.9.9", "CN", "REJECT", Custom),
        ("x.test", "1.2.3.4", "CN", "REJECT", Custom),
        ("x.test", "9.9.9.9", "CN", "PROXY", Cloud),
        ("first.test", "9.9.9.9", "CN", "REJECT", Cloud),
        ("only.cn", "9.9.9.9", "CN", "REJECT", Cloud),
        ("x.only.cn", "9.9.9.9", "CN", "DIRECT", Custom),
        ("x.only.cn", "9.9.9.9", "US", "PROXY", Default),
    ] {
        let input = MatchInput {
            domain: Some(host),
            ip: Some(ip.parse().unwrap()),
            country: Some(country),
        };
        let hit = engine.match_route_explain(&input);
        assert_eq!(hit.source, source, "{host}");
        assert_eq!(hit.outbound, expected);
        assert_eq!(engine.route_fast(&input), expected);
        assert_eq!(
            engine.match_fast(&input),
            (source != Default).then_some(expected)
        );
    }
    cfg.sync_cloud = false;
    let mut disabled = RuleEngine::from_config_with_cloud(&cfg, &cloud.rules).unwrap();
    assert_eq!(
        explain_domain_match(&disabled, "first.test").source,
        Default
    );
    for mode in [Mode::Global, Mode::Off] {
        disabled.set_mode(mode);
        assert_eq!(
            explain_domain_match(&disabled, "first.test").source,
            Default
        );
    }
}

#[test]
fn cn_heuristic_never_overrides_an_explicit_proxy_even_when_default_is_proxy() {
    let cfg = parse_config_yaml(
        "mode: rule\nrules:\n  - DOMAIN,local.cn,Proxy\n  - GEOIP,CN,Direct\n  - MATCH,Proxy",
    )
    .unwrap();
    let cloud =
        CloudRulesFile::from_yaml_str("- DOMAIN-SUFFIX,baidu.com,Proxy\n- DOMAIN,corp.com,Direct")
            .unwrap();
    let engine = RuleEngine::from_config_with_cloud(&cfg, &cloud.rules).unwrap();
    for (domain, source, delivery) in [
        ("baidu.com", RuleSource::Cloud, Delivery::Tunnel),
        ("local.cn", RuleSource::Custom, Delivery::Tunnel),
        ("other.cn", RuleSource::Default, Delivery::Direct),
        ("corp.com", RuleSource::Cloud, Delivery::Direct),
    ] {
        let input = ClassifyInput {
            dest: "9.9.9.9".parse().unwrap(),
            domain: Some(domain),
            country: None,
            server_peer: None,
        };
        let exp = classify_explain(&cfg, &engine, &input);
        assert_eq!(exp.rule_source, source);
        assert_eq!(exp.delivery, delivery);
        assert_eq!(classify(&cfg, &engine, &input), delivery);
        let dns = resolve_dns_route(&cfg, &engine, domain);
        let hit = explain_domain_match(&engine, domain);
        assert_eq!(hit.source, source);
        assert_eq!(dns.outbound, hit.outbound);
        assert_eq!(dns.via_tunnel, delivery == Delivery::Tunnel);
    }
}

#[test]
fn profile_checks_cloud_file_relative_to_base_dir() {
    let mut profile = ServerProfile::example();
    let mut opts = VerifyOptions {
        strict_files: false,
        base_dir: Some(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests")),
    };
    profile.cloud_rules_file = Some("does-not-exist.yaml".into());
    assert!(
        profile
            .verify(&opts)
            .unwrap()
            .notes
            .iter()
            .any(|n| n.contains("cloud_rules_file"))
    );
    opts.strict_files = true;
    assert!(profile.verify(&opts).is_err());
    profile.cloud_rules_file = Some("support/cloud_rules.yaml".into());
    assert!(
        profile
            .verify(&opts)
            .unwrap()
            .notes
            .iter()
            .any(|n| n == "cloud_rules=3")
    );
    profile.cloud_rules_file = Some("cloud_rules.rs".into());
    opts.strict_files = false;
    assert!(profile.verify(&opts).is_err());
}

#[test]
fn cloud_ip_cidr_preserves_tunnel_routes_loopback_and_precedence() {
    use dodo_core::vpn_routes::{allocate_tun_subnet, plan_android_routes};
    use ipnet::Ipv4Net;

    let cloud_yaml = "\
rules:
  - IP-CIDR,127.0.0.1/8,Direct
  - {ip-cidr: 10.0.0.0/8, outbound: Direct}
  - {cidr: 172.16.0.0/12, policy: Direct}
  - IP-CIDR,192.168.0.0/16,Direct
  - IP-CIDR,100.64.0.0/10,Direct
  - IP-CIDR,169.254.0.0/16,Direct
  - IP-CIDR,::1/128,Direct
  - IP-CIDR,fc00::/7,Direct
  - IP-CIDR,fe80::/10,Direct
";
    let cloud = CloudRulesFile::from_yaml_str(cloud_yaml).unwrap();
    // Host bits in 127.0.0.1/8 normalize to 127.0.0.0/8.
    assert_eq!(cloud.rules[0].display_rule(), "IP-CIDR,127.0.0.0/8");
    let snap = CloudRulesWireSnapshot::from_file(2, &cloud);
    let frame = snap.encode_frame().unwrap();
    assert_eq!(
        CloudRulesWireSnapshot::decode_frame_body(&frame[4..]).unwrap(),
        snap
    );

    // Local custom rules contain no LAN CIDRs, plus one narrow tunnel exception inside 10/8.
    let cfg = parse_config_yaml(
        "mode: rule\nrules:\n  - IP-CIDR,10.20.0.0/16,Proxy\n  - GEOIP,CN,Direct\n  - MATCH,Proxy",
    )
    .unwrap();
    let engine = RuleEngine::from_config_with_cloud(&cfg, &cloud.rules).unwrap();

    // Precedence: local custom IP-CIDR > cloud IP-CIDR > local GeoIP > default.
    let custom_hit = engine.match_route_explain(&MatchInput {
        domain: None,
        ip: Some("10.20.1.5".parse().unwrap()),
        country: Some("CN"),
    });
    assert_eq!(custom_hit.source, RuleSource::Custom);
    assert_eq!(custom_hit.outbound, "PROXY");

    for ip in ["127.0.0.1", "10.1.2.3", "172.20.0.1", "192.168.1.1", "100.64.1.2", "169.254.1.1", "::1", "fd00::1", "fe80::1"] {
        let hit = engine.match_route_explain(&MatchInput {
            domain: None,
            ip: Some(ip.parse().unwrap()),
            country: Some("US"),
        });
        assert_eq!(hit.source, RuleSource::Cloud, "{ip}");
        assert_eq!(hit.outbound, "DIRECT", "{ip}");
        assert!(hit.rule.as_deref().unwrap().starts_with("IP-CIDR,"), "{ip}: {:?}", hit.rule);
    }

    // Kernel bypass routes MUST exclude loopback 127.0.0.0/8 (which would break lo0 / local DNS stub)
    // and IPv6 CIDRs, while emitting RFC1918 + CGNAT + link-local and preserving the 10.20.0.0/16 tunnel exception.
    let direct_cidrs = cfg.capture_direct_cidrs_with_cloud(&cloud.rules);
    assert_eq!(
        direct_cidrs,
        vec![
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/10",
            "169.254.0.0/16",
        ]
    );
    let exception_cidrs = cfg.capture_exception_cidrs_with_cloud(&cloud.rules);
    assert_eq!(exception_cidrs, vec!["10.20.0.0/16"]);

    // Verify all 4 Android TUN subnet candidates and Fake-IP 198.18.0.0/15 remain captured inside TUN.
    let direct_v4: Vec<Ipv4Net> = direct_cidrs.iter().map(|s| s.parse().unwrap()).collect();
    let exc_v4: Vec<Ipv4Net> = exception_cidrs.iter().map(|s| s.parse().unwrap()).collect();
    let fake_ip: Ipv4Net = "198.18.0.0/15".parse().unwrap();
    for underlying in [
        vec![],
        vec!["10.8.0.0/16".parse().unwrap()],
        vec!["10.8.0.0/16".parse().unwrap(), "172.31.0.0/16".parse().unwrap()],
        vec![
            "10.8.0.0/16".parse().unwrap(),
            "172.31.0.0/16".parse().unwrap(),
            "100.64.0.0/10".parse().unwrap(),
        ],
    ] {
        let tun = allocate_tun_subnet(&underlying);
        let plan = plan_android_routes(&direct_v4, &exc_v4, tun.subnet, Some(fake_ip));
        assert!(plan.include_routes.contains(&tun.subnet));
        assert!(plan.include_routes.contains(&fake_ip));
        assert!(
            plan.exclude_routes
                .iter()
                .all(|ex| !ex.contains(&tun.local_ip) && !ex.contains(&tun.peer_dns_ip)),
            "TUN virtual DNS / local IP leaked into exclude_routes for {:?}",
            tun.subnet
        );
        assert!(
            plan.exclude_routes.iter().all(|ex| {
                !ex.contains(&"198.18.0.1".parse::<std::net::Ipv4Addr>().unwrap())
                    && !ex.contains(&"10.20.1.5".parse::<std::net::Ipv4Addr>().unwrap())
            }),
            "Fake-IP or tunnel exception leaked into exclude_routes"
        );
    }

    // Disabling sync_cloud suppresses cloud CIDRs from both RuleEngine and kernel routes.
    let mut off_cfg = cfg;
    off_cfg.sync_cloud = false;
    assert!(off_cfg.capture_direct_cidrs_with_cloud(&cloud.rules).is_empty());
}
