use dodo_core::rule::RuleSpec;
use dodo_core::{Config, MatchInput, Mode, RuleEngine};

#[test]
fn rule_index_matches_linear_on_100000_seeded_queries() {
    let mut seed = 0x20261111u64;
    let mut random = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for set in 0..100 {
        let mut cfg = Config::example();
        cfg.mode = [Mode::Rule, Mode::Global, Mode::Off][set % 3];
        cfg.rules.clear();
        for _ in 0..64 {
            let n = random();
            let outbound = ["DIRECT", "TUNNEL", "REJECT"][(n % 3) as usize].into();
            cfg.rules.push(match n % 5 {
                0 => RuleSpec::Domain {
                    domain: format!("host{}.g{}.test", n % 8, n % 4),
                    outbound,
                },
                1 => RuleSpec::Domain {
                    domain: format!("g{}.test", n % 4),
                    outbound,
                },
                2 => RuleSpec::DomainRegex {
                    pattern: format!(r"host{}\..*", n % 8),
                    outbound,
                },
                3 => RuleSpec::IpCidr {
                    cidr: if n & 8 == 0 {
                        format!("{}.0.0.0/{}", n % 224, n % 25)
                    } else {
                        format!("2001:db8:{:x}::/{}", n % 16, 32 + n % 65)
                    },
                    outbound,
                },
                _ => RuleSpec::GeoIp {
                    geoip: ["CN", "us", "GB", "ODD"][(n % 4) as usize].into(),
                    outbound,
                },
            });
        }
        let engine = RuleEngine::from_config(&cfg).unwrap();
        for _ in 0..1000 {
            let n = random();
            let domain = match n % 5 {
                0 => format!("WWW.HOST{}.G{}.TEST", n % 8, n % 4),
                1 => format!("host{}.g{}.test.", n % 8, n % 4),
                2 => format!("host{}.unknown", n % 8),
                3 => String::new(),
                _ => format!("miss{}.invalid", n % 8),
            };
            let ip = if n & 16 == 0 {
                std::net::IpAddr::V4(std::net::Ipv4Addr::from(n as u32))
            } else {
                format!("2001:db8:{:x}::1", n % 16).parse().unwrap()
            };
            let input = MatchInput {
                ip: Some(ip),
                domain: (n & 32 == 0).then_some(domain.as_str()),
                country: Some(["cn", "US", "gb", "odd", "ZZ"][(n % 5) as usize]),
            };
            let old = engine.match_route_explain(&input);
            assert_eq!(engine.route_fast(&input), old.outbound, "{set}: {input:?}");
            let classify = dodo_core::classify::ClassifyInput {
                dest: ip,
                domain: input.domain,
                country: input.country,
                server_peer: None,
            };
            assert_eq!(
                dodo_core::classify::classify(&cfg, &engine, &classify),
                dodo_core::classify::classify_explain(&cfg, &engine, &classify).delivery
            );
        }
    }
}

#[test]
fn suffix_boundaries_duplicates_and_long_diagnostic_names_keep_first_rule() {
    let mut cfg = Config::example();
    cfg.rules = vec![
        RuleSpec::Domain {
            domain: "test".into(),
            outbound: "REJECT".into(),
        },
        RuleSpec::Domain {
            domain: "x.test".into(),
            outbound: "DIRECT".into(),
        },
        RuleSpec::Domain {
            domain: "test".into(),
            outbound: "TUNNEL".into(),
        },
        RuleSpec::Domain {
            domain: "".into(),
            outbound: "DIRECT".into(),
        },
    ];
    let engine = RuleEngine::from_config(&cfg).unwrap();
    for domain in [
        "test".into(),
        "X.TEST".into(),
        "notatest".into(),
        "x.test.".into(),
        "".into(),
        format!("{}.test", "x".repeat(300)),
        "中国.test".into(),
    ] {
        let input = MatchInput {
            ip: None,
            domain: Some(&domain),
            country: None,
        };
        assert_eq!(
            engine.route_fast(&input),
            engine.match_route_explain(&input).outbound
        );
    }
}
