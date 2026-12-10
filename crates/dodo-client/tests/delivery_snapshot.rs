use dodo_client::delivery::DeliveryHandle;
use dodo_core::classify::Delivery;
use dodo_core::config::OutboundKind;
use dodo_core::{Config, Mode, RuleEngine};

#[test]
fn replacement_never_classifies_with_a_mixed_config_and_engine() {
    let make = |name: &str, kind| {
        let mut cfg = Config::example();
        cfg.mode = Mode::Rule;
        cfg.rules.clear();
        cfg.outbounds[0].name = name.into();
        cfg.outbounds[0].kind = kind;
        cfg.default_outbound = Some(name.into());
        let engine = RuleEngine::from_config(&cfg).unwrap();
        (cfg, engine)
    };
    let a = make("snapshot-A", OutboundKind::Direct);
    let b = make("snapshot-B", OutboundKind::Reject);
    let handle = DeliveryHandle::from_parts(a.0.clone(), a.1.clone(), None);
    let reader = handle.clone();
    let task = std::thread::spawn(move || {
        for _ in 0..10000 {
            let result = reader.classify("8.8.8.8".parse().unwrap(), None);
            assert!(
                matches!(result, Delivery::Direct | Delivery::Reject),
                "mixed snapshot would use unknown-outbound TUNNEL fallback"
            );
        }
    });
    for i in 0..1000 {
        let (cfg, engine) = if i % 2 == 0 { &a } else { &b };
        handle.replace(cfg.clone(), engine.clone());
    }
    task.join().unwrap();
}
