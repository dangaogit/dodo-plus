//! Include the very first lookup on the thread, with no warm-up pass.
use dodo_core::{CloudRulesFile, Config, MatchInput, RuleEngine, RuleSpec};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct CountAllocations;
thread_local! {
    static COUNT: Cell<usize> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for CountAllocations {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = COUNT.try_with(|n| n.set(n.get() + 1));
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountAllocations = CountAllocations;

#[test]
fn match_fast_uses_no_heap_for_dns_names() {
    let cloud = CloudRulesFile::from_yaml_str(
        "- DOMAIN-KEYWORD,cdn,Direct\n- DOMAIN,x.test,Proxy\n- DOMAIN-SUFFIX,test,Reject",
    )
    .unwrap();
    let longest = format!(
        "{}.{}.{}.{}.test",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(56)
    );
    assert_eq!(longest.len(), 253);
    for pattern in [r"^ads\.", r"\bads\."] {
        let mut cfg = Config::example();
        cfg.rules.push(RuleSpec::DomainRegex {
            pattern: pattern.into(),
            outbound: "REJECT".into(),
        });
        let engine = RuleEngine::from_config_with_cloud(&cfg, &cloud.rules).unwrap();
        let mut input = MatchInput {
            domain: None,
            ip: Some("9.9.9.9".parse().unwrap()),
            country: Some("CN"),
        };
        COUNT.set(0);
        for domain in [
            "ADS.EXAMPLE",
            "x.TEST",
            "a.cdn.test",
            "a.example.com",
            &longest,
            "other",
        ] {
            input.domain = Some(domain);
            std::hint::black_box(engine.match_fast(&input));
        }
        assert_eq!(COUNT.get(), 0, "{pattern}");
    }
}
