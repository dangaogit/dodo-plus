use dodo_core::ClientProfile;

#[test]
fn ipv6_defaults_preserve_old_profiles_and_partial_overrides() {
    let old = ClientProfile::from_yaml_str("kind: client\nremote: 127.0.0.1:4433\n").unwrap();
    assert!(old.ipv6.capture && old.ipv6.filter_aaaa && old.ipv6.lan_bypass);
    assert!(old.kill_switch);
    let partial = ClientProfile::from_yaml_str(
        "kind: client\nremote: 127.0.0.1:4433\nipv6:\n  lan_bypass: false\n",
    )
    .unwrap();
    assert!(partial.ipv6.capture && partial.ipv6.filter_aaaa);
    assert!(!partial.ipv6.lan_bypass);
    let encoded = dodo_core::client_profile_to_yaml(&partial).unwrap();
    assert_eq!(
        ClientProfile::from_yaml_str(&encoded).unwrap().ipv6,
        partial.ipv6
    );
}
