//! Profile operations share the control server's lifecycle lock with reconnect,
//! disconnect and TUN setup. A switch only selects a profile, never dials it.
use super::*;
use crate::persist::{
    self, StoredCredentials,
    profiles::{self, Catalog, Entry},
};
use anyhow::ensure;
use dodo_bridge::control::saved_credential_target;
use dodo_core::ClientProfile;

struct Prepared {
    yaml: String,
    profile: ClientProfile,
    rules: Config,
    credentials: StoredCredentials,
}

fn validate(profile: &ClientProfile, _st: &AppState) -> Result<()> {
    #[cfg(windows)]
    if _st.service_mode {
        validate_service_profile(profile)?;
    }
    profile.verify(&Default::default())?;
    ensure!(
        profile.remote_host_port()?.1 != 0,
        "remote port must be nonzero"
    );
    Ok(())
}

fn read(entry: &Entry, st: &AppState) -> Result<Prepared> {
    let yaml = entry.read_yaml()?;
    let profile = ClientProfile::from_yaml_str(&yaml)?;
    validate(&profile, st)?;
    let disk = persist::read_rules(&entry.path().join("rules.yaml"))?;
    #[cfg(unix)]
    let credentials =
        persist::read_credentials(&entry.path().join("credentials.json"))?.unwrap_or_default();
    #[cfg(windows)]
    let credentials = StoredCredentials::default();
    let rules = persist::prefer_rules(Some(profile.load_rules()?), disk);
    RuleEngine::from_config(&rules)?;
    Ok(Prepared {
        yaml,
        profile,
        rules,
        credentials,
    })
}

fn prepare_credentials(
    st: &AppState,
    profile: &ClientProfile,
    preserve: bool,
) -> Result<StoredCredentials> {
    let auth = &profile.auth;
    let mut creds = StoredCredentials {
        username: auth.username.clone().unwrap_or_default(),
        password: auth.password.clone().unwrap_or_default(),
        session_token: auth.session_token.clone().filter(|s| !s.is_empty()),
        profile_target: None,
    };
    ensure!(
        creds.password.is_empty() || !creds.username.is_empty(),
        "password requires a username"
    );
    if preserve
        && creds.password.is_empty()
        && creds.session_token.is_none()
        && (creds.username.is_empty() || st.username.as_ref() == Some(&creds.username))
    {
        creds.username = st.username.clone().unwrap_or_default();
        if profile.tls.effective_mode() != Ok(TlsMode::Dev) {
            creds.password = st.password.clone().unwrap_or_default();
            creds.session_token = st.session_token.clone();
        }
    }
    Ok(creds)
}

fn activate(st: &mut AppState, selected: Option<Prepared>) -> Result<()> {
    #[cfg(windows)]
    st.clear_auth();
    #[cfg(unix)]
    {
        st.username = None;
        st.password = None;
        st.session_token = None;
    }
    st.last_error = None;
    st.cloud_rules.clear();
    st.cloud_rules_endpoint = None;
    st.cloud_rules_rev = 0;
    st.cloud_rules_synced = false;
    st.dns_log.clear();
    st.delivery.reset_decisions();
    st.delivery.set_server_peer(None);
    st.last_config_path = None;
    st.config_mtime = None;
    let Some(Prepared {
        yaml,
        profile,
        rules,
        credentials,
    }) = selected
    else {
        st.apply_launch_options(None, None);
        st.profile_yaml = None;
        st.server = None;
        st.server_str = None;
        st.tcp_server = None;
        st.transport = Default::default();
        st.transport_key.clear();
        st.tls = Default::default();
        st.sni = None;
        st.camouflage.clear();
        st.ech_enabled = false;
        st.ech_config_list_b64 = None;
        st.rebuild_effective_rules(Config::default())?;
        return Ok(());
    };
    // Match startup: resolve the peer on connect, so switching works offline.
    let stub = profile.dns_stub.as_deref().map(str::parse).transpose()?;
    apply_imported_profile_to_state(st, &profile, None, None, stub);
    st.transport_key = persist::desktop_transport_key(&profile);
    if !credentials.username.is_empty() {
        st.username = Some(credentials.username);
        st.password = Some(credentials.password).filter(|s| !s.is_empty());
    }
    if credentials.session_token.is_some() {
        st.session_token = credentials.session_token;
    }
    crate::flight_recorder::protect(st.password.iter().chain(st.session_token.iter()).cloned());
    st.profile_yaml = Some(yaml);
    let path = persist::default_rules_path();
    st.config_mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
    st.last_config_path = Some(path);
    st.rebuild_effective_rules(rules)?;
    Ok(())
}

fn reply(catalog: Catalog, retired_target: Option<String>) -> ControlResponse {
    ControlResponse::Profiles {
        profiles: catalog.entries.into_iter().map(|e| e.summary).collect(),
        retired_target,
    }
}

pub(super) async fn run(state: &SharedState, request: ControlRequest) -> Result<ControlResponse> {
    use ControlRequest::*;
    if matches!(request, ListProfiles) {
        let _state = state.lock().await;
        return Ok(reply(Catalog::load()?, None));
    }
    session_lifecycle::finish_dns_grace(state, None).await;
    let lifecycle = state.lock().await.lifecycle.clone();
    let _operation = lifecycle.lock().await;
    let mut st = state.lock().await;
    ensure!(
        !st.connected && !st.want_connected,
        "disconnect before managing profiles"
    );
    #[cfg(windows)]
    st.authorize(&caller_sid(), true)?;
    let mut catalog = Catalog::load()?;
    let mut retired = None;
    let mut retired_target = None;
    let mut staged = None;
    let mut refresh = true;
    match request {
        SaveProfile { id, name, yaml } => {
            let profile = ClientProfile::from_yaml_str(&yaml)?;
            validate(&profile, &st)?;
            let rules = profile.load_rules()?;
            let target = saved_credential_target(&yaml, id.as_deref())
                .context("invalid profile identity")?;
            let mut preserve = false;
            if let Some(id) = &id {
                let current = catalog
                    .active()
                    .filter(|e| &e.summary.id == id)
                    .context("active profile changed, reload before editing")?;
                let old = current.read_yaml()?;
                let previous = saved_credential_target(&old, Some(id));
                preserve = previous.as_ref() == Some(&target)
                    && st
                        .profile_yaml
                        .as_deref()
                        .and_then(|yaml| saved_credential_target(yaml, Some(id)))
                        .as_ref()
                        == Some(&target);
                if !preserve
                    || profile.tls.effective_mode() == Ok(TlsMode::Dev)
                    || profile
                        .auth
                        .password
                        .as_ref()
                        .is_some_and(|s| !s.is_empty())
                    || profile
                        .auth
                        .session_token
                        .as_ref()
                        .is_some_and(|s| !s.is_empty())
                    || profile
                        .auth
                        .username
                        .as_ref()
                        .is_some_and(|u| !u.is_empty() && st.username.as_ref() != Some(u))
                {
                    retired_target = previous;
                }
            }
            let credentials = prepare_credentials(&st, &profile, preserve)?;
            // A different account on the same server must never see stale
            // credentials, even if a Windows user cannot delete a vault item.
            #[cfg(windows)]
            let slot = id.clone().filter(|_| retired_target.is_none());
            #[cfg(unix)]
            let slot = id.clone();
            let entry = profiles::stage(slot, name, &profile, &credentials, &rules)?;
            let next = entry.summary.id.clone();
            if id.is_some() {
                let active = catalog
                    .entries
                    .iter_mut()
                    .find(|e| e.summary.active)
                    .unwrap();
                retired = Some(std::mem::replace(active, entry.clone()));
            } else {
                catalog.entries.push(entry.clone());
            }
            catalog.select(&next)?;
            staged = Some((entry, credentials));
        }
        SelectProfile { id } => catalog.select(&id)?,
        DeleteProfile { id } => {
            let index = catalog
                .entries
                .iter()
                .position(|e| e.summary.id == id)
                .context("unknown profile")?;
            let removed = catalog.entries.remove(index);
            retired_target = removed
                .read_yaml()
                .ok()
                .and_then(|yaml| saved_credential_target(&yaml, Some(&id)));
            refresh = removed.summary.active;
            if refresh && let Some(next) = catalog.entries.first_mut() {
                next.summary.active = true;
            }
            retired = Some(removed);
        }
        _ => anyhow::bail!("unsupported profile operation"),
    }
    let commit = || -> Result<Option<Prepared>> {
        let mut selected = if refresh {
            catalog.active().map(|entry| read(entry, &st)).transpose()?
        } else {
            None
        };
        // Windows credentials live in the interactive vault and are only
        // delivered to the active service in memory. Never write them to disk.
        if let (Some((_, creds)), Some(loaded)) = (&staged, &mut selected) {
            loaded.credentials = creds.clone();
        }
        catalog.commit()?;
        Ok(selected)
    };
    let selected = match commit() {
        Ok(value) => value,
        Err(error) => {
            if let Some((entry, _)) = staged {
                entry.remove_files();
            }
            return Err(error);
        }
    };
    if refresh {
        activate(&mut st, selected)?;
    }
    if let Some(old) = retired {
        old.remove_files();
    }
    Ok(reply(catalog, retired_target))
}

#[cfg(test)]
mod tests {
    use super::*;
    use dodo_bridge::control::{ControlRequest::*, ProfileSummary};
    use std::fs;

    fn yaml(host: &str) -> String {
        format!(
            "remote: {host}:443\ntls: {{mode: inline, ca_pem: test-ca}}\nrules: {{mode: rule, sync-cloud: false}}\n"
        )
    }

    fn state() -> SharedState {
        Arc::new(Mutex::new(
            super::super::trace_target_tests::make_test_state(),
        ))
    }

    async fn rpc(state: &SharedState, req: ControlRequest) -> Vec<ProfileSummary> {
        match dispatch(req, state).await.0 {
            ControlResponse::Profiles { profiles, .. } => profiles,
            other => panic!("unexpected profile reply {other:?}"),
        }
    }

    fn new_profile(name: &str, raw: String) -> ControlRequest {
        SaveProfile {
            id: None,
            name: name.into(),
            yaml: raw,
        }
    }

    #[tokio::test]
    async fn desktop_profiles_restore_legacy_and_separate_same_remote_accounts_and_rules() {
        let tmp = tempfile::tempdir().unwrap();
        persist::EMBEDDED_DIR
            .scope(tmp.path().to_owned(), async {
                let state = state();
                let legacy = yaml("vpn.test");
                persist::write_profile_yaml(&legacy).unwrap();
                persist::write_rules_yaml("mode: global\nsync-cloud: true\n").unwrap();
                persist::write_credentials(&StoredCredentials {
                    username: "alice".into(),
                    password: "first".into(),
                    ..Default::default()
                })
                .unwrap();
                let old = rpc(&state, ListProfiles).await;
                assert_eq!(old.len(), 1);
                assert_eq!(old[0].id, "legacy");
                assert!(!tmp.path().join("profiles.json").exists());
                let second = rpc(&state, new_profile("  Work  ", yaml("vpn.test"))).await;
                assert_eq!(second[1].name, "Work");
                let id = second[1].id.clone();
                assert!(second[1].active && !second[0].active);
                {
                    let st = state.lock().await;
                    assert!(
                        st.username.is_none()
                            && st.password.is_none()
                            && st.session_token.is_none()
                    );
                    assert!(!st.config_doc.sync_cloud);
                }
                #[cfg(unix)]
                assert!(matches!(
                    dispatch(
                        SetCredentials {
                            username: "bob".into(),
                            password: "second".into()
                        },
                        &state
                    )
                    .await
                    .0,
                    ControlResponse::Ok
                ));
                assert!(matches!(
                    dispatch(
                        PutConfigYaml {
                            yaml: "mode: off\nsync-cloud: false".into()
                        },
                        &state
                    )
                    .await
                    .0,
                    ControlResponse::Ok
                ));
                let saved = persist::default_profile_path();
                assert!(saved.starts_with(tmp.path().join("profiles")));
                rpc(
                    &state,
                    SelectProfile {
                        id: "legacy".into(),
                    },
                )
                .await;
                assert_eq!(
                    persist::default_profile_path(),
                    tmp.path().join("client.profile.yaml")
                );
                {
                    let st = state.lock().await;
                    #[cfg(unix)]
                    assert_eq!(st.password.as_deref(), Some("first"));
                    assert_eq!(st.mode, Mode::Global);
                }
                rpc(&state, SelectProfile { id: id.clone() }).await;
                {
                    let st = state.lock().await;
                    #[cfg(unix)]
                    assert_eq!(st.password.as_deref(), Some("second"));
                    assert_eq!(st.mode, Mode::Off);
                    assert!(!st.config_doc.sync_cloud);
                }
                let index = fs::read_to_string(tmp.path().join("profiles.json")).unwrap();
                assert!(!index.contains("alice") && !index.contains("second"));
                let remaining = rpc(&state, DeleteProfile { id }).await;
                assert_eq!(remaining, old);
                assert!(!saved.exists());
                assert!(
                    rpc(
                        &state,
                        DeleteProfile {
                            id: "legacy".into()
                        }
                    )
                    .await
                    .is_empty()
                );
                // An interrupted cleanup must not resurrect the deleted root profile.
                fs::write(tmp.path().join("client.profile.yaml"), &legacy).unwrap();
                assert!(!persist::default_profile_path().exists());
                assert!(!persist::credentials_path().exists());
                assert!(state.lock().await.profile_yaml.is_none());
                assert!(matches!(
                    dispatch(GetProfile, &state).await.0,
                    ControlResponse::Error { .. }
                ));
            })
            .await;
    }

    #[tokio::test]
    async fn desktop_profiles_update_is_bound_to_identity_and_fails_without_changing_selection() {
        let tmp = tempfile::tempdir().unwrap();
        persist::EMBEDDED_DIR
            .scope(tmp.path().to_owned(), async {
                let state = state();
                let raw = yaml("vpn.test");
                let list = rpc(
                    &state,
                    new_profile(
                        "",
                        format!("{raw}auth: {{username: bob, password: fixture}}\n"),
                    ),
                )
                .await;
                let id = list[0].id.clone();
                assert_eq!(list[0].name, "vpn.test:443");
                assert_eq!(state.lock().await.password.as_deref(), Some("fixture"));
                let file = persist::default_profile_path();
                assert!(!fs::read_to_string(&file).unwrap().contains("fixture"));
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let permissions = fs::metadata(persist::credentials_path())
                        .unwrap()
                        .permissions();
                    assert_eq!(permissions.mode() & 0o777, 0o600);
                }
                #[cfg(windows)]
                assert!(!persist::credentials_path().exists());
                let update = |yaml: String| SaveProfile {
                    id: Some(id.clone()),
                    name: "Renamed".into(),
                    yaml,
                };
                for bad in [
                    SelectProfile { id: "../".into() },
                    DeleteProfile { id: "../".into() },
                    update("invalid".into()),
                ] {
                    assert!(matches!(
                        dispatch(bad, &state).await.0,
                        ControlResponse::Error { .. }
                    ));
                    assert_eq!(rpc(&state, ListProfiles).await, list);
                    assert_eq!(file, persist::default_profile_path());
                }
                state.lock().await.want_connected = true;
                assert!(matches!(
                    dispatch(update(raw.clone()), &state).await.0,
                    ControlResponse::Error { .. }
                ));
                state.lock().await.want_connected = false;
                let renamed = rpc(&state, update(raw.clone())).await;
                assert_eq!(renamed[0].name, "Renamed");
                assert_eq!(renamed[0].id, id);
                assert_eq!(state.lock().await.password.as_deref(), Some("fixture"));
                let changed = dispatch(update(raw.replace("test-ca", "new-ca")), &state)
                    .await
                    .0;
                assert!(matches!(
                    changed,
                    ControlResponse::Profiles {
                        retired_target: Some(_),
                        ..
                    }
                ));
                assert!(state.lock().await.password.is_none());
                let token_profile = rpc(
                    &state,
                    new_profile("", format!("{raw}auth: {{session_token: token-value}}\n")),
                )
                .await;
                assert_eq!(
                    state.lock().await.session_token.as_deref(),
                    Some("token-value")
                );
                rpc(
                    &state,
                    DeleteProfile {
                        id: token_profile[0].id.clone(),
                    },
                )
                .await;
                assert_eq!(profiles::active_id().as_ref(), Some(&token_profile[1].id));
                assert_eq!(
                    state.lock().await.session_token.as_deref(),
                    Some("token-value")
                );
            })
            .await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn desktop_profiles_restore_launch_defaults_after_custom_dns_and_pump_flags() {
        let tmp = tempfile::tempdir().unwrap();
        persist::EMBEDDED_DIR.scope(tmp.path().to_owned(), async {
            let state = state();
            let stub: SocketAddr = "127.0.0.1:15353".parse().unwrap();
            {
                let mut st = state.lock().await;
                st.launch_apply_netcfg = false;
                st.launch_no_tun_pump = false;
                st.launch_no_helper = false;
                st.launch_dns_stub = Some(stub);
            }
            let custom = format!("{}no_helper: true\nno_tun_pump: true\napply_netcfg: true\ndns_stub: 127.0.0.1:34567\n", yaml("custom.test"));
            rpc(&state, new_profile("A", custom)).await;
            {
                let st = state.lock().await;
                assert!(st.no_tun_pump && st.apply_netcfg && st.no_helper);
                assert_ne!(st.dns_stub, Some(stub));
            }
            rpc(&state, new_profile("B", yaml("ordinary.test"))).await;
            let st = state.lock().await;
            assert!(!st.no_tun_pump && !st.apply_netcfg && !st.no_helper);
            assert_eq!(st.dns_stub, Some(stub));
        }).await;
    }

    #[tokio::test]
    async fn desktop_profiles_retire_saved_login_on_user_or_dev_update() {
        let tmp = tempfile::tempdir().unwrap();
        persist::EMBEDDED_DIR
            .scope(tmp.path().to_owned(), async {
                for (base, auth) in [
                    (yaml("vpn.test"), "auth: {username: changed}"),
                    (
                        "remote: 127.0.0.1:4444\ntls: {mode: dev}\nrules: {mode: rule}\n".into(),
                        "",
                    ),
                ] {
                    let state = state();
                    let list = rpc(
                        &state,
                        new_profile(
                            "one",
                            format!("{base}auth: {{username: first, password: fixture}}"),
                        ),
                    )
                    .await;
                    let old = list.iter().find(|p| p.active).unwrap();
                    let req = SaveProfile {
                        id: Some(old.id.clone()),
                        name: "updated".into(),
                        yaml: format!("{base}{auth}"),
                    };
                    let ControlResponse::Profiles {
                        profiles,
                        retired_target,
                    } = dispatch(req, &state).await.0
                    else {
                        panic!("expected profile change")
                    };
                    assert_eq!(
                        retired_target,
                        saved_credential_target(&base, Some(&old.id))
                    );
                    let active = profiles.iter().find(|p| p.active).unwrap();
                    assert!(state.lock().await.password.is_none());
                    if cfg!(windows) {
                        assert_ne!(active.id, old.id);
                    }
                }
            })
            .await;
    }
}
