//! Dispatch user input through the mounted native UI, with no service or user files.
use crate::DEFAULT_WINDOW_SIZE;
use crate::client::{ClientBridge, WorkerCommand};
use crate::host::DodoHost;
use crate::state::{AppModel, MainTab, SettingsSection};
use oxiview::base::Point;
use oxiview::desktop::{PointerButton, WindowEvent};
use oxiview::{NodeId, UiTree};
use std::time::Duration;

fn find(tree: &UiTree, id: NodeId, label: &str) -> Option<NodeId> {
    if tree
        .semantics(id)
        .unwrap()
        .is_some_and(|s| s.label == label)
    {
        return Some(id);
    }
    tree.children(id)
        .unwrap()
        .iter()
        .find_map(|&child| find(tree, child, label))
}

fn flush(tree: &mut UiTree) {
    for _ in 0..2 {
        tree.flush_updates(DEFAULT_WINDOW_SIZE, |_, _, _| {})
            .unwrap();
    }
}

fn click(tree: &mut UiTree, label: &str) {
    flush(tree);
    let id = find(tree, tree.root(), label).unwrap_or_else(|| panic!("missing {label}"));
    let [x0, y0, x1, y1] = tree.bounds(id).unwrap().edges();
    let position = Point::new((x0 + x1) * 0.5, (y0 + y1) * 0.5);
    for pressed in [true, false] {
        tree.dispatch(
            &WindowEvent::PointerButton {
                button: PointerButton::Primary,
                pressed,
                position,
                timestamp: Duration::from_millis(10),
            },
            DEFAULT_WINDOW_SIZE,
            |_, _, _| {},
        )
        .unwrap();
    }
    flush(tree);
}

#[test]
fn manage_profiles_opens_the_editor_without_sending_a_request() {
    let mut tree = UiTree::new().unwrap();
    let (bridge, requests) = ClientBridge::recording();
    let model = AppModel::new(bridge, false).unwrap();
    let _host = DodoHost::mount(&mut tree, model.clone(), false).unwrap();
    click(&mut tree, "Manage profiles");
    assert_eq!(model.tab.get().unwrap(), MainTab::Settings);
    assert_eq!(
        model.settings_section.get().unwrap(),
        SettingsSection::ProfileSystem
    );
    assert!(find(&tree, tree.root(), "Profile name").is_some());
    assert!(!matches!(
        requests.try_recv(),
        Ok(WorkerCommand::Request { .. })
    ));
}

fn finish_refresh(model: &AppModel) {
    model.handle_response(
        crate::client::RequestTag::InitialPrefs,
        0,
        Ok(dodo_bridge::ControlResponse::Prefs {
            flush_dns_on_start: true,
            transport_mode: Default::default(),
            tcp_available: false,
            capacity: Default::default(),
        }),
    );
    assert!(!model.profile_busy.get().unwrap());
}

#[test]
fn switching_profiles_waits_for_confirmation_and_never_reuses_credentials() {
    use crate::client::RequestTag;
    use crate::state::ConnState;
    use dodo_bridge::control::{ControlRequest, ControlResponse};
    let mut tree = UiTree::new().unwrap();
    let (bridge, requests) = ClientBridge::recording();
    let model = AppModel::new(bridge, false).unwrap();
    model.handle_response(
        RequestTag::ListProfiles,
        0,
        Ok(ControlResponse::Profiles {
            profiles: [("香港 · 工作", "hk"), ("新加坡", "sg")]
                .into_iter()
                .map(|(name, id)| crate::state::ProfileSummary {
                    id: id.into(),
                    name: name.into(),
                    remote: format!("{id}.dodo.plus:4433"),
                    active: id == "hk",
                })
                .collect(),
            retired_target: None,
        }),
    );
    model.conn_state.set(ConnState::Connected).unwrap();
    model.has_password.set(true).unwrap();
    let _host = DodoHost::mount(&mut tree, model.clone(), false).unwrap();
    click(&mut tree, "新加坡");
    assert!(requests.try_recv().is_err());
    assert!(model.profile_msg.get().unwrap().is_some());

    model.conn_state.set(ConnState::Disconnected).unwrap();
    model.want_connected.set(false).unwrap();
    model.auth_pass.set("unsaved".into()).unwrap();
    click(&mut tree, "新加坡");
    assert!(matches!(requests.try_recv(), Ok(WorkerCommand::Request {
        tag: RequestTag::SelectProfile, request: ControlRequest::SelectProfile { id }
    }) if id == "sg"));
    assert_eq!(model.profile_name.get().unwrap(), "香港 · 工作");
    let mut profiles = model.profiles.get().unwrap();
    for profile in &mut profiles {
        profile.active = profile.id == "sg";
    }
    model.handle_response(
        RequestTag::SelectProfile,
        0,
        Ok(ControlResponse::Profiles {
            profiles,
            retired_target: None,
        }),
    );
    requests.try_iter().for_each(drop);
    assert!(model.profile_busy.get().unwrap());
    click(&mut tree, "Connect or disconnect");
    assert!(requests.try_recv().is_err());
    finish_refresh(&model);
    flush(&mut tree);
    assert_eq!(model.profile_name.get().unwrap(), "新加坡");
    assert_eq!(
        model.endpoint.get().unwrap().as_deref(),
        Some("sg.dodo.plus:4433")
    );
    assert!(model.auth_pass.get().unwrap().is_empty());
    assert!(!model.has_password.get().unwrap());
    for (name, selected) in [("新加坡", true), ("香港 · 工作", false)] {
        let id = find(&tree, tree.root(), name).unwrap();
        assert_eq!(
            tree.semantics(id).unwrap().unwrap().selected,
            Some(selected)
        );
    }
}

#[test]
fn editor_separates_new_and_update_and_confirms_the_exact_delete_target() {
    use crate::client::RequestTag;
    use crate::state::ProfileSummary;
    use dodo_bridge::control::{ControlRequest, ControlResponse};
    let mut tree = UiTree::new().unwrap();
    let (bridge, requests) = ClientBridge::recording();
    let model = AppModel::new(bridge, false).unwrap();
    let _host = DodoHost::mount(&mut tree, model.clone(), false).unwrap();
    click(&mut tree, "Go to Settings");
    let draft = "remote: 127.0.0.1:4433";
    model.profile_name.set("Work".into()).unwrap();
    model.profile_yaml.set(draft.into()).unwrap();
    click(&mut tree, "Add profile");
    assert!(matches!(requests.try_recv(), Ok(WorkerCommand::Request {
        request: ControlRequest::SaveProfile { id: None, name, yaml }, ..
    }) if name == "Work" && yaml == draft));
    let activate = |id: &str| {
        model.handle_response(
            RequestTag::ImportProfile,
            0,
            Ok(ControlResponse::Profiles {
                profiles: vec![ProfileSummary {
                    id: id.into(),
                    name: "Work".into(),
                    remote: "127.0.0.1:4433".into(),
                    active: true,
                }],
                retired_target: None,
            }),
        );
        finish_refresh(&model);
        requests.try_iter().for_each(drop);
    };
    activate("one");
    model.profile_name.set("Renamed".into()).unwrap();
    model.profile_yaml.set(draft.into()).unwrap();
    click(&mut tree, "Update profile");
    assert!(matches!(requests.try_recv(), Ok(WorkerCommand::Request {
        request: ControlRequest::SaveProfile { id: Some(id), name, .. }, ..
    }) if id == "one" && name == "Renamed"));
    activate("one");
    click(&mut tree, "Delete active profile");
    assert!(requests.try_recv().is_err());
    click(&mut tree, "Cancel delete");
    assert!(requests.try_recv().is_err());
    click(&mut tree, "Delete active profile");
    activate("two");
    flush(&mut tree);
    assert!(find(&tree, tree.root(), "Confirm delete").is_none());
    click(&mut tree, "Delete active profile");
    click(&mut tree, "Confirm delete");
    assert!(matches!(requests.try_recv(), Ok(WorkerCommand::Request {
        request: ControlRequest::DeleteProfile { id }, ..
    }) if id == "two"));
}

#[test]
fn many_long_profiles_are_reachable_at_minimum_window_size() {
    use crate::state::ProfileSummary;
    use oxiview::base::Size;
    let mut tree = UiTree::new().unwrap();
    let (bridge, requests) = ClientBridge::recording();
    let model = AppModel::new(bridge, true).unwrap();
    let viewport = Size::new(840., 540.);
    model.viewport_width.set(viewport.width()).unwrap();
    model.locale.set(crate::i18n::Locale::En).unwrap();
    model
        .profiles
        .set(
            (0..32)
                .map(|i| ProfileSummary {
                    id: i.to_string(),
                    name: format!("{}-{i}", "W".repeat(70)),
                    remote: format!("{}.example.com:4433", "x".repeat(60)),
                    active: i == 0,
                })
                .collect(),
        )
        .unwrap();
    let _host = DodoHost::mount(&mut tree, model.clone(), false).unwrap();
    let settle = |tree: &mut UiTree| {
        for _ in 0..2 {
            tree.flush_updates(viewport, |_, _, _| {}).unwrap();
        }
    };
    settle(&mut tree);
    let last = find(&tree, tree.root(), &format!("{}-31", "W".repeat(70))).unwrap();
    assert!(tree.reveal_node(last).unwrap());
    settle(&mut tree);
    let [x0, y0, x1, y1] = tree.bounds(last).unwrap().edges();
    assert!(
        x0 >= 0. && x1 <= 220. && y0 >= 0. && y1 <= viewport.height(),
        "item bounds {:?}",
        tree.bounds(last)
    );
    assert!(tree.invoke_action(last, "dodo.select-profile").unwrap());
    assert!(matches!(requests.try_recv(), Ok(WorkerCommand::Request {
        request: dodo_bridge::ControlRequest::SelectProfile { id }, ..
    }) if id == "31"));
}

#[test]
fn lost_mutation_reply_discards_stale_credentials_and_reconciles_before_unlocking() {
    use crate::client::RequestTag;
    use crate::state::ProfileSummary;
    use dodo_bridge::control::{ControlRequest, ControlResponse};
    let _tree = UiTree::new().unwrap();
    for mutation in [
        RequestTag::ImportProfile,
        RequestTag::UpdateProfile,
        RequestTag::SelectProfile,
        RequestTag::DeleteProfile,
    ] {
        let (bridge, requests) = ClientBridge::recording();
        let model = AppModel::new(bridge, false).unwrap();
        let active = |id: &str| ProfileSummary {
            id: id.into(),
            name: id.into(),
            remote: "example.com:443".into(),
            active: true,
        };
        model.profiles.set(vec![active("old")]).unwrap();
        model.auth_user.set("old account".into()).unwrap();
        model.auth_pass.set("draft".into()).unwrap();
        model.has_password.set(true).unwrap();
        model.profile_yaml.set("old".into()).unwrap();
        model.profile_busy.set(true).unwrap();
        model.handle_response(mutation, 0, Err("credential store unavailable".into()));
        assert!(model.profile_busy.get().unwrap());
        assert!(model.auth_user.get().unwrap().is_empty());
        assert!(model.auth_pass.get().unwrap().is_empty());
        assert!(model.profile_yaml.get().unwrap().is_empty());
        assert!(!model.has_password.get().unwrap());
        assert!(model.profiles.get().unwrap().is_empty());
        assert!(matches!(
            requests.try_recv(),
            Ok(WorkerCommand::Request {
                request: ControlRequest::ListProfiles,
                ..
            })
        ));
        let refresh = requests.try_iter().collect::<Vec<_>>();
        assert!(refresh.iter().any(|r| matches!(
            r,
            WorkerCommand::Request {
                request: ControlRequest::GetProfile,
                ..
            }
        )));
        model.connect();
        assert!(requests.try_recv().is_err());
        model.handle_response(
            RequestTag::ListProfiles,
            0,
            Ok(ControlResponse::Profiles {
                profiles: vec![active("new")],
                retired_target: None,
            }),
        );
        finish_refresh(&model);
        assert_eq!(model.profile_name.get().unwrap(), "new");
        assert_eq!(
            model.profile_msg.get().unwrap().as_deref(),
            Some("credential store unavailable")
        );
    }
}

#[test]
fn rejected_profile_yaml_keeps_the_editor_draft() {
    use crate::client::RequestTag;
    use dodo_bridge::control::ControlResponse;
    let _tree = UiTree::new().unwrap();
    let (bridge, requests) = ClientBridge::recording();
    let model = AppModel::new(bridge, false).unwrap();
    model.profile_yaml.set("draft".into()).unwrap();
    model.profile_busy.set(true).unwrap();
    model.handle_response(
        RequestTag::UpdateProfile,
        0,
        Ok(ControlResponse::Error {
            code: "profile_management_failed".into(),
            message: "invalid YAML".into(),
        }),
    );
    assert!(!model.profile_busy.get().unwrap());
    assert_eq!(model.profile_yaml.get().unwrap(), "draft");
    assert!(requests.try_recv().is_err());
}

#[test]
fn interrupted_refresh_retries_only_when_the_service_is_reachable() {
    use crate::client::RequestTag;
    use dodo_bridge::control::{ControlRequest, ControlResponse};
    let _tree = UiTree::new().unwrap();
    let (bridge, requests) = ClientBridge::recording();
    let model = AppModel::new(bridge, false).unwrap();
    model.switch_profile("new".into());
    // The original startup preference response may still be queued.
    model.handle_response(
        RequestTag::InitialPrefs,
        0,
        Err("startup unavailable".into()),
    );
    assert!(model.profile_busy.get().unwrap());
    model.handle_response(RequestTag::SelectProfile, 0, Err("reply lost".into()));
    requests.try_iter().for_each(drop);
    for tag in [
        RequestTag::ListProfiles,
        RequestTag::InitialPrefs,
        RequestTag::PollStatus,
    ] {
        model.handle_response(tag, 0, Err("offline".into()));
    }
    assert!(model.profile_busy.get().unwrap());
    assert!(requests.try_recv().is_err());
    let status = serde_json::from_value(serde_json::json!({
        "op":"status", "connected":false, "mode":"rule", "profile_loaded":false
    }))
    .unwrap();
    model.handle_response(RequestTag::PollStatus, 0, Ok(status));
    assert!(matches!(
        requests.try_recv(),
        Ok(WorkerCommand::Request {
            request: ControlRequest::ListProfiles,
            ..
        })
    ));
    model.handle_response(
        RequestTag::ListProfiles,
        0,
        Ok(ControlResponse::Profiles {
            profiles: vec![],
            retired_target: None,
        }),
    );
    finish_refresh(&model);
    assert_eq!(
        model.profile_msg.get().unwrap().as_deref(),
        Some("reply lost")
    );
}

#[test]
fn rename_reads_current_rules_and_never_overwrites_user_edits() {
    use crate::client::RequestTag;
    use crate::state::ProfileSummary;
    use dodo_bridge::control::{ControlRequest, ControlResponse};
    let _tree = UiTree::new().unwrap();
    let (bridge, requests) = ClientBridge::recording();
    let model = AppModel::new(bridge, false).unwrap();
    let stored = "remote: vpn.test:443\nrules: {mode: rule, sync-cloud: true}";
    let draft = "remote: changed.test:443\nrules: {mode: off}";
    let load = || {
        model
            .profiles
            .set(vec![ProfileSummary {
                id: "office".into(),
                name: "Office".into(),
                remote: "vpn.test:443".into(),
                active: true,
            }])
            .unwrap();
        model.handle_response(
            RequestTag::InitialProfile,
            0,
            Ok(ControlResponse::ProfileYaml {
                yaml: stored.into(),
                profile_id: Some("office".into()),
            }),
        );
        model.profile_name.set("Work".into()).unwrap();
        model.update_profile_yaml();
        let WorkerCommand::Request {
            tag,
            request: ControlRequest::GetConfigYaml,
        } = requests.try_recv().unwrap()
        else {
            panic!("rename must read fresh config")
        };
        tag
    };
    let new_rules = || {
        Ok(ControlResponse::ConfigYaml {
            yaml: "mode: global\nsync-cloud: false".into(),
        })
    };
    let tag = load();
    model.profile_yaml.set(draft.into()).unwrap();
    model.handle_response(tag, 0, new_rules());
    assert!(requests.try_recv().is_err());
    assert_eq!(model.profile_yaml.get().unwrap(), draft);
    model.update_profile_yaml();
    assert!(
        matches!(requests.try_recv(),Ok(WorkerCommand::Request{request:ControlRequest::SaveProfile{yaml,..},..}) if yaml==draft)
    );
    model.handle_response(
        RequestTag::UpdateProfile,
        0,
        Ok(ControlResponse::Error {
            code: "invalid".into(),
            message: "rejected".into(),
        }),
    );
    let tag = load();
    model.handle_response(tag, 0, new_rules());
    let WorkerCommand::Request {
        request:
            ControlRequest::SaveProfile {
                id: Some(id),
                name,
                yaml,
            },
        ..
    } = requests.try_recv().unwrap()
    else {
        panic!("missing profile update")
    };
    assert_eq!(id, "office");
    assert_eq!(name, "Work");
    let rules = dodo_core::ClientProfile::from_yaml_str(&yaml)
        .unwrap()
        .load_rules()
        .unwrap();
    assert_eq!(rules.mode, dodo_core::Mode::Global);
    assert!(!rules.sync_cloud);
}
