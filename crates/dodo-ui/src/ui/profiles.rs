//! Desktop profile selection and management. Only the service can change the active profile.
use crate::state::{AppModel, MainTab, PlatformIntent, ProfileSummary, SettingsSection};
use crate::ui::{
    LayoutExt, action_chip, card_patch, dlabel, hdivider, keyed_for, label_ellipsis,
    primary_action, px, roles, secondary_action, show, tlabel, typeface, wrapping_row,
};
use oxiview::base::PointerCursor;
use oxiview::input::{Action, FocusPolicy, NodeSemantics, SemanticRole};
use oxiview::style::linear::TypeRole;
use oxiview::style::{Alignment, ContentAlignment, Edges, LayoutPatch, Length, StylePatch};
use oxiview::{ScrollArea, TextArea, TextField, View, node};

pub(super) fn open_manager(model: &AppModel) {
    let _ = model
        .settings_section
        .set_if_changed(SettingsSection::ProfileSystem);
    let _ = model.tab.set_if_changed(MainTab::Settings);
}

pub(super) fn sidebar_profiles(model: &AppModel) -> View {
    let loc = model.locale;
    let profiles = model.profiles;
    let manage = model.clone();
    let switch = model.clone();
    let busy = model.profile_busy;
    let msg = model.profile_msg;
    let tab = model.tab;
    let section = model.settings_section;
    let rows = keyed_for(
        move || profiles.get(),
        // keyed_for constructs each row once, so edits and selection must invalidate it.
        |p| (p.id.clone(), p.name.clone(), p.remote.clone(), p.active),
        move |profile| Ok(profile_row(&switch, profile)),
    )
    .style_patch(StylePatch::layout(
        LayoutPatch::column(px(4.0)).width(Length::Percent(1.0)),
    ));
    let inner = node()
        .style_patch(StylePatch::layout(LayoutPatch::column(px(4.0))))
        .child(rows)
        .child(show(
            move || Ok(profiles.with(Vec::is_empty)? && !busy.get()?),
            move || {
                Ok(tlabel(
                    loc,
                    "暂无配置",
                    "No saved profiles",
                    TypeRole::BodySm,
                    roles::SECONDARY,
                ))
            },
        ));
    let list = ScrollArea::default()
        .vertical("Saved profiles", inner)
        .expect("valid profile list")
        .style_patch(StylePatch::layout(LayoutPatch::new().fill()));

    node()
        .style_patch(StylePatch::layout(
            LayoutPatch::column(px(6.0))
                .padding(Edges::horizontal(px(10.0)))
                .fill(),
        ))
        .child(hdivider())
        .child(
            node()
                .style_patch(StylePatch::layout(
                    LayoutPatch::row(px(4.0))
                        .padding(Edges::left(px(10.0)))
                        .align_items(Alignment::Center)
                        .justify_content(ContentAlignment::SpaceBetween)
                        .fixed(),
                ))
                .child(tlabel(
                    loc,
                    "连接配置",
                    "PROFILES",
                    TypeRole::CaptionXs,
                    roles::SECONDARY,
                ))
                .child(action_chip(
                    "Manage profiles",
                    tlabel(loc, "管理", "Manage", TypeRole::LabelSm, roles::ACCENT_TEXT),
                    roles::CHIP_BTN,
                    26.0,
                    8.0,
                    move || open_manager(&manage),
                )),
        )
        .child(list)
        .child(show(
            move || {
                Ok((busy.get()? || msg.get()?.is_some())
                    && !(tab.get()? == MainTab::Settings
                        && section.get()? == SettingsSection::ProfileSystem))
            },
            move || {
                Ok(
                    oxiview::text("", crate::ui::typeface_single_line(TypeRole::CaptionXs))
                        .theme_type(roles::SECONDARY)
                        .bind_text(move || {
                            if busy.get()? {
                                Ok(loc
                                    .get()?
                                    .pick("正在更新配置…", "Updating profiles…")
                                    .into())
                            } else {
                                Ok(msg.get()?.unwrap_or_default())
                            }
                        }),
                )
            },
        ))
}

fn profile_row(model: &AppModel, profile: ProfileSummary) -> View {
    let switch = model.clone();
    let ProfileSummary {
        id,
        name,
        remote,
        active,
    } = profile;
    let mut row = node()
        .theme_type(if active {
            roles::NAV_ITEM_ACTIVE
        } else {
            roles::NAV_ITEM
        })
        .style_patch(StylePatch {
            layout: LayoutPatch::row(px(8.0))
                .align_items(Alignment::Center)
                .height(px(46.0))
                .padding(Edges::horizontal(px(10.0)))
                .fixed(),
            cursor: Some(Some(PointerCursor::Hand)),
            ..Default::default()
        })
        .focusable(FocusPolicy::Tab)
        .semantics(
            NodeSemantics::new(SemanticRole::Button, &name)
                .with_value(&remote)
                .with_selected(active),
        )
        .on_action(Action::new("dodo.select-profile", &name), move |_, _, _| {
            if !active {
                switch.switch_profile(id.clone());
            }
        })
        .activate_with("dodo.select-profile");
    if active {
        row = row.child(
            node()
                .theme_type(roles::NAV_BAR)
                .style_patch(StylePatch::layout(
                    LayoutPatch::new().width(px(2.0)).height(px(26.0)).fixed(),
                )),
        );
    }
    row = row.child(
        node()
            .style_patch(StylePatch::layout(LayoutPatch::column(px(1.0)).fill()))
            .child(label_ellipsis(&name, TypeRole::LabelLg, roles::INK))
            .child(label_ellipsis(
                &remote,
                TypeRole::CaptionXs,
                roles::SECONDARY,
            )),
    );
    if active {
        row = row.child(tlabel(
            model.locale,
            "当前",
            "Active",
            TypeRole::CaptionXs,
            roles::INK,
        ));
    }
    row
}

pub(super) fn profile_card(model: &AppModel) -> View {
    let loc = model.locale;
    let profiles = model.profiles;
    let msg = model.profile_msg;
    let busy = model.profile_busy;
    let conn = model.conn_state;
    let pick = model.clone();
    let reload = model.clone();
    let add = model.clone();
    let update = model.clone();
    let remove = model.clone();
    let title = dlabel(TypeRole::TitleSm, roles::INK, move || {
        let l = loc.get()?;
        Ok(match profiles.get()?.into_iter().find(|p| p.active) {
            Some(p) => format!("{} · {}", l.pick("当前配置", "Active profile"), p.name),
            None => l.pick("导入连接配置", "Import profile").into(),
        })
    });
    let feedback = dlabel(TypeRole::BodySm, roles::SECONDARY, move || {
        let l = loc.get()?;
        if busy.get()? {
            return Ok(l.pick("正在更新配置…", "Updating profiles…").into());
        }
        let connected = conn.get()?.can_disconnect();
        Ok(msg.get()?.unwrap_or_else(|| {
            if connected {
                l.pick(
                    "请先断开连接，再管理配置。",
                    "Disconnect before editing profiles.",
                )
            } else {
                l.pick(
                    "新增后将切换到新配置。",
                    "New profiles become active when saved.",
                )
            }
            .into()
        }))
    });
    node()
        .theme_type(roles::CARD)
        .style_patch(card_patch(10.0, 16.0))
        .child(title)
        .child(tlabel(
            loc,
            "配置名称",
            "Profile name",
            TypeRole::LabelSm,
            roles::SECONDARY,
        ))
        .child(TextField::new("").bound_view(
            "Profile name",
            typeface(TypeRole::BodyMd),
            model.profile_name,
        ))
        .child(
            node()
                .style_patch(StylePatch::layout(wrapping_row(8.0)))
                .child(secondary_action(
                    "Choose YAML file",
                    tlabel(
                        loc,
                        "选择 .yaml",
                        "Choose .yaml",
                        TypeRole::LabelSm,
                        roles::INK,
                    ),
                    28.0,
                    10.0,
                    move || pick.queue_platform(PlatformIntent::PickProfileYaml),
                ))
                .child(secondary_action(
                    "Load current profile",
                    tlabel(
                        loc,
                        "加载当前",
                        "Reload active",
                        TypeRole::LabelSm,
                        roles::INK,
                    ),
                    28.0,
                    10.0,
                    move || {
                        reload.bridge.send(
                            crate::client::RequestTag::GetProfile,
                            dodo_bridge::control::ControlRequest::GetProfile,
                        )
                    },
                )),
        )
        .child(
            TextArea::new("")
                .with_placeholder("kind: client\nremote: host:4433\ntls:\n  mode: inline\n...")
                .min_height(160.0)
                .bound_view(
                    "Profile YAML",
                    typeface(TypeRole::CodeMd),
                    model.profile_yaml,
                ),
        )
        .child(
            node()
                .style_patch(StylePatch::layout(wrapping_row(8.0)))
                .child(primary_action(
                    "Add profile",
                    tlabel(
                        loc,
                        "新增配置",
                        "Add profile",
                        TypeRole::LabelSm,
                        roles::ON_ACCENT_TEXT,
                    ),
                    30.0,
                    12.0,
                    move || add.import_profile_yaml(),
                ))
                .child(show(
                    move || profiles.with(|ps| ps.iter().any(|p| p.active)),
                    move || {
                        let m = update.clone();
                        Ok(secondary_action(
                            "Update profile",
                            tlabel(
                                loc,
                                "更新当前",
                                "Update active",
                                TypeRole::LabelSm,
                                roles::INK,
                            ),
                            30.0,
                            12.0,
                            move || m.update_profile_yaml(),
                        ))
                    },
                )),
        )
        .child(feedback)
        .child(keyed_for(
            move || Ok(profiles.get()?.into_iter().filter(|p| p.active).collect()),
            |p| (p.id.clone(), p.name.clone()),
            move |profile| Ok(delete_profile_control(&remove, profile)),
        ))
}

// The confirmation is scoped to the rendered profile. Switching targets drops
// the old confirmation so it cannot authorize removal of a different profile.
fn delete_profile_control(model: &AppModel, profile: ProfileSummary) -> View {
    let loc = model.locale;
    let remove = model.clone();
    oxiview::component(move || {
        let confirming =
            oxiview::signal(false).map_err(|e| oxiview::UiError::Reactive(e.to_string()))?;
        Ok(node()
            .style_patch(StylePatch::layout(LayoutPatch::column(px(8.0))))
            .child(hdivider())
            .child(show(
                move || Ok(!confirming.get()?),
                move || {
                    Ok(node()
                        .style_patch(StylePatch::layout(wrapping_row(8.0)))
                        .child(action_chip(
                            "Delete active profile",
                            tlabel(
                                loc,
                                "删除当前配置",
                                "Delete active profile",
                                TypeRole::LabelSm,
                                roles::ERR_TEXT,
                            ),
                            roles::CHIP_BTN,
                            28.0,
                            10.0,
                            move || {
                                let _ = confirming.set(true);
                            },
                        )))
                },
            ))
            .child(show(
                move || confirming.get(),
                move || {
                    let m = remove.clone();
                    let id = profile.id.clone();
                    let name = profile.name.clone();
                    Ok(node()
                        .style_patch(StylePatch::layout(LayoutPatch::column(px(8.0))))
                        .child(dlabel(TypeRole::BodySm, roles::ERR_TEXT, move || {
                            Ok(match loc.get()? {
                                crate::i18n::Locale::Zh => {
                                    format!("确认删除「{name}」及其凭据？此操作无法撤销。")
                                }
                                crate::i18n::Locale::En => format!(
                                    "Delete “{name}” and its credentials? This cannot be undone."
                                ),
                            })
                        }))
                        .child(
                            node()
                                .style_patch(StylePatch::layout(wrapping_row(8.0)))
                                .child(secondary_action(
                                    "Cancel delete",
                                    tlabel(loc, "取消", "Cancel", TypeRole::LabelSm, roles::INK),
                                    28.0,
                                    10.0,
                                    move || {
                                        let _ = confirming.set(false);
                                    },
                                ))
                                .child(action_chip(
                                    "Confirm delete",
                                    tlabel(
                                        loc,
                                        "确认删除",
                                        "Delete",
                                        TypeRole::LabelSm,
                                        roles::ERR_TEXT,
                                    ),
                                    roles::DANGER_BUTTON,
                                    28.0,
                                    10.0,
                                    move || {
                                        let _ = confirming.set(false);
                                        m.delete_profile(id.clone());
                                    },
                                )),
                        ))
                },
            )))
    })
}
