//! S6a/S6b Settings screen: Transport (QUIC/TLS-TCP + channels), Capacity (7 fields), Profile YAML, Credentials, System & Reset.

use crate::i18n::Locale;
use crate::state::{AppModel, PlatformIntent, SettingsSection};
use crate::ui::{
    LayoutExt, ViewThemeExt, action_chip, card_patch, dlabel, hdivider, label, localized_control,
    primary_action, px, roles, secondary_action, seg_option_fill, seg_track_full, show, tlabel,
    typeface,
};
use dodo_core::profile::TransportMode;
use oxiview::base::PointerCursor;
use oxiview::input::{FocusPolicy, NodeSemantics, PointerEventKind, SemanticRole};
use oxiview::style::linear::TypeRole;
use oxiview::style::{Alignment, ContentAlignment, Edges, LayoutPatch, Length, StylePatch};
use oxiview::{Select, SelectOption, Signal, TextArea, TextField, Toggle, ToggleKind, View, node};

mod oxi {
    oxiview::oxi_module!("src/ui/settings_screen.oxi", "theme.toml");
}
pub(crate) use oxi::settings_screen;

pub(crate) fn settings_root() -> StylePatch {
    StylePatch::layout(
        LayoutPatch::row(px(16.0))
            .width(Length::Percent(1.0))
            .align_items(Alignment::Start),
    )
}

pub(crate) fn settings_body() -> StylePatch {
    StylePatch::layout(LayoutPatch::column(px(16.0)).fill())
}

pub(crate) fn settings_subnav(model: &AppModel) -> View {
    node()
        .theme_type(roles::CARD)
        .style_patch(StylePatch::layout(
            LayoutPatch::column(px(4.0))
                .width(px(196.0))
                .padding(Edges::all(px(10.0)))
                .border_width(Edges::all(1.0))
                .align_self(Alignment::Start)
                .fixed(),
        ))
        .child(subnav_item(
            model,
            SettingsSection::TransportCapacity,
            "连接传输与容量",
            "Transport & Capacity",
        ))
        .child(subnav_item(
            model,
            SettingsSection::ProfileSystem,
            "配置文件、凭据与系统",
            "Profile, Auth & System",
        ))
}

fn subnav_item(
    model: &AppModel,
    section: SettingsSection,
    zh: &'static str,
    en: &'static str,
) -> View {
    let sec_sig = model.settings_section;
    let loc = model.locale;
    let bar = show(
        move || Ok(sec_sig.get()? == section),
        move || {
            Ok(node().theme_type(roles::NAV_BAR).style_patch(StylePatch::layout(
                LayoutPatch::new().width(px(2.0)).height(px(16.0)).fixed(),
            )))
        },
    );
    let set_sig = sec_sig;
    node()
        .bind_variant_when(roles::NAV_ITEM, roles::NAV_ITEM_ACTIVE, move || {
            Ok(sec_sig.get()? == section)
        })
        .style_patch(StylePatch {
            layout: LayoutPatch::row(px(8.0))
                .height(px(32.0))
                .align_items(Alignment::Center)
                .padding(Edges::horizontal(px(10.0)))
                .fixed(),
            cursor: Some(Some(PointerCursor::Hand)),
            ..Default::default()
        })
        .focusable(FocusPolicy::Tab)
        .semantics(NodeSemantics::new(SemanticRole::Tab, en))
        .on_pointer(move |evt, _, _| {
            if evt.kind == PointerEventKind::Up {
                let _ = set_sig.set_if_changed(section);
            }
        })
        .child(bar)
        .child(tlabel(loc, zh, en, TypeRole::LabelSm, roles::INK))
}

pub(crate) fn transport_capacity_branch(model: &AppModel) -> View {
    let sec = model.settings_section;
    let m = model.clone();
    show(
        move || Ok(sec.get()? == SettingsSection::TransportCapacity),
        move || {
            Ok(node()
                .style_patch(StylePatch::layout(LayoutPatch::column(px(16.0))))
                .child(transport_card(&m))
                .child(capacity_card(&m)))
        },
    )
}

fn transport_card(model: &AppModel) -> View {
    let loc = model.locale;
    let mode_sig = model.transport_mode;
    let tcp_avail = model.tcp_available;
    let ch_sig = model.tcp_channels_choice;
    let custom_sig = model.tcp_channels_custom;
    let active_sig = model.active_transport_label;
    let srv_max = model.tcp_server_max;
    let eff = model.tcp_effective;
    let resv = model.tcp_reserved;
    let msg_sig = model.transport_msg;
    let m_save = model.clone();

    let mode_select = node()
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(0.0)).width(px(184.0)).fixed(),
        ))
        .child(localized_control(loc, move |l| {
            Select::new(
                mode_sig,
                vec![
                    SelectOption::new(TransportMode::Quic, "QUIC (HTTP/3)"),
                    SelectOption::new(
                        TransportMode::TlsTcp,
                        l.pick("TCP（兼容） / TLS", "TCP (Compat) / TLS"),
                    )
                    .disabled(!tcp_avail.get().unwrap_or(true)),
                ],
            )
            .label("Transport mode")
            .view()
        }));

    let save_btn = primary_action(
        "Save transport",
        tlabel(loc, "保存", "Save", TypeRole::LabelLg, roles::ON_ACCENT_TEXT),
        32.0,
        16.0,
        move || m_save.save_transport_prefs(),
    );

    let tcp_section = show(
        move || Ok(mode_sig.get()? == TransportMode::TlsTcp),
        move || {
            let ch_select = node()
                .style_patch(StylePatch::layout(
                    LayoutPatch::row(px(0.0)).width(px(184.0)).fixed(),
                ))
                .child(localized_control(loc, move |l| {
                    Select::new(
                        ch_sig,
                        vec![
                            SelectOption::new(
                                "auto".into(),
                                l.pick("自动（最多 4 条）", "Auto (up to 4)"),
                            ),
                            SelectOption::new("1".into(), "1"),
                            SelectOption::new("2".into(), "2"),
                            SelectOption::new("4".into(), "4"),
                            SelectOption::new("8".into(), "8"),
                            SelectOption::new("16".into(), "16"),
                            SelectOption::new("32".into(), "32"),
                            SelectOption::new("64".into(), "64"),
                            SelectOption::new("custom".into(), l.pick("自定义", "Custom")),
                        ],
                    )
                    .label("TCP data channels")
                    .view()
                }));

            let custom_box = show(
                move || Ok(ch_sig.get()? == "custom"),
                move || {
                    Ok(TextField::new("4")
                        .with_placeholder("1-64")
                        .bound_view("Custom channels", typeface(TypeRole::TabularSm), custom_sig)
                        .style_patch(StylePatch::layout(
                            LayoutPatch::new().width(px(88.0)).fixed(),
                        )))
                },
            );

            let limit_hint = dlabel(TypeRole::BodySm, roles::SECONDARY, move || {
                let l = loc.get()?;
                match srv_max.get()? {
                    None => Ok(l
                        .pick(
                            "请先用自动模式连接 TCP，以获取当前服务器上限。",
                            "Connect using automatic TCP mode to discover server limit.",
                        )
                        .into()),
                    Some(0) => Ok(l
                        .pick(
                            "服务端未启用多通道，请选择自动使用单连接兼容模式。",
                            "Server has not enabled multi-channel; use automatic.",
                        )
                        .into()),
                    Some(max_ch) => {
                        let e = eff.get()?;
                        let r = resv.get()?;
                        if l == Locale::Zh {
                            Ok(format!(
                                "服务端上限：{max_ch} 条数据通道。当前：{e} 条数据 + {r} 条系统保留。"
                            ))
                        } else {
                            Ok(format!(
                                "Server limit: {max_ch} data channels. Active: {e} data + {r} reserved."
                            ))
                        }
                    }
                }
            });

            Ok(node()
                .style_patch(StylePatch::layout(
                    LayoutPatch::column(px(8.0)).padding(Edges::top(px(8.0))),
                ))
                .child(hdivider())
                .child(tlabel(loc, "数据通道数", "TCP Data Channels", TypeRole::LabelSm, roles::SECONDARY))
                .child(
                    node()
                        .style_patch(StylePatch::layout(
                            LayoutPatch::row(px(8.0)).align_items(Alignment::Center),
                        ))
                        .child(ch_select)
                        .child(custom_box),
                )
                .child(tlabel(
                    loc,
                    "DNS/控制保留通道另计，不占上述数量。保存后重新连接生效。",
                    "DNS/control uses a separate reserved channel. Reconnect to apply.",
                    TypeRole::BodySm,
                    roles::MUTED,
                ))
                .child(limit_hint))
        },
    );

    let active_line = dlabel(TypeRole::CodeSm, roles::SECONDARY, move || {
        let l = loc.get()?;
        Ok(format!(
            "{}{}",
            l.pick("当前连接：", "Active connection: "),
            active_sig.get()?
        ))
    });

    let feedback = dlabel(TypeRole::BodySm, roles::ACCENT_TEXT, move || {
        Ok(msg_sig.get()?.unwrap_or_default())
    });

    node()
        .theme_type(roles::CARD)
        .style_patch(card_patch(10.0, 16.0))
        .child(tlabel(loc, "连接传输", "Connection Transport", TypeRole::TitleSm, roles::INK))
        .child(tlabel(
            loc,
            "UDP 网络不稳定时，可选择 TCP（兼容）。切换后请重新连接。",
            "Choose TCP for networks with unstable UDP. Reconnect after changing.",
            TypeRole::BodySm,
            roles::SECONDARY,
        ))
        .child(
            node()
                .style_patch(StylePatch::layout(
                    LayoutPatch::row(px(10.0)).align_items(Alignment::Center),
                ))
                .child(mode_select)
                .child(save_btn),
        )
        .child(tcp_section)
        .child(active_line)
        .child(feedback)
}

fn capacity_card(model: &AppModel) -> View {
    let loc = model.locale;
    let dp_sig = model.datapath;
    let msg_sig = model.capacity_msg;
    let m_save = model.clone();
    let m_reset = model.clone();

    let summary = dlabel(TypeRole::BodySm, roles::INK, move || {
        let l = loc.get()?;
        if let Some(cap) = dp_sig.get()?.and_then(|d| d.capacity) {
            if l == Locale::Zh {
                Ok(format!(
                    "当前生效：{} 条并发流 · 服务端支持 {} 条 · 本机可选上限 {} 条",
                    cap.proxy_flows, cap.peer_proxy_flows, cap.local_flow_cap
                ))
            } else {
                Ok(format!(
                    "Effective: {} flows · Server: {} · Local cap: {}",
                    cap.proxy_flows, cap.peer_proxy_flows, cap.local_flow_cap
                ))
            }
        } else {
            Ok(l.pick(
                "连接后显示协商结果和各项生效值。",
                "Connect to inspect negotiated capacity limits.",
            )
            .to_string())
        }
    });

    let r1 = cap_pair(
        cap_field(loc, "PROXY 并发流", "PROXY Flows", "1–1008", model.cap_proxy_flows),
        cap_field(loc, "每流排队包数", "Per-Flow Queue", "1–256", model.cap_proxy_queue),
    );
    let r2 = cap_pair(
        cap_field(loc, "PROXY 共享排队内存 (MiB)", "PROXY Budget (MiB)", "1–128", model.cap_proxy_budget),
        cap_field(loc, "UDP / ICMP 排队包数", "Main Queue", "1–1024", model.cap_main_queue),
    );
    let r3 = cap_pair(
        cap_field(loc, "UDP / ICMP 排队内存 (MiB)", "Main Budget (MiB)", "1–16", model.cap_main_budget),
        cap_field(loc, "单流接收窗口 (KiB)", "Stream Window (KiB)", "64–16384", model.cap_stream_win),
    );
    let r4 = cap_pair(
        cap_field(loc, "隧道接收窗口 (MiB)", "Tunnel Window (MiB)", "1–64", model.cap_conn_win),
        node().style_patch(StylePatch::layout(LayoutPatch::column(px(0.0)).fill())),
    );

    let feedback = dlabel(TypeRole::BodySm, roles::OK_TEXT, move || {
        Ok(msg_sig.get()?.unwrap_or_default())
    });

    node()
        .theme_type(roles::CARD)
        .style_patch(card_patch(12.0, 16.0))
        .child(tlabel(loc, "连接容量与缓冲", "Capacity & Buffers", TypeRole::TitleSm, roles::INK))
        .child(tlabel(
            loc,
            "留空表示自动：根据服务端能力和本机内存选择上限，最多支持 1008 条并发流。",
            "Leave blank for automatic sizing based on server and local memory (max 1008 flows).",
            TypeRole::BodySm,
            roles::SECONDARY,
        ))
        .child(
            node()
                .theme_type(roles::INSET)
                .style_patch(StylePatch::layout(
                    LayoutPatch::row(px(0.0))
                        .padding(Edges::axes(px(12.0), px(10.0)))
                        .border_width(Edges::all(1.0)),
                ))
                .child(summary),
        )
        .child(r1)
        .child(r2)
        .child(r3)
        .child(r4)
        .child(
            node()
                .style_patch(StylePatch::layout(
                    LayoutPatch::row(px(10.0)).align_items(Alignment::Center),
                ))
                .child(primary_action(
                    "Save capacity settings",
                    tlabel(
                        loc,
                        "保存容量设置",
                        "Save Capacity",
                        TypeRole::LabelLg,
                        roles::ON_ACCENT_TEXT,
                    ),
                    32.0,
                    14.0,
                    move || m_save.save_capacity_prefs(),
                ))
                .child(secondary_action(
                    "Reset capacity to auto",
                    tlabel(loc, "全部改为自动", "Reset All to Auto", TypeRole::LabelLg, roles::INK),
                    32.0,
                    14.0,
                    move || m_reset.reset_capacity_auto(),
                )),
        )
        .child(feedback)
}

fn cap_pair(left: View, right: View) -> View {
    node()
        .style_patch(StylePatch::layout(LayoutPatch::row(px(12.0))))
        .child(left)
        .child(right)
}

fn cap_field(
    loc: Signal<Locale>,
    zh: &'static str,
    en: &'static str,
    range: &'static str,
    sig: Signal<String>,
) -> View {
    node()
        .style_patch(StylePatch::layout(LayoutPatch::column(px(4.0)).fill()))
        .child(tlabel(loc, zh, en, TypeRole::LabelSm, roles::SECONDARY))
        .child(localized_control(loc, move |l| {
            TextField::new("")
                .with_placeholder(l.pick("自动", "Auto"))
                .bound_view(en, typeface(TypeRole::TabularSm), sig)
        }))
        .child(label(range, TypeRole::CaptionXs, roles::MUTED))
}

pub(crate) fn profile_system_branch(model: &AppModel) -> View {
    let sec = model.settings_section;
    let m = model.clone();
    show(
        move || Ok(sec.get()? == SettingsSection::ProfileSystem),
        move || {
            Ok(node()
                .style_patch(StylePatch::layout(
                    LayoutPatch::row(px(16.0)).align_items(Alignment::Start),
                ))
                .child(
                    node()
                        .style_patch(StylePatch::layout(
                            LayoutPatch::column(px(16.0))
                                .flex_grow(7.0)
                                .flex_basis(px(0.0))
                                .min_width(px(0.0)),
                        ))
                        .child(profile_card(&m))
                        .child(credentials_card(&m)),
                )
                .child(
                    node()
                        .style_patch(StylePatch::layout(
                            LayoutPatch::column(px(16.0))
                                .flex_grow(5.0)
                                .flex_basis(px(0.0))
                                .min_width(px(0.0)),
                        ))
                        .child(system_card(&m))
                        .child(danger_card(&m)),
                ))
        },
    )
}

fn profile_card(model: &AppModel) -> View {
    let loc = model.locale;
    let yaml_sig = model.profile_yaml;
    let msg_sig = model.profile_msg;
    let m_pick = model.clone();
    let m_reload = model.clone();
    let m_apply = model.clone();

    let editor = TextArea::new("")
        .with_placeholder("kind: client\nremote: host:4433\ntls:\n  mode: inline\n...")
        .min_height(180.0)
        .bound_view("Profile YAML", typeface(TypeRole::CodeMd), yaml_sig);

    let feedback = dlabel(TypeRole::BodySm, roles::ACCENT_TEXT, move || {
        Ok(msg_sig.get()?.unwrap_or_default())
    });

    node()
        .theme_type(roles::CARD)
        .style_patch(card_patch(10.0, 16.0))
        .child(tlabel(loc, "导入连接配置", "Import Profile YAML", TypeRole::TitleSm, roles::INK))
        .child(tlabel(
            loc,
            "粘贴客户端 Profile YAML（含 remote:、TLS、认证）或选择 .yaml 文件。",
            "Paste client Profile YAML or pick a .yaml file.",
            TypeRole::BodySm,
            roles::SECONDARY,
        ))
        .child(editor)
        .child(
            node()
                .style_patch(StylePatch::layout(
                    LayoutPatch::row(px(8.0))
                        .align_items(Alignment::Center)
                        .justify_content(ContentAlignment::SpaceBetween),
                ))
                .child(
                    node()
                        .style_patch(StylePatch::layout(LayoutPatch::row(px(8.0))))
                        .child(secondary_action(
                            "Choose YAML file",
                            tlabel(loc, "选择 .yaml", "Choose .yaml", TypeRole::LabelSm, roles::INK),
                            30.0,
                            12.0,
                            move || {
                                m_pick.queue_platform(PlatformIntent::PickProfileYaml);
                            },
                        ))
                        .child(secondary_action(
                            "Load current profile",
                            tlabel(loc, "加载当前", "Load Current", TypeRole::LabelSm, roles::INK),
                            30.0,
                            12.0,
                            move || {
                                m_reload.bridge.send(
                                    crate::client::RequestTag::GetProfile,
                                    dodo_bridge::control::ControlRequest::GetProfile,
                                );
                            },
                        )),
                )
                .child(primary_action(
                    "Apply profile YAML",
                    tlabel(
                        loc,
                        "应用配置",
                        "Apply Profile",
                        TypeRole::LabelSm,
                        roles::ON_ACCENT_TEXT,
                    ),
                    30.0,
                    14.0,
                    move || m_apply.import_profile_yaml(),
                )),
        )
        .child(feedback)
}

fn credentials_card(model: &AppModel) -> View {
    let loc = model.locale;
    let user_sig = model.auth_user;
    let pass_sig = model.auth_pass;
    let has_pw = model.has_password;
    let msg_sig = model.auth_msg;
    let m_save = model.clone();

    let saved_hint = show(
        move || Ok(has_pw.get()? && pass_sig.get()?.is_empty()),
        move || {
            Ok(tlabel(
                loc,
                "已保存（占位显示 ******；改密请重新输入）",
                "Saved (enter new password to replace)",
                TypeRole::CaptionXs,
                roles::OK_TEXT,
            ))
        },
    );

    let feedback = dlabel(TypeRole::BodySm, roles::OK_TEXT, move || {
        Ok(msg_sig.get()?.unwrap_or_default())
    });

    node()
        .theme_type(roles::CARD)
        .style_patch(card_patch(10.0, 16.0))
        .child(tlabel(loc, "登录账号", "Login Credentials", TypeRole::TitleSm, roles::INK))
        .child(tlabel(
            loc,
            "签发的 YAML 不含密码。连接前必须在此保存用户名和密码。",
            "Issued YAML omits passwords. Save credentials here before connecting.",
            TypeRole::BodySm,
            roles::SECONDARY,
        ))
        .child(
            node()
                .style_patch(StylePatch::layout(LayoutPatch::row(px(12.0))))
                .child(
                    node()
                        .style_patch(StylePatch::layout(LayoutPatch::column(px(4.0)).fill()))
                        .child(tlabel(loc, "用户名", "Username", TypeRole::LabelSm, roles::SECONDARY))
                        .child(TextField::new("").bound_view(
                            "Username",
                            typeface(TypeRole::CodeSm),
                            user_sig,
                        )),
                )
                .child(
                    node()
                        .style_patch(StylePatch::layout(LayoutPatch::column(px(4.0)).fill()))
                        .child(tlabel(loc, "密码", "Password", TypeRole::LabelSm, roles::SECONDARY))
                        .child(password_input().bound_view(
                            "Password",
                            typeface(TypeRole::CodeSm),
                            pass_sig,
                        ))
                        .child(saved_hint),
                ),
        )
        .child(
            node()
                .style_patch(StylePatch::layout(LayoutPatch::row(px(8.0))))
                .child(primary_action(
                    "Save credentials",
                    tlabel(
                        loc,
                        "保存凭据",
                        "Save Credentials",
                        TypeRole::LabelSm,
                        roles::ON_ACCENT_TEXT,
                    ),
                    30.0,
                    14.0,
                    move || m_save.save_credentials(),
                )),
        )
        .child(feedback)
}

/// Masked credential input: paste is allowed, copy/cut are blocked by `oxiview`.
pub(crate) fn password_input() -> TextField {
    TextField::new("").with_placeholder("******").secure(true)
}

fn system_card(model: &AppModel) -> View {
    let loc = model.locale;
    let l1 = loc;
    let l2 = loc;
    let lang_track = seg_track_full([
        seg_option_fill(
            loc,
            Locale::Zh,
            "Chinese",
            label("中文", TypeRole::LabelSm, roles::INK),
            move || {
                let _ = l1.set_if_changed(Locale::Zh);
            },
        ),
        seg_option_fill(
            loc,
            Locale::En,
            "English",
            label("English", TypeRole::LabelSm, roles::INK),
            move || {
                let _ = l2.set_if_changed(Locale::En);
            },
        ),
    ]);

    let m_flush = model.clone();
    let flush_sig = model.flush_dns_on_start;
    let flush_row = node()
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(0.0))
                .align_items(Alignment::Center)
                .justify_content(ContentAlignment::Start),
        ))
        .child(localized_control(loc, move |l| {
            let mf = m_flush.clone();
            Toggle::default()
                .view(
                    l.pick("启动时清理系统 DNS 缓存", "Flush OS DNS cache on connect"),
                    typeface(TypeRole::BodyMd),
                    ToggleKind::Switch,
                    flush_sig.get().unwrap_or(true),
                    move |on| mf.toggle_flush_dns(on),
                )
                .style_patch(StylePatch::layout(
                    LayoutPatch::new().justify_content(ContentAlignment::Start),
                ))
        }));

    let flush_msg = model.flush_dns_msg;
    let flush_fb = dlabel(TypeRole::CaptionXs, roles::ACCENT_TEXT, move || {
        Ok(flush_msg.get()?.unwrap_or_default())
    });

    node()
        .theme_type(roles::CARD)
        .style_patch(card_patch(12.0, 16.0))
        .child(tlabel(loc, "界面语言与系统选项", "Language & System", TypeRole::TitleSm, roles::INK))
        .child(lang_track)
        .child(
            node()
                .theme_type(roles::INSET)
                .style_patch(StylePatch::layout(
                    LayoutPatch::column(px(4.0))
                        .padding(Edges::all(px(10.0)))
                        .border_width(Edges::all(1.0)),
                ))
                .child(tlabel(loc, "TUN 内核协议栈驱动", "TUN Kernel Driver", TypeRole::CaptionXs, roles::MUTED))
                .child(label("utun · dodo-helper → macOS utun", TypeRole::CodeSm, roles::INK)),
        )
        .child(
            node()
                .theme_type(roles::INSET)
                .style_patch(StylePatch::layout(
                    LayoutPatch::column(px(4.0))
                        .padding(Edges::all(px(10.0)))
                        .border_width(Edges::all(1.0)),
                ))
                .child(tlabel(loc, "本机持久化", "Local Persistence", TypeRole::CaptionXs, roles::MUTED))
                .child(label("~/.config/dodo-plus/", TypeRole::CodeSm, roles::SECONDARY)),
        )
        .child(flush_row)
        .child(tlabel(
            loc,
            "客户端启动或点击连接时刷新系统 DNS 解析缓存，避免沿用上次污染结果。",
            "Flush OS DNS cache on connect to avoid stale polluted answers.",
            TypeRole::BodySm,
            roles::MUTED,
        ))
        .child(flush_fb)
}

fn danger_card(model: &AppModel) -> View {
    let loc = model.locale;
    let m_purge = model.clone();

    node()
        .theme_type(roles::DANGER_CARD)
        .style_patch(card_patch(10.0, 16.0))
        .child(tlabel(
            loc,
            "客户端诊断核心重置",
            "Reset UI State",
            TypeRole::TitleSm,
            roles::ERR_TEXT,
        ))
        .child(tlabel(
            loc,
            "仅清空界面连接状态；磁盘上的 Profile 与凭据需手动删除 ~/.config/dodo-plus/。",
            "Clears UI state only; disk files in ~/.config/dodo-plus/ remain untouched.",
            TypeRole::BodySm,
            roles::SECONDARY,
        ))
        .child(action_chip(
            "Reset UI state",
            tlabel(loc, "清空节点数据库", "Clear Endpoint State", TypeRole::LabelLg, roles::ERR_TEXT),
            roles::DANGER_BUTTON,
            32.0,
            12.0,
            move || m_purge.purge_ui_state(),
        ))
}
