//! Persistent desktop shell composition, contextual top header bar, and diagnostic bundle modal.

use crate::i18n::Locale;
use crate::state::{AppModel, ConnState, MainTab, PlatformIntent, RulesSubTab};
use crate::ui::advanced_screen::advanced_screen;
use crate::ui::rules_screen::rules_screen;
use crate::ui::settings_screen::settings_screen;
use crate::ui::status_screen::status_screen;
use crate::ui::{
    LayoutExt, ScreenProps, dlabel, label, primary_action, px, roles, secondary_action, seg_option,
    seg_track, show, tlabel, typeface,
};
use dodo_core::Mode;
use oxiview::style::linear::TypeRole;
use oxiview::style::{
    Alignment, ContentAlignment, Edges, FlexDirection, LayoutPatch, LayoutStyle, Length, Overflow,
    Position, StylePatch,
};
use oxiview::{ScrollArea, TextArea, View, node};

mod oxi {
    oxiview::oxi_module!("src/ui/shell.oxi", "theme.toml");
}
pub(crate) use oxi::app_shell;

pub(crate) fn root_layout() -> StylePatch {
    StylePatch::layout(
        LayoutPatch::row(px(0.0))
            .width(Length::Percent(1.0))
            .height(Length::Percent(1.0)),
    )
}

pub(crate) fn content_column() -> StylePatch {
    StylePatch::layout(LayoutPatch::column(px(0.0)).fill())
}

pub(crate) fn header_bar(model: &AppModel) -> View {
    let left = header_left(model);
    let right = header_right(model);
    node()
        .theme_type(roles::HEADER)
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(12.0))
                .height(px(54.0))
                .align_items(Alignment::Center)
                .justify_content(ContentAlignment::SpaceBetween)
                .padding(Edges::horizontal(px(20.0)))
                .border_width(Edges::bottom(1.0))
                .fixed(),
        ))
        .child(left)
        .child(right)
}

fn header_left(model: &AppModel) -> View {
    let tab_sig = model.tab;
    let loc_sig = model.locale;
    let title = dlabel(TypeRole::HeadlineLg, roles::INK, move || {
        let loc = loc_sig.get()?;
        let t = match tab_sig.get()? {
            MainTab::Status => loc.pick("状态", "Status"),
            MainTab::Rules => loc.pick("分流规则引擎", "Routing Rules"),
            MainTab::Advanced => loc.pick("系统诊断与开发控制台", "Diagnostics & Logs"),
            MainTab::Settings => loc.pick("设置", "Settings"),
        };
        Ok(t.to_string())
    });

    let tab_s = model.tab;
    let loc_s = model.locale;
    let proto_s = model.protocol_label;
    let tun_s = model.tun_name;
    let rules_s = model.rules;
    let sync = model.sync_cloud;
    let cloud_rules = model.cloud_rules;
    let subtitle = dlabel(TypeRole::BodySm, roles::SECONDARY, move || {
        let loc = loc_s.get()?;
        let text = match tab_s.get()? {
            MainTab::Status => {
                let proto = proto_s.get()?;
                let iface = tun_s.get()?.unwrap_or_else(|| "utun".into());
                if loc == Locale::Zh {
                    format!("隧道协议：{proto} · 接口：{iface}")
                } else {
                    format!("Protocol: {proto} · Interface: {iface}")
                }
            }
            MainTab::Rules => {
                let custom = rules_s.with(Vec::len)?;
                let cloud = if sync.get()? {
                    cloud_rules.with(Vec::len)?
                } else {
                    0
                };
                let total = custom + cloud;
                match (loc, cloud) {
                    (Locale::Zh, 0) => format!("生效规则：{custom}（自定义）· 按优先级自上而下匹配"),
                    (Locale::Zh, _) => {
                        format!("生效规则：{total}（自定义 {custom} · 云端 {cloud}）· 按优先级自上而下匹配")
                    }
                    (Locale::En, 0) => format!("Effective rules: {custom} (Custom)"),
                    (Locale::En, _) => format!("Effective rules: {total} (Custom {custom} · Cloud {cloud})"),
                }
            }
            MainTab::Advanced => loc
                .pick(
                    "DNS 解析记录、链路诊断与核心实时日志",
                    "DNS hit log, path diagnostics, and live core console",
                )
                .to_string(),
            MainTab::Settings => loc
                .pick(
                    "管理传输协议、容量缓冲、Profile YAML 与系统选项",
                    "Manage transport, capacity, profile YAML, and system prefs",
                )
                .to_string(),
        };
        Ok(text)
    });

    let conn_s = model.conn_state;
    let tab_b = model.tab;
    let loc_b = model.locale;
    let protected_badge = show(
        move || Ok(tab_b.get()? == MainTab::Status && conn_s.get()? == ConnState::Connected),
        move || {
            let dot = node().theme_type(roles::OK_DOT).style_patch(StylePatch::layout(
                LayoutPatch::new().width(px(6.0)).height(px(6.0)).fixed(),
            ));
            Ok(node()
                .theme_type(roles::OK_BADGE)
                .style_patch(StylePatch::layout(
                    LayoutPatch::row(px(6.0))
                        .height(px(22.0))
                        .align_items(Alignment::Center)
                        .padding(Edges::horizontal(px(8.0)))
                        .border_width(Edges::all(1.0))
                        .fixed(),
                ))
                .child(dot)
                .child(tlabel(loc_b, "已保护", "Protected", TypeRole::LabelSm, roles::OK_TEXT)))
        },
    );

    node()
        .style_patch(StylePatch::layout(LayoutPatch::column(px(2.0))))
        .child(
            node()
                .style_patch(StylePatch::layout(
                    LayoutPatch::row(px(10.0)).align_items(Alignment::Center),
                ))
                .child(title)
                .child(protected_badge),
        )
        .child(subtitle)
}

fn header_right(model: &AppModel) -> View {
    let m_status = model.clone();
    let m_rules = model.clone();
    let m_adv = model.clone();
    let tab_s1 = model.tab;
    let tab_s2 = model.tab;
    let tab_s3 = model.tab;

    node()
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(10.0)).align_items(Alignment::Center).fixed(),
        ))
        .child(show(
            move || Ok(tab_s1.get()? == MainTab::Status),
            move || Ok(routing_mode_controls(&m_status)),
        ))
        .child(show(
            move || Ok(tab_s2.get()? == MainTab::Rules),
            move || Ok(rules_subtab_controls(&m_rules)),
        ))
        .child(show(
            move || Ok(tab_s3.get()? == MainTab::Advanced),
            move || {
                let m = m_adv.clone();
                let loc = m_adv.locale;
                Ok(primary_action(
                    "Export diagnostic bundle",
                    tlabel(
                        loc,
                        "导出诊断包",
                        "Export Bundle",
                        TypeRole::LabelSm,
                        roles::ON_ACCENT_TEXT,
                    ),
                    30.0,
                    12.0,
                    move || m.open_diagnostic_bundle(),
                ))
            },
        ))
}

fn routing_mode_controls(model: &AppModel) -> View {
    let loc = model.locale;
    let mode_sig = model.routing_mode;
    let tun_sig = model.tun_name;
    let conn_sig = model.conn_state;

    let outbound = dlabel(TypeRole::CodeSm, roles::SECONDARY, move || {
        let l = loc.get()?;
        let label_out = if conn_sig.get()? == ConnState::Connected {
            tun_sig.get()?.unwrap_or_else(|| "tunnel".into())
        } else if conn_sig.get()? == ConnState::Stale {
            l.pick("未知", "Unknown").into()
        } else {
            l.pick("直连（无隧道）", "Direct (no tunnel)").to_string()
        };
        Ok(format!("{}: {label_out}", l.pick("出口", "Outbound")))
    });

    let m1 = model.clone();
    let m2 = model.clone();
    let m3 = model.clone();
    let track = seg_track([
        seg_option(
            mode_sig,
            Mode::Rule,
            "Rule mode",
            tlabel(loc, "规则", "Rule", TypeRole::LabelSm, roles::INK),
            move || m1.set_mode(Mode::Rule),
        ),
        seg_option(
            mode_sig,
            Mode::Global,
            "Global mode",
            tlabel(loc, "全局", "Global", TypeRole::LabelSm, roles::INK),
            move || m2.set_mode(Mode::Global),
        ),
        seg_option(
            mode_sig,
            Mode::Off,
            "Direct mode",
            tlabel(loc, "直连", "Direct", TypeRole::LabelSm, roles::INK),
            move || m3.set_mode(Mode::Off),
        ),
    ]);

    node()
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(12.0)).align_items(Alignment::Center).fixed(),
        ))
        .child(outbound)
        .child(track)
}

fn rules_subtab_controls(model: &AppModel) -> View {
    let loc = model.locale;
    let sub_sig = model.rules_subtab;
    let s1 = sub_sig;
    let s2 = sub_sig;
    seg_track([
        seg_option(
            sub_sig,
            RulesSubTab::Visual,
            "Visual rules",
            tlabel(loc, "可视化表", "Visual", TypeRole::LabelSm, roles::INK),
            move || {
                let _ = s1.set_if_changed(RulesSubTab::Visual);
            },
        ),
        seg_option(
            sub_sig,
            RulesSubTab::Yaml,
            "YAML editor",
            label("YAML", TypeRole::LabelSm, roles::INK),
            move || {
                let _ = s2.set_if_changed(RulesSubTab::Yaml);
            },
        ),
    ])
}

pub(crate) fn body_area(model: &AppModel) -> View {
    let m1 = model.clone();
    let m2 = model.clone();
    let m3 = model.clone();
    let m4 = model.clone();
    let t1 = model.tab;
    let t2 = model.tab;
    let t3 = model.tab;
    let t4 = model.tab;

    let inner = node()
        .style_patch(StylePatch::layout(
            LayoutPatch::column(px(16.0))
                .width(Length::Percent(1.0))
                .padding(Edges::all(px(20.0))),
        ))
        .child(show(
            move || Ok(t1.get()? == MainTab::Status),
            move || Ok(status_screen(ScreenProps::new(m1.clone()))),
        ))
        .child(show(
            move || Ok(t2.get()? == MainTab::Rules),
            move || Ok(rules_screen(ScreenProps::new(m2.clone()))),
        ))
        .child(show(
            move || Ok(t3.get()? == MainTab::Advanced),
            move || Ok(advanced_screen(ScreenProps::new(m3.clone()))),
        ))
        .child(show(
            move || Ok(t4.get()? == MainTab::Settings),
            move || Ok(settings_screen(ScreenProps::new(m4.clone()))),
        ));

    ScrollArea::default()
        .vertical("Main workspace", inner)
        .unwrap_or_else(|_| node().style_patch(StylePatch::layout(LayoutPatch::column(px(0.0)).fill())))
        .style_patch(StylePatch::layout(LayoutPatch::new().fill()))
}

pub(crate) fn bundle_modal(model: &AppModel) -> View {
    let open_sig = model.bundle_open;
    let m = model.clone();
    show(
        move || open_sig.get(),
        move || {
            let loc = m.locale;
            let text_sig = m.bundle_text;
            let status_sig = m.bundle_status;
            let busy_sig = m.bundle_busy;
            let area = TextArea::new("").min_height(320.0).bound_view(
                "Diagnostic report",
                typeface(TypeRole::CodeMd),
                text_sig,
            );
            let m_close = m.clone();
            let m_copy = m.clone();
            let m_save = m.clone();

            let header = node()
                .style_patch(StylePatch::layout(
                    LayoutPatch::row(px(8.0))
                        .align_items(Alignment::Center)
                        .justify_content(ContentAlignment::SpaceBetween)
                        .padding(Edges::axes(px(16.0), px(12.0)))
                        .border_width(Edges::bottom(1.0))
                        .fixed(),
                ))
                .theme_type(roles::HEADER)
                .child(tlabel(
                    loc,
                    "全方位诊断报告",
                    "Diagnostic Report",
                    TypeRole::HeadlineMd,
                    roles::INK,
                ))
                .child(secondary_action(
                    "Close modal",
                    tlabel(loc, "关闭", "Close", TypeRole::LabelSm, roles::SECONDARY),
                    26.0,
                    10.0,
                    move || {
                        let _ = m_close.bundle_open.set(false);
                    },
                ));

            let status_line = dlabel(TypeRole::BodySm, roles::SECONDARY, move || {
                let l = loc.get()?;
                if busy_sig.get()? {
                    return Ok(l.pick("正在收集诊断信息…", "Collecting diagnostics…").into());
                }
                Ok(status_sig.get()?.unwrap_or_else(|| {
                    l.pick(
                        "含运行状态、网络配置、DNS 记录、分流规则及 UI 日志。",
                        "Includes status, netcfg, DNS log, rules, and UI logs.",
                    )
                    .to_string()
                }))
            });

            let footer = node()
                .style_patch(StylePatch::layout(
                    LayoutPatch::row(px(8.0))
                        .align_items(Alignment::Center)
                        .justify_content(ContentAlignment::End)
                        .padding(Edges::axes(px(16.0), px(12.0)))
                        .border_width(Edges::top(1.0))
                        .fixed(),
                ))
                .theme_type(roles::BASE)
                .child(secondary_action(
                    "Save bundle",
                    tlabel(loc, "保存为文件", "Save File", TypeRole::LabelSm, roles::INK),
                    30.0,
                    12.0,
                    move || {
                        let content = m_save.bundle_text.get().unwrap_or_default();
                        if !content.is_empty() {
                            m_save.queue_platform(PlatformIntent::SaveDiagnosticBundle(content));
                        }
                    },
                ))
                .child(primary_action(
                    "Copy bundle",
                    tlabel(
                        loc,
                        "复制全部",
                        "Copy All",
                        TypeRole::LabelSm,
                        roles::ON_ACCENT_TEXT,
                    ),
                    30.0,
                    12.0,
                    move || {
                        let content = m_copy.bundle_text.get().unwrap_or_default();
                        if !content.is_empty() {
                            m_copy.queue_platform(PlatformIntent::CopyText(content));
                            let l = loc.get().unwrap_or(Locale::Zh);
                            let _ = m_copy
                                .bundle_status
                                .set(Some(l.pick("已复制到剪贴板", "Copied to clipboard").into()));
                        }
                    },
                ));

            let panel = node()
                .theme_type(roles::MODAL_PANEL)
                .style_patch(StylePatch {
                    layout: LayoutPatch::column(px(0.0))
                        .width(px(680.0))
                        .border_width(Edges::all(1.0)),
                    overflow: Some(Overflow::Clip),
                    ..Default::default()
                })
                .child(header)
                .child(
                    node()
                        .style_patch(StylePatch::layout(
                            LayoutPatch::column(px(10.0)).padding(Edges::all(px(16.0))),
                        ))
                        .child(status_line)
                        .child(area),
                )
                .child(footer);

            Ok(node()
                .theme_type(roles::MODAL_SCRIM)
                .style_patch(StylePatch::layout(
                    LayoutStyle {
                        width: Length::Percent(1.0),
                        height: Length::Percent(1.0),
                        flex_direction: FlexDirection::Column,
                        justify_content: ContentAlignment::Center,
                        align_items: Alignment::Center,
                        ..Default::default()
                    }
                    .into(),
                ))
                .child(panel))
        },
    )
    .style_patch(StylePatch {
        layout: LayoutStyle {
            position: Position::Absolute,
            inset: Edges::all(px(0.0)),
            ..Default::default()
        }
        .into(),
        z_index: Some(Some(200)),
        ..Default::default()
    })
}
