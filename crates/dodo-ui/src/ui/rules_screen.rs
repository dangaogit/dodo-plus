//! S3/S4 Routing Rules screen: visual rule table + composer and YAML editor + compile feedback.

use crate::rules::{RuleKind, RulePolicy, RuleRow, RuleSourceFilter, visible_rules};
use crate::state::{AppModel, RulesSubTab};
use crate::ui::{
    LayoutExt, ViewThemeExt, action_chip, card_patch, dlabel, filter_track, hdivider, label, label_ellipsis,
    localized_control, primary_action, px, roles, secondary_action, seg_option_fill, seg_track_full, show,
    source_badge, tlabel, tlabel_ellipsis, typeface, virtual_rows, wrapping_row,
};
use oxiview::style::linear::TypeRole;
use oxiview::style::{Alignment, ContentAlignment, Edges, LayoutPatch, Length, Overflow, StylePatch};
use oxiview::{Select, SelectOption, TextArea, TextField, Toggle, ToggleKind, View, node};

mod oxi {
    oxiview::oxi_module!("src/ui/rules_screen.oxi", "theme.toml");
}
pub(crate) use oxi::rules_screen;

pub(crate) fn rules_root() -> StylePatch {
    StylePatch::layout(LayoutPatch::column(px(16.0)).width(Length::Percent(1.0)))
}

pub(crate) fn visual_branch(model: &AppModel) -> View {
    let sub = model.rules_subtab;
    let m = model.clone();
    show(
        move || Ok(sub.get()? == RulesSubTab::Visual),
        move || {
            Ok(node()
                .style_patch(StylePatch::layout(wrapping_row(16.0)))
                .child(rules_table_col(&m))
                .child(rules_composer_col(&m)))
        },
    )
}

fn cloud_card(model: &AppModel) -> View {
    let loc = model.locale;
    let sync = model.sync_cloud;
    let auth = model.cloud_authenticated;
    let server = model.cloud_server;
    let revision = model.cloud_revision;
    let cloud = model.cloud_rules;
    let m = model.clone();
    let toggle = Toggle::default();
    let switch = toggle
        .view(
            "",
            typeface(TypeRole::BodySm),
            ToggleKind::Switch,
            sync.get().unwrap_or(true),
            move |enabled| m.set_sync_cloud(enabled),
        )
        .on_binding(move |id, sender| {
            oxiview::effect(move || {
                let enabled = sync.get()?;
                let title = loc.get()?.pick("继承云端配置", "Inherit Cloud Rules");
                let toggle = toggle.clone();
                sender
                    .update(id, move |tree| {
                        toggle.set_checked(tree, ToggleKind::Switch, enabled)?;
                        if let Some(mut semantics) = tree.semantics(id)?.cloned() {
                            semantics.label = title.into();
                            tree.set_semantics(id, Some(semantics))?;
                        }
                        Ok(())
                    })
                    .map_err(|e| oxiview::ReactiveError::User(e.to_string()))
            })
            .map_err(|e| oxiview::UiError::Reactive(e.to_string()))?;
            Ok(())
        });
    let status = node()
        .bind_theme_role(roles::NEUTRAL_BADGE, move || {
            Ok(if sync.get()? && auth.get()? {
                roles::OK_BADGE
            } else {
                roles::NEUTRAL_BADGE
            })
        })
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(0.0))
                .height(px(22.0))
                .align_items(Alignment::Center)
                .padding(Edges::horizontal(px(6.0)))
                .border_width(Edges::all(1.0)),
        ))
        .child(
            dlabel(TypeRole::CaptionXs, roles::SECONDARY, move || {
                let l = loc.get()?;
                Ok(if !sync.get()? {
                    l.pick("已关闭", "Off")
                } else if auth.get()? {
                    l.pick("● 已认证动态同步", "● Authenticated · Live")
                } else {
                    l.pick("○ 待连接认证后拉取", "○ Awaiting sign-in")
                }
                .into())
            })
            .bind_theme_role(roles::SECONDARY, move || {
                Ok(if sync.get()? && auth.get()? {
                    roles::OK_TEXT
                } else {
                    roles::SECONDARY
                })
            }),
        );
    let info = dlabel(TypeRole::BodySm, roles::SECONDARY, move || {
        let l = loc.get()?;
        if !sync.get()? {
            return Ok(l
                .pick(
                    "云端继承已关闭，仅使用自定义规则。",
                    "Cloud inheritance is off. Only custom rules apply.",
                )
                .into());
        }
        if !auth.get()? {
            return Ok(l
                .pick(
                    "连接并通过认证后自动从端点拉取并监听动态下发",
                    "After connection and authentication, rules and updates load automatically.",
                )
                .into());
        }
        let server = server.get()?.unwrap_or_else(|| "—".into());
        let n = cloud.with(Vec::len)?;
        let rev = revision.get()?;
        Ok(format!(
            "{server} · {} {n} · rev #{rev}",
            l.pick("云端域名规则", "Cloud domain rules")
        ))
    });
    let m = model.clone();
    let labels = node()
        .style_patch(StylePatch {
            layout: LayoutPatch::row(px(8.0)).align_items(Alignment::Center).fill(),
            cursor: Some(Some(oxiview::base::PointerCursor::Hand)),
            ..Default::default()
        })
        .on_pointer(move |event, _, _| {
            if event.kind == oxiview::input::PointerEventKind::Up {
                m.set_sync_cloud(!sync.get().unwrap_or(true));
            }
        })
        .child(tlabel(
            loc,
            "继承云端配置",
            "Inherit Cloud Rules",
            TypeRole::TitleSm,
            roles::INK,
        ))
        .child(status)
        .child(
            node()
                .theme_type(roles::INSET)
                .style_patch(card_patch(0.0, 3.0))
                .child(dlabel(TypeRole::CodeSm, roles::SECONDARY, move || {
                    Ok(format!("sync-cloud: {}", sync.get()?))
                })),
        );
    node()
        .theme_type(roles::CARD)
        .style_patch(card_patch(4.0, 12.0))
        .child(
            node()
                .style_patch(StylePatch::layout(
                    LayoutPatch::row(px(8.0)).align_items(Alignment::Center),
                ))
                .child(labels)
                .child(switch),
        )
        .child(info)
}

fn rules_table_col(model: &AppModel) -> View {
    let loc = model.locale;
    let search_sig = model.rule_search;
    let rules_sig = model.rules;
    let sync = model.sync_cloud;
    let cloud = model.cloud_rules;
    let source = model.rule_source_filter;
    use RuleSourceFilter::{All, Cloud, Custom};
    let filters = filter_track(
        source,
        [
            (All, "全部", "All"),
            (Custom, "自定义", "Custom"),
            (Cloud, "云端只读", "Cloud read-only"),
        ]
        .map(|(value, zh, en)| {
            let caption = dlabel(TypeRole::CaptionXs, roles::INK, move || {
                let custom = rules_sig.with(Vec::len)?;
                let shared = if sync.get()? { cloud.with(Vec::len)? } else { 0 };
                let n = match value {
                    All => custom + shared,
                    Custom => custom,
                    Cloud => shared,
                };
                Ok(format!("{} ({n})", loc.get()?.pick(zh, en)))
            });
            (
                value,
                en,
                if value == Cloud {
                    crate::ui::cloud_label(model.dark, caption)
                } else {
                    caption
                },
            )
        }),
    );

    let search = node()
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(0.0)).height(px(32.0)).fill(),
        ))
        .child(localized_control(loc, move |l| {
            TextField::new("")
                .with_placeholder(l.pick("搜索域名、类型、来源或策略…", "Domain, type, source or policy…"))
                .bound_view("Filter rules", typeface(TypeRole::BodyMd), search_sig)
        }));

    let header = node()
        .theme_type(roles::TABLE_HEADER)
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(4.0))
                .height(px(32.0))
                .align_items(Alignment::Center)
                .padding(Edges {
                    right: px(24.0),
                    ..Edges::horizontal(px(8.0))
                })
                .border_width(Edges::bottom(1.0))
                .fixed(),
        ))
        .child(col_cell(
            tlabel_ellipsis(loc, "序号", "#", TypeRole::LabelSm, roles::SECONDARY),
            34.0,
        ))
        .child(col_cell(
            tlabel_ellipsis(loc, "来源", "Source", TypeRole::LabelSm, roles::SECONDARY),
            68.0,
        ))
        .child(col_cell(
            tlabel_ellipsis(loc, "规则类型", "Type", TypeRole::LabelSm, roles::SECONDARY),
            118.0,
        ))
        .child(
            node()
                .style_patch(StylePatch {
                    layout: LayoutPatch::row(px(0.0)).fill(),
                    overflow: Some(Overflow::Clip),
                    ..Default::default()
                })
                .child(tlabel_ellipsis(
                    loc,
                    "匹配内容",
                    "Payload",
                    TypeRole::LabelSm,
                    roles::SECONDARY,
                )),
        )
        .child(col_cell(
            tlabel_ellipsis(loc, "策略", "Policy", TypeRole::LabelSm, roles::SECONDARY),
            72.0,
        ))
        .child(col_cell(
            tlabel_ellipsis(loc, "操作", "Action", TypeRole::LabelSm, roles::SECONDARY),
            48.0,
        ));

    let m_row = model.clone();
    let rows = virtual_rows(
        "Routing rules",
        12,
        move || {
            Ok(visible_rules(
                rules_sig.get()?,
                cloud.get()?,
                sync.get()?,
                source.get()?,
                &search_sig.get()?,
            ))
        },
        move |(idx, r)| rule_row(&m_row, idx + 1, r),
    );

    let table_card = node()
        .theme_type(roles::CARD)
        .style_patch(StylePatch {
            layout: LayoutPatch::column(px(0.0)).border_width(Edges::all(1.0)),
            overflow: Some(Overflow::Clip),
            ..Default::default()
        })
        .child(header)
        .child(rows);

    node()
        .style_patch(StylePatch::layout(
            LayoutPatch::column(px(12.0))
                .flex_grow(8.0)
                .flex_basis(px(0.0))
                .min_width(px(524.0)),
        ))
        .child(cloud_card(model))
        .child(
            node()
                .style_patch(StylePatch::layout(
                    LayoutPatch::row(px(8.0)).align_items(Alignment::Center),
                ))
                .child(search)
                .child(filters),
        )
        .child(table_card)
}

fn rule_row(model: &AppModel, index: usize, rule: RuleRow) -> View {
    let loc = model.locale;
    let m_del = model.clone();
    let source = rule.source();

    let (badge_role, txt_role, zh, en) = match rule.policy {
        RulePolicy::Proxy => (roles::ACCENT_BADGE, roles::INK, "代理", "Proxy"),
        RulePolicy::Direct => (roles::OK_BADGE, roles::OK_TEXT, "直连", "Direct"),
        RulePolicy::Reject => (roles::ERR_BADGE, roles::ERR_TEXT, "拒绝", "Reject"),
    };

    let policy_pill = node()
        .theme_type(badge_role)
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(4.0))
                .height(px(22.0))
                .align_items(Alignment::Center)
                .padding(Edges::horizontal(px(8.0)))
                .border_width(Edges::all(1.0))
                .fixed(),
        ))
        .child(tlabel(loc, zh, en, TypeRole::CaptionXs, txt_role));

    let action = if let Some(id) = rule.local_id {
        action_chip(
            format!("Delete rule {}", rule.payload),
            label("×", TypeRole::LabelSm, roles::ERR_TEXT),
            roles::CHIP_BTN,
            24.0,
            8.0,
            move || m_del.delete_rule(&id),
        )
    } else {
        let mut style = crate::ui::typeface_single_line(TypeRole::CaptionXs);
        style.tracking = -0.25;
        oxiview::text("", style)
            .theme_type(roles::MUTED)
            .bind_text(move || Ok(loc.get()?.pick("只读", "Read-only").into()))
    };

    node()
        .theme_type(roles::TABLE_ROW)
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(4.0))
                .height(px(32.0))
                .align_items(Alignment::Center)
                .padding(Edges::horizontal(px(8.0)))
                .border_width(Edges::bottom(1.0))
                .fixed(),
        ))
        .child(col_cell(
            label(&index.to_string(), TypeRole::TabularSm, roles::MUTED),
            34.0,
        ))
        .child(col_cell(source_badge(model, source), 68.0))
        .child(col_cell(
            label_ellipsis(&rule.kind, TypeRole::CodeSm, roles::SECONDARY),
            118.0,
        ))
        .child(
            node()
                .style_patch(StylePatch {
                    layout: LayoutPatch::row(px(0.0)).fill(),
                    overflow: Some(Overflow::Clip),
                    ..Default::default()
                })
                .child(label_ellipsis(&rule.payload, TypeRole::CodeSm, roles::INK)),
        )
        .child(col_cell(policy_pill, 72.0))
        .child(col_cell(action, 48.0))
}

fn rules_composer_col(model: &AppModel) -> View {
    let loc = model.locale;
    let kind_sig = model.new_rule_kind;
    let payload_sig = model.new_rule_payload;
    let pol_sig = model.new_rule_policy;

    let kind_select = Select::new(
        kind_sig,
        RuleKind::ALL
            .iter()
            .map(|&k| SelectOption::new(k, k.as_tag()))
            .collect(),
    )
    .label("Rule directive type")
    .view();

    let payload_input = localized_control(loc, move |l| {
        TextField::new("")
            .with_placeholder(l.pick(
                "例如 google.com、US、192.168.0.0/16",
                "e.g. google.com, US, 192.168.0.0/16",
            ))
            .bound_view("Rule payload", typeface(TypeRole::CodeSm), payload_sig)
    });

    let p1 = pol_sig;
    let p2 = pol_sig;
    let p3 = pol_sig;
    let pol_track = seg_track_full([
        seg_option_fill(
            pol_sig,
            RulePolicy::Proxy,
            "Proxy",
            tlabel(loc, "代理", "Proxy", TypeRole::LabelSm, roles::INK),
            move || {
                let _ = p1.set_if_changed(RulePolicy::Proxy);
            },
        ),
        seg_option_fill(
            pol_sig,
            RulePolicy::Direct,
            "Direct",
            tlabel(loc, "直连", "Direct", TypeRole::LabelSm, roles::INK),
            move || {
                let _ = p2.set_if_changed(RulePolicy::Direct);
            },
        ),
        seg_option_fill(
            pol_sig,
            RulePolicy::Reject,
            "Reject",
            tlabel(loc, "拒绝", "Reject", TypeRole::LabelSm, roles::INK),
            move || {
                let _ = p3.set_if_changed(RulePolicy::Reject);
            },
        ),
    ]);

    let m_add = model.clone();
    let add_btn = primary_action(
        "Add rule directive",
        tlabel(
            loc,
            "添加规则指令",
            "Add Rule",
            TypeRole::LabelLg,
            roles::ON_ACCENT_TEXT,
        ),
        34.0,
        14.0,
        move || m_add.add_rule_from_form(),
    );

    let form_card = node()
        .theme_type(roles::CARD)
        .style_patch(card_patch(12.0, 16.0))
        .child(tlabel(loc, "添加规则指令", "Add Rule Directive", TypeRole::TitleSm, roles::INK))
        .child(hdivider())
        .child(
            node()
                .style_patch(StylePatch::layout(LayoutPatch::column(px(4.0))))
                .child(tlabel(loc, "指令类型", "Directive Type", TypeRole::LabelSm, roles::SECONDARY))
                .child(kind_select),
        )
        .child(
            node()
                .style_patch(StylePatch::layout(LayoutPatch::column(px(4.0))))
                .child(tlabel(loc, "匹配内容", "Match Payload", TypeRole::LabelSm, roles::SECONDARY))
                .child(payload_input),
        )
        .child(
            node()
                .style_patch(StylePatch::layout(LayoutPatch::column(px(4.0))))
                .child(tlabel(loc, "动作策略", "Action Policy", TypeRole::LabelSm, roles::SECONDARY))
                .child(pol_track),
        )
        .child(add_btn);

    let advice = node()
        .theme_type(roles::INSET)
        .style_patch(StylePatch::layout(
            LayoutPatch::column(px(6.0))
                .padding(Edges::all(px(14.0)))
                .border_width(Edges::all(1.0)),
        ))
        .child(tlabel(loc, "Dodo 引擎建议", "Dodo Engine Note", TypeRole::LabelSm, roles::INK))
        .child(tlabel(
            loc,
            "本地自定义域名/IP 规则 > 云端共享域名规则（sync-cloud: true） > 本地 GEOIP 与 MATCH 兜底。未完成会话认证前不会拉取云端规则。",
            "Custom domain/IP rules > shared cloud domains (sync-cloud: true) > local GEOIP and MATCH fallbacks. Cloud rules load only after session authentication.",
            TypeRole::BodySm,
            roles::SECONDARY,
        ));

    node()
        .style_patch(StylePatch::layout(
            LayoutPatch::column(px(12.0))
                .flex_grow(4.0)
                .flex_basis(px(0.0))
                .min_width(px(264.0)),
        ))
        .child(form_card)
        .child(advice)
}

pub(crate) fn yaml_branch(model: &AppModel) -> View {
    let sub = model.rules_subtab;
    let m = model.clone();
    show(
        move || Ok(sub.get()? == RulesSubTab::Yaml),
        move || {
            Ok(node()
                .style_patch(StylePatch::layout(wrapping_row(16.0)))
                .child(yaml_editor_col(&m))
                .child(yaml_sidebar_col(&m)))
        },
    )
}

fn yaml_editor_col(model: &AppModel) -> View {
    let loc = model.locale;
    let yaml_sig = model.yaml_text;
    let m_sync = model.clone();
    let m_apply = model.clone();

    let toolbar = node()
        .theme_type(roles::BASE)
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(8.0))
                .height(px(42.0))
                .align_items(Alignment::Center)
                .justify_content(ContentAlignment::SpaceBetween)
                .padding(Edges::horizontal(px(12.0)))
                .border_width(Edges::bottom(1.0))
                .fixed(),
        ))
        .child(tlabel(
            loc,
            "直接编辑 YAML 代理规则",
            "Edit YAML Routing Rules",
            TypeRole::LabelSm,
            roles::SECONDARY,
        ))
        .child(
            node()
                .style_patch(StylePatch::layout(LayoutPatch::row(px(8.0))))
                .child(secondary_action(
                    "Sync to YAML",
                    tlabel(loc, "同步到 YAML", "Sync to YAML", TypeRole::LabelSm, roles::INK),
                    28.0,
                    12.0,
                    move || m_sync.sync_visual_to_yaml(),
                ))
                .child(primary_action(
                    "Parse and apply",
                    tlabel(
                        loc,
                        "解析并应用配置",
                        "Parse & Apply",
                        TypeRole::LabelSm,
                        roles::ON_ACCENT_TEXT,
                    ),
                    28.0,
                    12.0,
                    move || m_apply.apply_yaml_rules(),
                )),
        );

    let line_nums = dlabel(TypeRole::CodeMd, roles::MUTED, move || {
        let count = yaml_sig.get()?.lines().count().max(1);
        Ok((1..=count)
            .map(|i| format!("{i:>3}"))
            .collect::<Vec<_>>()
            .join("\n"))
    });

    let editor = TextArea::new("").min_height(360.0).bound_view(
        "YAML rules editor",
        typeface(TypeRole::CodeMd),
        yaml_sig,
    );

    let status_bar = node()
        .theme_type(roles::BASE)
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(16.0))
                .height(px(28.0))
                .align_items(Alignment::Center)
                .justify_content(ContentAlignment::SpaceBetween)
                .padding(Edges::horizontal(px(12.0)))
                .border_width(Edges::top(1.0))
                .fixed(),
        ))
        .child(tlabel(loc, "编码：UTF-8", "Encoding: UTF-8", TypeRole::CaptionXs, roles::MUTED))
        .child(tlabel(
            loc,
            "语言：YAML（Dodo Schema）",
            "Language: YAML (Dodo Schema)",
            TypeRole::CaptionXs,
            roles::MUTED,
        ))
        .child(dlabel(TypeRole::CaptionXs, roles::MUTED, move || {
            let l = loc.get()?;
            let n = yaml_sig.get()?.lines().count();
            Ok(format!("{} {n}", l.pick("行数：", "Lines:")))
        }));

    node()
        .theme_type(roles::CARD)
        .style_patch(StylePatch {
            layout: LayoutPatch::column(px(0.0))
                .border_width(Edges::all(1.0))
                .flex_grow(8.0)
                .flex_basis(px(0.0))
                .min_width(px(524.0)),
            overflow: Some(Overflow::Clip),
            ..Default::default()
        })
        .child(toolbar)
        .child(
            node()
                .style_patch(StylePatch::layout(
                    LayoutPatch::row(px(8.0)).padding(Edges::all(px(12.0))),
                ))
                .child(
                    node()
                        .theme_type(roles::BASE)
                        .style_patch(StylePatch::layout(
                            LayoutPatch::column(px(0.0))
                                .width(px(36.0))
                                .padding(Edges::axes(px(4.0), px(10.0)))
                                .border_width(Edges::right(1.0))
                                .fixed(),
                        ))
                        .child(line_nums),
                )
                .child(editor),
        )
        .child(status_bar)
}

fn yaml_sidebar_col(model: &AppModel) -> View {
    let loc = model.locale;
    let fb_sig = model.yaml_feedback;
    let m_d1 = model.clone();
    let m_d2 = model.clone();

    let fb_text = dlabel(TypeRole::BodySm, roles::INK, move || {
        let l = loc.get()?;
        match fb_sig.get()? {
            Some(fb) => {
                let prefix = if fb.ok { "✓ " } else { "× " };
                Ok(format!("{prefix}{}", fb.message))
            }
            None => Ok(l
                .pick(
                    "修改规则脚本后，点击「解析并应用配置」进行编译。",
                    "Edit YAML and click Parse & Apply to compile.",
                )
                .to_string()),
        }
    })
    .bind_theme_role(roles::SECONDARY, move || {
        Ok(match fb_sig.get()? {
            Some(fb) if fb.ok => roles::OK_TEXT,
            Some(_) => roles::ERR_TEXT,
            None => roles::SECONDARY,
        })
    });

    let fb_box = node()
        .bind_theme_role(roles::INSET, move || {
            Ok(match fb_sig.get()? {
                Some(fb) if fb.ok => roles::OK_BADGE,
                Some(_) => roles::ERR_BADGE,
                None => roles::INSET,
            })
        })
        .style_patch(StylePatch::layout(
            LayoutPatch::column(px(4.0))
                .padding(Edges::all(px(12.0)))
                .border_width(Edges::all(1.0)),
        ))
        .child(fb_text);

    let tags = [
        (
            "sync-cloud",
            "true | false，默认 true，认证后拉取并动态同步云端域名规则",
            "true | false, default true. Fetch and sync cloud domains after authentication.",
        ),
        ("DOMAIN", "精确域名匹配", "Exact domain match"),
        (
            "DOMAIN-SUFFIX",
            "匹配域名后缀（如 netflix.com）",
            "Domain suffix (e.g. netflix.com)",
        ),
        (
            "DOMAIN-KEYWORD",
            "关键词匹配（如 doubleclick）",
            "Keyword match (e.g. doubleclick)",
        ),
        ("IP-CIDR", "按子网路由", "Subnet routing (CIDR)"),
        ("GEOIP", "按国家/地区（如 CN、US）", "GeoIP country code (CN, US)"),
        ("MATCH", "默认兜底规则", "Fallback catch-all rule"),
    ];

    let mut tag_col = node().style_patch(StylePatch::layout(LayoutPatch::column(px(6.0))));
    for (tag, zh, en) in tags {
        tag_col = tag_col.child(
            node()
                .style_patch(StylePatch::layout(LayoutPatch::column(px(2.0))))
                .child(label(tag, TypeRole::CodeSm, roles::ACCENT_TEXT))
                .child(tlabel(loc, zh, en, TypeRole::BodySm, roles::SECONDARY)),
        );
    }

    node()
        .theme_type(roles::CARD)
        .style_patch(StylePatch::layout(
            LayoutPatch::column(px(12.0))
                .padding(Edges::all(px(16.0)))
                .border_width(Edges::all(1.0))
                .flex_grow(4.0)
                .flex_basis(px(0.0))
                .min_width(px(264.0)),
        ))
        .child(tlabel(loc, "代理编译状态", "Compiler Status", TypeRole::TitleSm, roles::INK))
        .child(fb_box)
        .child(hdivider())
        .child(tlabel(loc, "支持的标签", "Supported Directives", TypeRole::LabelSm, roles::INK))
        .child(tag_col)
        .child(hdivider())
        .child(tlabel(loc, "示例配置模板", "Draft Presets", TypeRole::LabelSm, roles::INK))
        .child(
            node()
                .style_patch(StylePatch::layout(LayoutPatch::row(px(8.0))))
                .child(secondary_action(
                    "Bypass CN preset",
                    tlabel(loc, "绕过国内", "Bypass CN", TypeRole::LabelSm, roles::INK),
                    28.0,
                    12.0,
                    move || m_d1.load_draft_rules(false),
                ))
                .child(secondary_action(
                    "Global proxy preset",
                    tlabel(loc, "全局代理", "Global Proxy", TypeRole::LabelSm, roles::INK),
                    28.0,
                    12.0,
                    move || m_d2.load_draft_rules(true),
                )),
        )
}

fn col_cell(child: View, width: f64) -> View {
    node()
        .style_patch(StylePatch {
            layout: LayoutPatch::row(px(0.0))
                .width(px(width))
                .align_items(Alignment::Center)
                .fixed(),
            overflow: Some(Overflow::Clip),
            ..Default::default()
        })
        .child(child)
}
