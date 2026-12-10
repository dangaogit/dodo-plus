//! S3/S4 Routing Rules screen: visual rule table + composer and YAML editor + compile feedback.

use crate::rules::{RuleKind, RulePolicy, UiRule};
use crate::state::{AppModel, RulesSubTab};
use crate::ui::{
    LayoutExt, ViewThemeExt, action_chip, card_patch, dlabel, hdivider, keyed_for, label,
    label_ellipsis, localized_control, primary_action, px, roles, secondary_action,
    seg_option_fill, seg_track_full, show, tlabel, tlabel_ellipsis, typeface,
};
use oxiview::style::linear::TypeRole;
use oxiview::style::{
    Alignment, ContentAlignment, Edges, LayoutPatch, Length, Overflow, StylePatch,
};
use oxiview::{Select, SelectOption, TextArea, TextField, View, node};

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
                .style_patch(StylePatch::layout(
                    LayoutPatch::row(px(16.0))
                        .width(Length::Percent(1.0))
                        .align_items(Alignment::Start),
                ))
                .child(rules_table_col(&m))
                .child(rules_composer_col(&m)))
        },
    )
}

fn rules_table_col(model: &AppModel) -> View {
    let loc = model.locale;
    let search_sig = model.rule_search;
    let rules_sig = model.rules;

    let search = node()
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(0.0)).height(px(34.0)).fixed(),
        ))
        .child(localized_control(loc, move |l| {
            TextField::new("")
                .with_placeholder(l.pick(
                    "按域名、类型或策略搜索规则…",
                    "Filter rules by domain, type, or policy…",
                ))
                .bound_view("Filter rules", typeface(TypeRole::BodyMd), search_sig)
        }));

    let header = node()
        .theme_type(roles::TABLE_HEADER)
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(8.0))
                .height(px(32.0))
                .align_items(Alignment::Center)
                .padding(Edges::horizontal(px(12.0)))
                .border_width(Edges::bottom(1.0))
                .fixed(),
        ))
        .child(col_cell(
            tlabel_ellipsis(loc, "序号", "#", TypeRole::LabelSm, roles::SECONDARY),
            36.0,
        ))
        .child(col_cell(
            tlabel_ellipsis(loc, "规则类型", "Type", TypeRole::LabelSm, roles::SECONDARY),
            124.0,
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
            76.0,
        ))
        .child(col_cell(
            tlabel_ellipsis(loc, "删除", "Del", TypeRole::LabelSm, roles::SECONDARY),
            44.0,
        ));

    let m_row = model.clone();
    let rows = keyed_for(
        move || {
            let q = search_sig.get()?.trim().to_ascii_lowercase();
            let list = rules_sig.get()?;
            let filtered: Vec<(usize, UiRule)> = list
                .into_iter()
                .enumerate()
                .filter(|(_, r)| {
                    q.is_empty()
                        || r.payload.to_ascii_lowercase().contains(&q)
                        || r.kind.as_tag().to_ascii_lowercase().contains(&q)
                        || r.policy.as_clash().to_ascii_lowercase().contains(&q)
                })
                .collect();
            Ok(filtered)
        },
        |(idx, r)| format!("{}:{}", idx, r.id),
        move |(idx, r)| Ok(rule_row(&m_row, idx + 1, r)),
    );

    let table_card = node()
        .theme_type(roles::CARD)
        .style_patch(StylePatch {
            layout: LayoutPatch::column(px(0.0)).border_width(Edges::all(1.0)),
            overflow: Some(Overflow::Clip),
            ..Default::default()
        })
        .child(header)
        .child(
            node()
                .style_patch(StylePatch::layout(LayoutPatch::column(px(0.0))))
                .child(rows),
        );

    node()
        .style_patch(StylePatch::layout(
            LayoutPatch::column(px(12.0))
                .flex_grow(8.0)
                .flex_basis(px(0.0))
                .min_width(px(0.0)),
        ))
        .child(search)
        .child(table_card)
}

fn rule_row(model: &AppModel, index: usize, rule: UiRule) -> View {
    let loc = model.locale;
    let m_del = model.clone();
    let id = rule.id.clone();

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

    let del_btn = action_chip(
        format!("Delete rule {}", rule.payload),
        label("×", TypeRole::LabelSm, roles::ERR_TEXT),
        roles::CHIP_BTN,
        24.0,
        8.0,
        move || m_del.delete_rule(&id),
    );

    node()
        .theme_type(roles::TABLE_ROW)
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(8.0))
                .height(px(34.0))
                .align_items(Alignment::Center)
                .padding(Edges::horizontal(px(12.0)))
                .border_width(Edges::bottom(1.0))
                .fixed(),
        ))
        .child(col_cell(
            label(&index.to_string(), TypeRole::TabularSm, roles::MUTED),
            36.0,
        ))
        .child(col_cell(
            label_ellipsis(rule.kind.as_tag(), TypeRole::CodeSm, roles::SECONDARY),
            124.0,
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
        .child(col_cell(policy_pill, 76.0))
        .child(col_cell(del_btn, 44.0))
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
            "连上后 rule / global 都会把 IPv4 抓进 utun。规则按从上到下顺序匹配，先匹配具体域名，再 CIDR / GeoIP，最后 MATCH 兜底。",
            "Connected rule/global modes capture IPv4 into utun. Evaluate specific domains first, then CIDR/GeoIP, then MATCH.",
            TypeRole::BodySm,
            roles::SECONDARY,
        ));

    node()
        .style_patch(StylePatch::layout(
            LayoutPatch::column(px(12.0))
                .flex_grow(4.0)
                .flex_basis(px(0.0))
                .min_width(px(0.0)),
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
                .style_patch(StylePatch::layout(
                    LayoutPatch::row(px(16.0))
                        .width(Length::Percent(1.0))
                        .align_items(Alignment::Start),
                ))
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
                .min_width(px(0.0)),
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
        ("DOMAIN-SUFFIX", "匹配域名后缀（如 netflix.com）", "Domain suffix (e.g. netflix.com)"),
        ("DOMAIN-KEYWORD", "关键词匹配（如 doubleclick）", "Keyword match (e.g. doubleclick)"),
        ("IP-CIDR", "按子网路由", "Subnet routing (CIDR)"),
        ("GEOIP", "按国家/地区（如 CN、US）", "GeoIP country code (CN, US)"),
        ("MATCH", "默认兜底规则", "Fallback catch-all rule"),
    ];

    let mut tag_col = node().style_patch(StylePatch::layout(LayoutPatch::column(px(6.0))));
    for (tag, zh, en) in tags {
        tag_col = tag_col.child(
            node()
                .style_patch(StylePatch::layout(LayoutPatch::row(px(6.0))))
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
                .min_width(px(0.0)),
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
