//! S5 Advanced screen: DNS hit log (one-click pin), 3-tool Network Toolbox, and Live Core Logs.

use crate::i18n::{Locale, geo_label};
use crate::rules::{DnsOutboundFilter, RuleSource, filter_dns};
use crate::state::{AppModel, DiagTool, LogLevel, LogModule, PlatformIntent, UiLogEntry};
use crate::ui::{
    LayoutExt, action_chip, card_patch, dlabel, filter_track, hdivider, keyed_for, label, label_ellipsis,
    localized_control, primary_action, px, roles, secondary_action, seg_option_fill, seg_track_full, show,
    source_badge, tlabel, tlabel_ellipsis, typeface, virtual_rows, wrapping_row,
};
use dodo_bridge::control::DnsLogEntry;
use oxiview::style::linear::TypeRole;
use oxiview::style::{
    Alignment, ContentAlignment, Edges, LayoutPatch, Length, Overflow, StylePatch,
};
use oxiview::{ScrollArea, Select, SelectOption, TextField, Toggle, ToggleKind, View, node};

mod oxi {
    oxiview::oxi_module!("src/ui/advanced_screen.oxi", "theme.toml");
}
pub(crate) use oxi::advanced_screen;

pub(crate) fn advanced_root() -> StylePatch {
    StylePatch::layout(LayoutPatch::column(px(16.0)).width(Length::Percent(1.0)))
}

pub(crate) fn lower_grid() -> StylePatch {
    StylePatch::layout(wrapping_row(16.0))
}

pub(crate) fn dns_log_card(model: &AppModel) -> View {
    let loc = model.locale;
    let entries_sig = model.dns_entries;
    let count_sig = model.dns_rule_count;
    let soft_sig = model.dns_rule_soft;
    let max_sig = model.dns_rule_max;
    let search_sig = model.dns_search;
    let m_clear = model.clone();
    let outbound = model.dns_outbound_filter;
    use DnsOutboundFilter::{All, Direct, Tunnel};
    let filters = filter_track(
        outbound,
        [
            (All, "全部", "All"),
            (Tunnel, "仅隧道", "Tunnel only"),
            (Direct, "仅直连", "Direct only"),
        ]
        .map(|(value, zh, en)| {
            (
                value,
                en,
                dlabel(TypeRole::CaptionXs, roles::INK, move || {
                    let count = entries_sig
                        .with(|entries| entries.iter().filter(|entry| value.matches(entry)).count())?;
                    Ok(format!("{} ({count})", loc.get()?.pick(zh, en)))
                }),
            )
        }),
    );

    let count_badge = dlabel(TypeRole::TabularSm, roles::SECONDARY, move || {
        let l = loc.get()?;
        let entries = entries_sig.get()?;
        let n = entries.len();
        let cloud_hits: u64 = entries
            .iter()
            .filter(|entry| entry.rule_source.as_deref() == Some("cloud"))
            .map(|entry| u64::from(entry.hits))
            .sum();
        let rc = count_sig.get()?;
        let rm = max_sig.get()?;
        if l == Locale::Zh {
            Ok(format!(
                "最近 {n} / 100 · 已固定规则 {rc} / {rm} · 云端命中 {cloud_hits}"
            ))
        } else {
            Ok(format!(
                "Recent {n} / 100 · Pinned {rc} / {rm} · Cloud hits {cloud_hits}"
            ))
        }
    });

    let search = node()
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(0.0)).height(px(30.0)).fill(),
        ))
        .child(localized_control(loc, move |l| {
            TextField::new("")
                .with_placeholder(l.pick("搜索域名、IP、国家或出站…", "Domain, IP, country or outbound…"))
                .bound_view("Filter DNS log", typeface(TypeRole::BodySm), search_sig)
        }));

    let clear_btn = secondary_action(
        "Clear DNS log",
        tlabel(loc, "清空", "Clear", TypeRole::LabelSm, roles::SECONDARY),
        30.0,
        10.0,
        move || m_clear.clear_dns_log(),
    );

    let warn_banner = show(
        move || Ok(count_sig.get()? >= soft_sig.get()?),
        move || {
            let msg = dlabel(TypeRole::BodySm, roles::WARN_TEXT, move || {
                let l = loc.get()?;
                let c = count_sig.get()?;
                let m = max_sig.get()?;
                if l == Locale::Zh {
                    Ok(format!("已固定域名规则 {c} / {m}，接近或达到上限。"))
                } else {
                    Ok(format!("Pinned domain rules {c} / {m}, near or at limit."))
                }
            });
            Ok(node()
                .theme_type(roles::WARN_BADGE)
                .style_patch(StylePatch::layout(
                    LayoutPatch::row(px(8.0))
                        .padding(Edges::axes(px(12.0), px(8.0)))
                        .border_width(Edges::all(1.0)),
                ))
                .child(msg))
        },
    );

    // At 840 pt: 840 - 220 sidebar - 40 margins - 34 card - 2 border
    // - 2 × 16 scrollbars - 12 padding - 32 gaps - 386 fixed = 82 pt for flex cells.
    let table_header = node()
        .theme_type(roles::TABLE_HEADER)
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(4.0))
                .height(px(30.0))
                .align_items(Alignment::Center)
                .padding(Edges {
                    right: px(22.0),
                    ..Edges::horizontal(px(6.0))
                })
                .border_width(Edges::bottom(1.0))
                .fixed(),
        ))
        .child(flex_col(
            tlabel_ellipsis(loc, "域名", "Domain", TypeRole::LabelSm, roles::SECONDARY),
            2.3,
        ))
        .child(flex_col(
            tlabel_ellipsis(loc, "后缀", "Suffix", TypeRole::LabelSm, roles::SECONDARY),
            1.4,
        ))
        .child(fixed_col(
            tlabel_ellipsis(loc, "IP", "IP", TypeRole::LabelSm, roles::SECONDARY),
            88.0,
        ))
        .child(fixed_col(
            tlabel_ellipsis(loc, "GeoIP", "GeoIP", TypeRole::LabelSm, roles::SECONDARY),
            46.0,
        ))
        .child(fixed_col(
            tlabel_ellipsis(loc, "出站", "Out", TypeRole::LabelSm, roles::SECONDARY),
            58.0,
        ))
        .child(fixed_col(
            tlabel_ellipsis(loc, "来源", "Source", TypeRole::LabelSm, roles::SECONDARY),
            68.0,
        ))
        .child(flex_col(
            tlabel_ellipsis(loc, "解析器", "Resolver", TypeRole::LabelSm, roles::SECONDARY),
            1.5,
        ))
        .child(fixed_col(
            tlabel_ellipsis(loc, "命中", "Hits", TypeRole::LabelSm, roles::SECONDARY),
            30.0,
        ))
        .child(fixed_col(
            tlabel_ellipsis(loc, "操作", "Pin", TypeRole::LabelSm, roles::SECONDARY),
            96.0,
        ));

    let m_rows = model.clone();
    let rows = virtual_rows(
        "DNS records",
        6,
        move || {
            Ok(filter_dns(
                entries_sig.get()?,
                outbound.get()?,
                &search_sig.get()?,
            ))
        },
        move |entry| dns_row(&m_rows, entry),
    );

    let table_box = node()
        .theme_type(roles::INSET)
        .style_patch(StylePatch {
            layout: LayoutPatch::column(px(0.0)).border_width(Edges::all(1.0)),
            overflow: Some(Overflow::Clip),
            ..Default::default()
        })
        .child(table_header)
        .child(rows);

    node()
        .theme_type(roles::CARD)
        .style_patch(card_patch(12.0, 16.0))
        .child(
            node()
                .style_patch(StylePatch::layout(
                    wrapping_row(8.0).align_items(Alignment::Center),
                ))
                .child(
                    node()
                        .style_patch(StylePatch::layout(LayoutPatch::column(px(2.0))))
                        .child(tlabel(loc, "DNS 解析记录", "DNS Hit Log", TypeRole::TitleSm, roles::INK))
                        .child(count_badge),
                )
                .child(
                    node()
                        .style_patch(StylePatch::layout(
                            LayoutPatch::row(px(8.0))
                                .align_items(Alignment::Center)
                                .fill()
                                .min_width(px(476.0)),
                        ))
                        .child(filters)
                        .child(search)
                        .child(clear_btn),
                ),
        )
        .child(warn_banner)
        .child(table_box)
}

fn dns_row(model: &AppModel, entry: DnsLogEntry) -> View {
    let loc = model.locale;
    let m_d = model.clone();
    let m_t = model.clone();
    let suffix_d = entry.suffix.clone();
    let suffix_t = entry.suffix.clone();
    let pinned = entry.pinned_outbound.as_deref().map(str::to_ascii_uppercase);

    let (out_role, out_txt) = match entry.outbound.to_ascii_uppercase().as_str() {
        "DIRECT" => (roles::OK_BADGE, roles::OK_TEXT),
        "REJECT" => (roles::ERR_BADGE, roles::ERR_TEXT),
        _ => (roles::ACCENT_BADGE, roles::INK),
    };

    let out_pill = node()
        .theme_type(out_role)
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(0.0))
                .height(px(20.0))
                .align_items(Alignment::Center)
                .padding(Edges::horizontal(px(5.0)))
                .border_width(Edges::all(1.0))
                .fixed(),
        ))
        .child(label_ellipsis(&entry.outbound, TypeRole::CaptionXs, out_txt));

    let geo = oxiview::text("", crate::ui::typeface_single_line(TypeRole::BodySm))
        .theme_type(roles::SECONDARY)
        .bind_text(move || {
            let l = loc.get()?;
            Ok(if l == Locale::En {
                entry.country.clone().unwrap_or_else(|| "—".into())
            } else {
                geo_label(entry.country.as_deref(), l)
            })
        });
    let resolver = if entry.via.is_empty() {
        entry.upstream.clone()
    } else {
        entry.via.clone()
    };

    let direct_btn = action_chip(
        format!("Pin {} DIRECT", entry.suffix),
        tlabel(
            loc,
            if pinned.as_deref() == Some("DIRECT") {
                "已直连"
            } else {
                "直连"
            },
            "Direct",
            TypeRole::CaptionXs,
            roles::OK_TEXT,
        ),
        roles::CHIP_BTN_OK,
        22.0,
        5.0,
        move || m_d.pin_dns_domain(suffix_d.clone(), "DIRECT"),
    );

    let tunnel_btn = action_chip(
        format!("Pin {} TUNNEL", entry.suffix),
        tlabel(
            loc,
            if pinned.as_deref() == Some("TUNNEL") {
                "已隧道"
            } else {
                "隧道"
            },
            "Tunnel",
            TypeRole::CaptionXs,
            roles::INK,
        ),
        roles::CHIP_BTN_ACCENT,
        22.0,
        5.0,
        move || m_t.pin_dns_domain(suffix_t.clone(), "TUNNEL"),
    );

    node()
        .theme_type(roles::TABLE_ROW)
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(4.0))
                .height(px(32.0))
                .align_items(Alignment::Center)
                .padding(Edges::horizontal(px(6.0)))
                .border_width(Edges::bottom(1.0))
                .fixed(),
        ))
        .child(flex_col(
            label_ellipsis(&entry.name, TypeRole::CodeSm, roles::INK),
            2.3,
        ))
        .child(flex_col(
            label_ellipsis(&entry.suffix, TypeRole::CodeSm, roles::SECONDARY),
            1.4,
        ))
        .child(fixed_col(
            label_ellipsis(&entry.ip, TypeRole::CodeSm, roles::ACCENT_TEXT),
            88.0,
        ))
        .child(fixed_col(
            geo, 46.0,
        ))
        .child(fixed_col(out_pill, 58.0))
        .child(fixed_col(
            source_badge(
                model,
                RuleSource::from_rpc(entry.rule_source.as_deref(), entry.pinned_outbound.is_some()),
            ),
            68.0,
        ))
        .child(flex_col(
            label_ellipsis(&resolver, TypeRole::CodeSm, roles::MUTED),
            1.5,
        ))
        .child(fixed_col(
            label_ellipsis(&entry.hits.to_string(), TypeRole::TabularSm, roles::SECONDARY),
            30.0,
        ))
        .child(fixed_col(
            node()
                .style_patch(StylePatch::layout(LayoutPatch::row(px(4.0))))
                .child(direct_btn)
                .child(tunnel_btn),
            96.0,
        ))
}

pub(crate) fn diagnostics_card(model: &AppModel) -> View {
    let loc = model.locale;
    let tool_sig = model.diag_tool;
    let host_sig = model.diag_host;
    let trace_sig = model.path_trace;
    let out_sig = model.diag_output;
    let m_run = model.clone();
    let m_copy = model.clone();

    let t1 = tool_sig;
    let t2 = tool_sig;
    let t3 = tool_sig;
    let tools = seg_track_full([
        seg_option_fill(
            tool_sig,
            DiagTool::Path,
            "Path Trace",
            tlabel(loc, "链路", "Path", TypeRole::LabelSm, roles::INK),
            move || {
                let _ = t1.set_if_changed(DiagTool::Path);
            },
        ),
        seg_option_fill(
            tool_sig,
            DiagTool::Ping,
            "Ping",
            label("Ping", TypeRole::LabelSm, roles::INK),
            move || {
                let _ = t2.set_if_changed(DiagTool::Ping);
            },
        ),
        seg_option_fill(
            tool_sig,
            DiagTool::Dns,
            "DNS",
            label("DNS", TypeRole::LabelSm, roles::INK),
            move || {
                let _ = t3.set_if_changed(DiagTool::Dns);
            },
        ),
    ]);

    let host_input = localized_control(loc, move |l| {
        TextField::new("cursor.sh")
            .with_placeholder(l.pick(
                "例如 cursor.sh、baidu.com 或 1.1.1.1",
                "e.g. cursor.sh, baidu.com, or 1.1.1.1",
            ))
            .bound_view("Target host", typeface(TypeRole::CodeSm), host_sig)
    });

    let run_btn = primary_action(
        "Run diagnostics",
        tlabel(
            loc,
            "运行诊断",
            "Run Diagnostics",
            TypeRole::LabelLg,
            roles::ON_ACCENT_TEXT,
        ),
        34.0,
        14.0,
        move || m_run.run_diagnostics(),
    );

    let trace_card = show(
        move || Ok(tool_sig.get()? == DiagTool::Path && trace_sig.get()?.is_some()),
        move || {
            let summary = dlabel(TypeRole::CodeSm, roles::INK, move || {
                let l = loc.get()?;
                let Some(tr) = trace_sig.get()? else {
                    return Ok(String::new());
                };
                let source = RuleSource::from_rpc(tr.rule_source.as_deref(), false).label(l);
                if l == Locale::Zh {
                    Ok(format!(
                        "出口: {}  ·  IP: {}  ·  GeoIP: {}\nDNS: {}\n分流: [{source}] {}\n耗时: {} ms",
                        tr.outbound,
                        tr.ip.as_deref().unwrap_or("—"),
                        tr.country.as_deref().unwrap_or("—"),
                        tr.dns_via.as_deref().unwrap_or("—"),
                        tr.rule.as_deref().unwrap_or("—"),
                        tr.elapsed_ms
                    ))
                } else {
                    Ok(format!(
                        "Out: {}  ·  IP: {}  ·  GeoIP: {}\nDNS: {}\nRule: [{source}] {}\nElapsed: {} ms",
                        tr.outbound,
                        tr.ip.as_deref().unwrap_or("—"),
                        tr.country.as_deref().unwrap_or("—"),
                        tr.dns_via.as_deref().unwrap_or("—"),
                        tr.rule.as_deref().unwrap_or("—"),
                        tr.elapsed_ms
                    ))
                }
            });
            let mc = m_copy.clone();
            let copy_btn = secondary_action(
                "Copy path trace",
                tlabel(loc, "复制结果", "Copy", TypeRole::CaptionXs, roles::SECONDARY),
                22.0,
                8.0,
                move || {
                    let lines = mc.diag_output.get().unwrap_or_default().join("\n");
                    if !lines.is_empty() {
                        mc.queue_platform(PlatformIntent::CopyText(lines));
                    }
                },
            );
            Ok(node()
                .theme_type(roles::INSET)
                .style_patch(StylePatch::layout(
                    LayoutPatch::column(px(8.0))
                        .padding(Edges::all(px(12.0)))
                        .border_width(Edges::all(1.0)),
                ))
                .child(summary)
                .child(
                    node()
                        .style_patch(StylePatch::layout(
                            LayoutPatch::row(px(0.0)).justify_content(ContentAlignment::End),
                        ))
                        .child(copy_btn),
                ))
        },
    );

    // Show raw terminal output only when not already represented by the structured Path trace card.
    let terminal = show(
        move || Ok(!(tool_sig.get()? == DiagTool::Path && trace_sig.get()?.is_some())),
        move || {
            Ok(node()
                .theme_type(roles::CODE_WELL)
                .style_patch(StylePatch::layout(
                    LayoutPatch::column(px(4.0))
                        .min_height(px(120.0))
                        .padding(Edges::all(px(10.0)))
                        .border_width(Edges::all(1.0)),
                ))
                .child(dlabel(TypeRole::CodeMd, roles::SECONDARY, move || {
                    let l = loc.get()?;
                    let lines = out_sig.get()?;
                    if lines.is_empty() {
                        Ok(l.pick(
                            "诊断空闲。在上方输入域名或 IP 后运行。",
                            "Idle. Enter a host or IP above and run.",
                        )
                        .to_string())
                    } else {
                        Ok(lines.join("\n"))
                    }
                })))
        },
    );

    node()
        .theme_type(roles::CARD)
        .style_patch(StylePatch::layout(
            LayoutPatch::column(px(10.0))
                .padding(Edges::all(px(16.0)))
                .border_width(Edges::all(1.0))
                .flex_grow(5.0)
                .flex_basis(px(0.0))
                .min_width(px(320.0)),
        ))
        .child(tlabel(loc, "网络工具箱", "Network Toolbox", TypeRole::TitleSm, roles::INK))
        .child(hdivider())
        .child(tools)
        .child(host_input)
        .child(run_btn)
        .child(trace_card)
        .child(terminal)
}

pub(crate) fn live_logs_card(model: &AppModel) -> View {
    let loc = model.locale;
    let auto_sig = model.log_auto_scroll;
    let lvl_sig = model.log_level_filter;
    let mod_sig = model.log_module_filter;
    let q_sig = model.log_search;
    let logs_sig = model.logs;
    let m_clear = model.clone();

    let auto_toggle = node()
        .style_patch(StylePatch::layout(LayoutPatch::row(px(0.0)).fixed()))
        .child(localized_control(loc, move |l| {
            Toggle::default().view(
                l.pick("自动滚动", "Auto-scroll"),
                typeface(TypeRole::BodySm),
                ToggleKind::Checkbox,
                auto_sig.get().unwrap_or(true),
                move |v| {
                    let _ = auto_sig.set(v);
                },
            )
        }));

    let clear_btn = secondary_action(
        "Clear logs",
        tlabel(loc, "清空", "Clear", TypeRole::LabelSm, roles::SECONDARY),
        26.0,
        10.0,
        move || {
            let _ = m_clear.logs.set(Vec::new());
            m_clear.push_log(LogLevel::Info, LogModule::Core, "Log buffer cleared");
        },
    );

    let lvl_select = node()
        .style_patch(StylePatch::layout(LayoutPatch::row(px(0.0)).width(px(110.0)).fixed()))
        .child(localized_control(loc, move |l| {
            Select::new(
                lvl_sig,
                vec![
                    SelectOption::new(None, l.pick("全部级别", "All Levels")),
                    SelectOption::new(Some(LogLevel::Info), "INFO"),
                    SelectOption::new(Some(LogLevel::Warning), "WARNING"),
                    SelectOption::new(Some(LogLevel::Error), "ERROR"),
                    SelectOption::new(Some(LogLevel::Debug), "DEBUG"),
                ],
            )
            .label("Severity filter")
            .view()
        }));

    let mod_select = node()
        .style_patch(StylePatch::layout(LayoutPatch::row(px(0.0)).width(px(110.0)).fixed()))
        .child(localized_control(loc, move |l| {
            Select::new(
                mod_sig,
                vec![
                    SelectOption::new(None, l.pick("全部模块", "All Modules")),
                    SelectOption::new(Some(LogModule::Core), "CORE"),
                    SelectOption::new(Some(LogModule::Tun), "TUN"),
                    SelectOption::new(Some(LogModule::Dns), "DNS"),
                    SelectOption::new(Some(LogModule::Proxy), "PROXY"),
                    SelectOption::new(Some(LogModule::Rule), "RULE"),
                ],
            )
            .label("Subsystem filter")
            .view()
        }));

    let search = node()
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(0.0)).height(px(32.0)).fill(),
        ))
        .child(localized_control(loc, move |l| {
            TextField::new("")
                .with_placeholder(l.pick("关键词过滤…", "Filter keywords…"))
                .bound_view("Search logs", typeface(TypeRole::BodySm), q_sig)
        }));

    let log_view = keyed_for(
        move || {
            let lvl = lvl_sig.get()?;
            let modu = mod_sig.get()?;
            let q = q_sig.get()?.trim().to_ascii_lowercase();
            let list = logs_sig.get()?;
            let filtered: Vec<UiLogEntry> = list
                .into_iter()
                .filter(|item| {
                    lvl.is_none_or(|l| item.level == l)
                        && modu.is_none_or(|m| item.module == m)
                        && (q.is_empty()
                            || item.message.to_ascii_lowercase().contains(&q)
                            || item.module.as_str().to_ascii_lowercase().contains(&q))
                })
                .rev()
                .take(40)
                .collect();
            Ok(filtered)
        },
        |item| item.id,
        |item| {
            let lvl_role = match item.level {
                LogLevel::Error => roles::ERR_TEXT,
                LogLevel::Warning => roles::WARN_TEXT,
                LogLevel::Info => roles::OK_TEXT,
                LogLevel::Debug => roles::MUTED,
            };
            Ok(node()
                .style_patch(StylePatch::layout(
                    LayoutPatch::row(px(6.0))
                        .align_items(Alignment::Start)
                        .width(Length::Percent(1.0)),
                ))
                .child(
                    node()
                        .style_patch(StylePatch::layout(LayoutPatch::row(px(0.0)).fixed()))
                        .child(label(&format!("[{}]", item.timestamp), TypeRole::CodeSm, roles::MUTED)),
                )
                .child(
                    node()
                        .style_patch(StylePatch::layout(LayoutPatch::row(px(0.0)).fixed()))
                        .child(label(item.module.as_str(), TypeRole::CodeSm, roles::ACCENT_TEXT)),
                )
                .child(
                    node()
                        .style_patch(StylePatch::layout(LayoutPatch::row(px(0.0)).fixed()))
                        .child(label(item.level.as_str(), TypeRole::CodeSm, lvl_role)),
                )
                .child(
                    node()
                        .style_patch(StylePatch::layout(LayoutPatch::row(px(0.0)).fill()))
                        .child(label(&item.message, TypeRole::BodySm, roles::INK)),
                ))
        },
    );

    let log_scroll = ScrollArea::default()
        .vertical(
            "Core console log list",
            node()
                .style_patch(StylePatch::layout(
                    LayoutPatch::column(px(4.0))
                        .width(Length::Percent(1.0))
                        .padding(Edges::all(px(10.0))),
                ))
                .child(log_view),
        )
        .unwrap_or_else(|_| node())
        .style_patch(StylePatch::layout(
            LayoutPatch::new()
                .width(Length::Percent(1.0))
                .height(px(210.0))
                .fixed(),
        ));

    node()
        .theme_type(roles::CARD)
        .style_patch(StylePatch::layout(
            LayoutPatch::column(px(10.0))
                .padding(Edges::all(px(16.0)))
                .border_width(Edges::all(1.0))
                .flex_grow(7.0)
                .flex_basis(px(0.0))
                .min_width(px(400.0)),
        ))
        .child(
            node()
                .style_patch(StylePatch::layout(
                    LayoutPatch::row(px(8.0))
                        .align_items(Alignment::Center)
                        .justify_content(ContentAlignment::SpaceBetween),
                ))
                .child(tlabel(
                    loc,
                    "核心路由实时日志",
                    "Live Core Console",
                    TypeRole::TitleSm,
                    roles::INK,
                ))
                .child(
                    node()
                        .style_patch(StylePatch::layout(
                            LayoutPatch::row(px(10.0)).align_items(Alignment::Center),
                        ))
                        .child(auto_toggle)
                        .child(clear_btn),
                ),
        )
        .child(hdivider())
        .child(
            node()
                .style_patch(StylePatch::layout(
                    LayoutPatch::row(px(8.0))
                        .height(px(34.0))
                        .align_items(Alignment::Center)
                        .fixed(),
                ))
                .child(lvl_select)
                .child(mod_select)
                .child(search),
        )
        .child(
            node()
                .theme_type(roles::CODE_WELL)
                .style_patch(StylePatch {
                    layout: LayoutPatch::column(px(0.0))
                        .height(px(212.0))
                        .border_width(Edges::all(1.0))
                        .fixed(),
                    overflow: Some(Overflow::Clip),
                    ..Default::default()
                })
                .child(log_scroll),
        )
}

fn fixed_col(child: View, width: f64) -> View {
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

fn flex_col(child: View, grow: f64) -> View {
    node()
        .style_patch(StylePatch {
            layout: LayoutPatch::row(px(0.0))
                .align_items(Alignment::Center)
                .flex_grow(grow)
                .flex_basis(px(0.0))
                .min_width(px(0.0)),
            overflow: Some(Overflow::Clip),
            ..Default::default()
        })
        .child(child)
}
