//! S1/S2 Status screen: unconfigured card, holding banner, active profile strip, 30s throughput, and datapath health.

use crate::chart::{GaugeTone, gauge_bar_primitives, throughput_primitives};
use crate::i18n::{Locale, format_speed};
use crate::state::{AppModel, ConnState, Latency};
use crate::ui::{
    LayoutExt, ViewThemeExt, action_chip, card_patch, dlabel, keyed_for, label, primary_action, px,
    roles, secondary_action, show, tlabel,
};
use dodo_core::Mode;
use oxiview::base::Size;
use oxiview::style::linear::TypeRole;
use oxiview::style::{
    Alignment, ContentAlignment, Edges, LayoutPatch, Length, Overflow, StylePatch,
};
use oxiview::{View, node};

mod oxi {
    oxiview::oxi_module!("src/ui/status_screen.oxi", "theme.toml");
}
pub(crate) use oxi::status_screen;

pub(crate) fn status_col() -> StylePatch {
    StylePatch::layout(LayoutPatch::column(px(16.0)).width(Length::Percent(1.0)))
}

pub(crate) fn telemetry_row() -> StylePatch {
    StylePatch::layout(
        LayoutPatch::row(px(16.0))
            .width(Length::Percent(1.0))
            .align_items(Alignment::Start),
    )
}

pub(crate) fn noconfig_card(model: &AppModel) -> View {
    let conn = model.conn_state;
    let loc = model.locale;
    let manage = model.clone();
    show(
        move || Ok(conn.get()? == ConnState::NoConfig),
        move || {
            let target = manage.clone();
            let go_btn = primary_action(
                "Go to Settings",
                tlabel(
                    loc,
                    "前往设置导入配置",
                    "Go to Settings",
                    TypeRole::LabelLg,
                    roles::ON_ACCENT_TEXT,
                ),
                34.0,
                16.0,
                move || {
                    crate::ui::profiles::open_manager(&target);
                },
            );
            Ok(node()
                .theme_type(roles::CARD)
                .style_patch(card_patch(12.0, 24.0))
                .child(tlabel(
                    loc,
                    "尚未配置",
                    "Not Configured",
                    TypeRole::HeadlineMd,
                    roles::INK,
                ))
                .child(tlabel(
                    loc,
                    "请先导入连接配置，支持选择 YAML 文件或粘贴内容。",
                    "No client profile loaded yet. Go to Settings to paste or select a client Profile YAML.",
                    TypeRole::BodyMd,
                    roles::SECONDARY,
                ))
                .child(label("~/.config/dodo-plus/", TypeRole::CodeSm, roles::MUTED))
                .child(
                    node()
                        .style_patch(StylePatch::layout(LayoutPatch::row(px(8.0))))
                        .child(go_btn),
                ))
        },
    )
}

pub(crate) fn holding_banner(model: &AppModel) -> View {
    let conn = model.conn_state;
    let loc = model.locale;
    let ep_sig = model.endpoint;
    let proto_sig = model.protocol_label;
    let m_disc = model.clone();
    show(
        move || Ok(conn.get()? == ConnState::Holding),
        move || {
            let m = m_disc.clone();
            let ep_meta = dlabel(TypeRole::CodeSm, roles::WARN_TEXT, move || {
                let ep = ep_sig.get()?.unwrap_or_else(|| "—".into());
                let proto = proto_sig.get()?;
                Ok(format!("{ep}  ·  {proto}"))
            });
            Ok(node()
                .theme_type(roles::WARN_BADGE)
                .style_patch(StylePatch::layout(
                    LayoutPatch::row(px(12.0))
                        .align_items(Alignment::Center)
                        .justify_content(ContentAlignment::SpaceBetween)
                        .padding(Edges::axes(px(16.0), px(14.0)))
                        .border_width(Edges::all(1.0)),
                ))
                .child(
                    node()
                        .style_patch(StylePatch::layout(LayoutPatch::column(px(3.0)).fill()))
                        .child(tlabel(
                            loc,
                            "重连中，流量已暂停",
                            "Reconnecting — Proxy Traffic Paused",
                            TypeRole::TitleSm,
                            roles::WARN_TEXT,
                        ))
                        .child(tlabel(
                            loc,
                            "代理流量暂时阻断，DIRECT 规则继续生效。",
                            "Proxy traffic is temporarily held; DIRECT rules continue.",
                            TypeRole::BodySm,
                            roles::WARN_TEXT,
                        )),
                )
                .child(ep_meta)
                .child(action_chip(
                    "Disconnect and restore direct",
                    tlabel(
                        loc,
                        "断开（恢复直连）",
                        "Disconnect (Restore Direct)",
                        TypeRole::LabelSm,
                        roles::WARN_TEXT,
                    ),
                    roles::WARN_BADGE,
                    32.0,
                    12.0,
                    move || m.toggle_connect(),
                )))
        },
    )
}

pub(crate) fn connection_strip(model: &AppModel) -> View {
    let conn = model.conn_state;
    let mode_sig = model.routing_mode;
    let loc = model.locale;
    let ep_sig = model.endpoint;
    let proto_sig = model.protocol_label;
    let lat_sig = model.latency;
    let profiles = model.profiles;
    let m_probe = model.clone();
    let m_toggle = model.clone();

    show(
        move || {
            let s = conn.get()?;
            Ok(s != ConnState::NoConfig && s != ConnState::Holding)
        },
        move || {
            let title = oxiview::text("", crate::ui::typeface_single_line(TypeRole::TitleSm))
                .theme_type(roles::INK)
                .bind_text(move || {
                    let l = loc.get()?;
                    if matches!(conn.get()?, ConnState::Connected | ConnState::Disconnected)
                        && let Some(p) = profiles.get()?.into_iter().find(|p| p.active) {
                        return Ok(p.name);
                    }
                    let s = match conn.get()? {
                        ConnState::Stale => l.pick("连接状态未知", "Connection status unknown"),
                        ConnState::Connected => l.pick("保护隧道已激活", "Tunnel Active"),
                        ConnState::Connecting => l.pick("正在准备隧道…", "Establishing Tunnel…"),
                        ConnState::Holding => l.pick("重连中，流量已暂停", "Holding — Reconnecting"),
                        ConnState::Error => l.pick("连接认证或握手失败", "Connection Error"),
                        ConnState::Disconnected | ConnState::NoConfig => {
                            l.pick("Dodo 核心未激活", "Core Inactive")
                        }
                    };
                    Ok(s.to_string())
                });

            let subtitle = dlabel(TypeRole::BodySm, roles::SECONDARY, move || {
                let l = loc.get()?;
                let s = match conn.get()? {
                    ConnState::Stale => l.pick("无法获取最新状态", "Status updates unavailable"),
                    ConnState::Connected => match mode_sig.get()? {
                        Mode::Rule => l.pick("智能分流已启用", "Split routing active"),
                        Mode::Global => l.pick("全局隧道已启用", "Global tunnel active"),
                        Mode::Off => l.pick("直连模式（已绕过隧道）", "Direct mode (tunnel bypassed)"),
                    },
                    ConnState::Connecting => {
                        l.pick("正在与远端节点握手…", "Handshaking with remote server…")
                    }
                    ConnState::Error => {
                        l.pick("请检查网络或凭据后重试", "Check network or credentials and retry")
                    }
                    _ => l.pick("出站流量未加密", "Outbound traffic unencrypted"),
                };
                Ok(s.to_string())
            });

            let endpoint_info = oxiview::text("", crate::ui::typeface_single_line(TypeRole::CodeSm))
                .theme_type(roles::INK)
                .style_patch(StylePatch::layout(LayoutPatch::new().min_width(px(0.0))))
                .bind_text(move || {
                    let ep = ep_sig.get()?.unwrap_or_else(|| "—".into());
                    let proto = proto_sig.get()?;
                    Ok(format!("{ep}  ·  {proto}"))
                });

            let latency_label = dlabel(TypeRole::TabularSm, roles::OK_TEXT, move || {
                let l = loc.get()?;
                let s = match lat_sig.get()? {
                    Some(Latency::Millis(ms)) => format!("{ms} ms"),
                    Some(Latency::ControlUnavailable) => l.control_unavailable().into(),
                    Some(Latency::Failed) => l.pick("探测失败", "Probe failed").into(),
                    Some(Latency::Timeout) => l.pick("超时", "Timeout").to_string(),
                    None => "—".to_string(),
                };
                Ok(s)
            });

            let mp = m_probe.clone();
            let probe_btn = secondary_action(
                "Ping latency",
                tlabel(loc, "测速 / Ping", "Ping", TypeRole::LabelSm, roles::INK),
                28.0,
                12.0,
                move || mp.probe_latency(),
            );

            let mt = m_toggle.clone();
            let btn_label = dlabel(TypeRole::LabelLg, roles::ON_ACCENT_TEXT, move || {
                let l = loc.get()?;
                let s = match conn.get()? {
                    ConnState::Stale => l.pick("等待状态更新", "Awaiting status"),
                    ConnState::Connected => l.pick("断开连接", "Disconnect"),
                    ConnState::Holding => l.pick("断开（恢复直连）", "Disconnect"),
                    ConnState::Connecting => l.pick("连接中…", "Connecting…"),
                    ConnState::Error => l.pick("重试连接", "Retry"),
                    ConnState::Disconnected | ConnState::NoConfig => l.pick("连接", "Connect"),
                };
                Ok(s.to_string())
            });

            let cta_btn = primary_action(
                "Connect or disconnect",
                btn_label,
                32.0,
                16.0,
                move || mt.toggle_connect(),
            );

            Ok(node()
                .theme_type(roles::CARD)
                .style_patch(StylePatch::layout(
                    LayoutPatch::row(px(16.0))
                        .align_items(Alignment::Center)
                        .justify_content(ContentAlignment::SpaceBetween)
                        .padding(Edges::all(px(16.0)))
                        .border_width(Edges::all(1.0)),
                ))
                .child(
                    node()
                        .style_patch(StylePatch::layout(LayoutPatch::column(px(3.0)).min_width(px(0.0))))
                        .child(title)
                        .child(subtitle),
                )
                .child(
                    node()
                        .style_patch(StylePatch::layout(
                            LayoutPatch::row(px(10.0)).align_items(Alignment::Center),
                        ))
                        .child(endpoint_info)
                        .child(latency_label)
                        .child(probe_btn),
                )
                .child(cta_btn))
        },
    )
}

pub(crate) fn throughput_card(model: &AppModel) -> View {
    let loc = model.locale;
    let dl_sig = model.dl_kibs;
    let ul_sig = model.ul_kibs;
    let dl_hist = model.dl_history;
    let ul_hist = model.ul_history;
    let conn = model.conn_state;
    let dark = model.dark;
    let vp_sig = model.viewport_width;

    let legend = node()
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(14.0)).align_items(Alignment::Center),
        ))
        .child(dlabel(TypeRole::TabularSm, roles::ACCENT_TEXT, move || {
            if conn.get()? != ConnState::Connected {
                return Ok("DL —".into());
            }
            Ok(format!("DL {}", format_speed(dl_sig.get()?)))
        }))
        .child(dlabel(TypeRole::TabularSm, roles::OK_TEXT, move || {
            if conn.get()? != ConnState::Connected {
                return Ok("UL —".into());
            }
            Ok(format!("UL {}", format_speed(ul_sig.get()?)))
        }));

    let header = node()
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(8.0))
                .align_items(Alignment::Center)
                .justify_content(ContentAlignment::SpaceBetween),
        ))
        .child(
            node()
                .style_patch(StylePatch::layout(LayoutPatch::column(px(2.0))))
                .child(dlabel(TypeRole::TitleSm, roles::INK, move || {
                    let l = loc.get()?;
                    Ok(if conn.get()? == ConnState::Stale {
                        l.pick("吞吐数据已暂停", "Throughput updates paused")
                    } else {
                        l.pick("实时吞吐", "Live Throughput")
                    }
                    .into())
                }))
                .child(tlabel(
                    loc,
                    "滚动 30 秒带宽窗口",
                    "Rolling 30-second bandwidth window",
                    TypeRole::BodySm,
                    roles::SECONDARY,
                )),
        )
        .child(legend);

    let canvas = node()
        .theme_type(roles::INSET)
        .style_patch(StylePatch {
            layout: LayoutPatch::new()
                .width(Length::Percent(1.0))
                .height(px(196.0))
                .border_width(Edges::all(1.0)),
            overflow: Some(Overflow::Clip),
            ..Default::default()
        })
        .bind_content(move || {
            let dl = dl_hist.get()?;
            let ul = ul_hist.get()?;
            let is_conn = conn.get()? == ConnState::Connected;
            let is_dark = dark.get()?;
            let vp = vp_sig.get()?;
            let chart_w = ((vp - 220.0 - 40.0 - 16.0) * (7.0 / 12.0) - 34.0).max(160.0);
            Ok(throughput_primitives(
                Size::new(chart_w, 194.0),
                &dl,
                &ul,
                is_conn,
                is_dark,
            ))
        });

    let idle_hint = show(
        move || {
            Ok(!matches!(
                conn.get()?,
                ConnState::Connected | ConnState::Stale
            ))
        },
        move || {
            Ok(tlabel(
                loc,
                "仅在连接后显示测速",
                "Throughput chart activates once connected",
                TypeRole::BodySm,
                roles::MUTED,
            ))
        },
    );

    node()
        .theme_type(roles::CARD)
        .style_patch(StylePatch::layout(
            LayoutPatch::column(px(12.0))
                .padding(Edges::all(px(16.0)))
                .border_width(Edges::all(1.0))
                .flex_grow(7.0)
                .flex_basis(px(0.0)),
        ))
        .child(header)
        .child(canvas)
        .child(idle_hint)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LoadSeverity {
    Idle,
    Ok,
    Warn,
    Crit,
}

fn load_severity(model: &AppModel) -> Result<LoadSeverity, oxiview::ReactiveError> {
    let is_conn = model.conn_state.get()? == ConnState::Connected;
    let _ = model.datapath.get()?;
    let _ = model.last_error.get()?;
    let alerts = model.datapath_alerts();
    if alerts.iter().any(|(crit, _)| *crit) {
        Ok(LoadSeverity::Crit)
    } else if !alerts.is_empty() {
        Ok(LoadSeverity::Warn)
    } else if is_conn {
        Ok(LoadSeverity::Ok)
    } else {
        Ok(LoadSeverity::Idle)
    }
}

pub(crate) fn datapath_card(model: &AppModel) -> View {
    let loc = model.locale;
    let dp_sig = model.datapath;
    let m_badge_txt = model.clone();
    let m_badge_role = model.clone();
    let m_badge_box = model.clone();

    let badge = dlabel(TypeRole::LabelSm, roles::OK_TEXT, move || {
        let l = loc.get()?;
        let text = match load_severity(&m_badge_txt)? {
            LoadSeverity::Crit => l.pick("高压 / 异常", "Critical"),
            LoadSeverity::Warn => l.pick("有告警", "Warning"),
            LoadSeverity::Ok => l.pick("数据面正常", "Healthy"),
            LoadSeverity::Idle => l.pick("隧道未启动", "Idle"),
        };
        Ok(text.to_string())
    })
    .bind_theme_role(roles::OK_TEXT, move || {
        Ok(match load_severity(&m_badge_role)? {
            LoadSeverity::Crit => roles::ERR_TEXT,
            LoadSeverity::Warn => roles::WARN_TEXT,
            LoadSeverity::Ok => roles::OK_TEXT,
            LoadSeverity::Idle => roles::MUTED,
        })
    });

    let header = node()
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(8.0))
                .align_items(Alignment::Center)
                .justify_content(ContentAlignment::SpaceBetween),
        ))
        .child(
            node()
                .style_patch(StylePatch::layout(LayoutPatch::column(px(2.0)).fill()))
                .child(tlabel(loc, "网络负载", "Network Load", TypeRole::TitleSm, roles::INK))
                .child(tlabel(
                    loc,
                    "当前进程的数据面压力与阻塞信号",
                    "Live process datapath pressure & queues",
                    TypeRole::BodySm,
                    roles::SECONDARY,
                )),
        )
        .child(
            node()
                .bind_theme_role(roles::OK_BADGE, move || {
                    Ok(match load_severity(&m_badge_box)? {
                        LoadSeverity::Crit => roles::ERR_BADGE,
                        LoadSeverity::Warn => roles::WARN_BADGE,
                        LoadSeverity::Ok => roles::OK_BADGE,
                        LoadSeverity::Idle => roles::NEUTRAL_BADGE,
                    })
                })
                .style_patch(StylePatch::layout(
                    LayoutPatch::row(px(4.0))
                        .height(px(22.0))
                        .align_items(Alignment::Center)
                        .padding(Edges::horizontal(px(8.0)))
                        .border_width(Edges::all(1.0))
                        .fixed(),
                ))
                .child(badge),
        );

    let g0 = gauge_row(model, 0, "FD 压力", "FD Pressure");
    let g1 = gauge_row(model, 1, "TCP 流槽", "TCP Flow Slots");
    let g2 = gauge_row(model, 2, "PROXY 字节预算", "PROXY Byte Budget");
    let g3 = gauge_row(model, 3, "主泵积压", "Main Pump Backlog");

    let counters = node()
        .style_patch(StylePatch::layout(LayoutPatch::column(px(8.0))))
        .child(
            node()
                .style_patch(StylePatch::layout(LayoutPatch::row(px(8.0))))
                .child(counter_tile(loc, dp_sig, "PROXY 队列丢包", "PROXY Drops", |h| {
                    h.proxy_packet_drops
                }))
                .child(counter_tile(loc, dp_sig, "流上限拒收", "Flow Cap Drops", |h| {
                    h.proxy_flow_cap_drops
                })),
        )
        .child(
            node()
                .style_patch(StylePatch::layout(LayoutPatch::row(px(8.0))))
                .child(counter_tile(loc, dp_sig, "主泵丢包", "Main Drops", |h| {
                    h.main_packet_drops
                }))
                .child(counter_tile(loc, dp_sig, "EMFILE", "EMFILE", |h| {
                    h.udp_nat_emfile + h.tcp_connect_emfile
                })),
        );

    let m_al = model.clone();
    let alert_list = keyed_for(
        move || {
            let _ = m_al.datapath.get()?;
            let _ = m_al.last_error.get()?;
            let _ = m_al.locale.get()?;
            Ok(m_al
                .datapath_alerts()
                .into_iter()
                .enumerate()
                .collect::<Vec<_>>())
        },
        |(i, (crit, msg))| format!("{i}:{crit}:{msg}"),
        |(_, (crit, msg))| {
            let role = if crit {
                roles::ERR_TEXT
            } else {
                roles::WARN_TEXT
            };
            let prefix = if crit { "×" } else { "!" };
            Ok(label(&format!("{prefix} {msg}"), TypeRole::BodySm, role))
        },
    );

    node()
        .theme_type(roles::CARD)
        .style_patch(StylePatch::layout(
            LayoutPatch::column(px(12.0))
                .padding(Edges::all(px(16.0)))
                .border_width(Edges::all(1.0))
                .flex_grow(5.0)
                .flex_basis(px(0.0)),
        ))
        .child(header)
        .child(g0)
        .child(g1)
        .child(g2)
        .child(g3)
        .child(counters)
        .child(
            node()
                .style_patch(StylePatch::layout(LayoutPatch::column(px(4.0))))
                .child(alert_list),
        )
}

fn gauge_row(model: &AppModel, idx: usize, zh: &'static str, en: &'static str) -> View {
    let loc = model.locale;
    let dp_sig = model.datapath;
    let conn_sig = model.conn_state;
    let dark_sig = model.dark;
    let vp_sig = model.viewport_width;

    let val_label = dlabel(TypeRole::TabularSm, roles::INK, move || {
        if let Some(health) = dp_sig.get()? {
            Ok(AppModel::format_gauge_values(&health)[idx].0.clone())
        } else {
            Ok("—".into())
        }
    });

    let bar = node()
        .style_patch(StylePatch {
            layout: LayoutPatch::new()
                .width(Length::Percent(1.0))
                .height(px(6.0))
                .fixed(),
            overflow: Some(Overflow::Clip),
            ..Default::default()
        })
        .bind_content(move || {
            let is_conn = conn_sig.get()? == ConnState::Connected;
            let is_dark = dark_sig.get()?;
            let vp = vp_sig.get()?;
            let bar_w = ((vp - 220.0 - 40.0 - 16.0) * (5.0 / 12.0) - 34.0).max(120.0);
            let (pct, tone) = if let Some(health) = dp_sig.get()? {
                let p = AppModel::format_gauge_values(&health)[idx].1;
                let t = if p >= 0.85 {
                    GaugeTone::Crit
                } else if p >= 0.65 {
                    GaugeTone::Warn
                } else if is_conn {
                    GaugeTone::Ok
                } else {
                    GaugeTone::Idle
                };
                (p, t)
            } else {
                (0.0, GaugeTone::Idle)
            };
            Ok(gauge_bar_primitives(Size::new(bar_w, 6.0), pct, tone, is_dark))
        });

    node()
        .style_patch(StylePatch::layout(LayoutPatch::column(px(4.0))))
        .child(
            node()
                .style_patch(StylePatch::layout(
                    LayoutPatch::row(px(8.0)).justify_content(ContentAlignment::SpaceBetween),
                ))
                .child(tlabel(loc, zh, en, TypeRole::BodySm, roles::SECONDARY))
                .child(val_label),
        )
        .child(bar)
}

fn counter_tile(
    loc: oxiview::Signal<Locale>,
    dp: oxiview::Signal<Option<dodo_bridge::control::DatapathHealth>>,
    zh: &'static str,
    en: &'static str,
    extract: fn(&dodo_bridge::control::DatapathHealth) -> u64,
) -> View {
    let num = dlabel(TypeRole::TabularSm, roles::INK, move || {
        Ok(dp.get()?.map_or(0, |h| extract(&h)).to_string())
    });
    node()
        .theme_type(roles::INSET)
        .style_patch(StylePatch::layout(
            LayoutPatch::column(px(2.0))
                .padding(Edges::axes(px(10.0), px(8.0)))
                .border_width(Edges::all(1.0))
                .fill(),
        ))
        .child(tlabel(loc, zh, en, TypeRole::CaptionXs, roles::MUTED))
        .child(num)
}
