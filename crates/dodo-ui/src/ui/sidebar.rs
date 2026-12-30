//! Persistent 220px left navigation sidebar with brand mark, 4 tabs, locale switch, and status card.

use crate::i18n::{Locale, format_uptime};
use crate::state::{AppModel, ConnState, MainTab};
use crate::ui::{
    LayoutExt, ViewThemeExt, action_chip, dlabel, label, px, roles, seg_option, seg_track, show,
    tlabel,
};
use oxiview::base::PointerCursor;
use oxiview::input::{FocusPolicy, NodeSemantics, PointerEventKind, SemanticRole};
use oxiview::style::linear::TypeRole;
use oxiview::style::{Alignment, ContentAlignment, Edges, LayoutPatch, Length, StylePatch};
use oxiview::{View, node};

mod oxi {
    oxiview::oxi_module!("src/ui/sidebar.oxi", "theme.toml");
}
pub(crate) use oxi::sidebar;

pub(crate) fn sidebar_patch() -> StylePatch {
    StylePatch::layout(
        LayoutPatch::column(px(0.0))
            .width(px(220.0))
            .height(Length::Percent(1.0))
            .border_width(Edges::right(1.0))
            .fixed(),
    )
}

pub(crate) fn brand_header(model: &AppModel) -> View {
    let ver_sig = model.client_version;
    let mark = node().style_patch(StylePatch::layout(
        LayoutPatch::row(px(0.0))
            .width(px(28.0))
            .height(px(28.0))
            .align_items(Alignment::Center)
            .justify_content(ContentAlignment::Center)
            .fixed(),
    ));
    let mark = match crate::brand::brand_logo_image() {
        Some(logo) => mark.child(oxiview::image(logo).intrinsic_scale(64.0 / 28.0).into()),
        None => mark.theme_type(roles::BRAND_MARK)
            .child(label("D+", TypeRole::CodeSm, roles::ON_ACCENT_TEXT)),
    };

    let title_col = node()
        .style_patch(StylePatch::layout(LayoutPatch::column(px(1.0))))
        .child(label("Dodo Plus", TypeRole::TitleSm, roles::INK))
        .child(dlabel(TypeRole::CaptionXs, roles::MUTED, move || {
            Ok(format!("dodo+ {}", ver_sig.get()?))
        }));

    node()
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(10.0))
                .height(px(54.0))
                .align_items(Alignment::Center)
                .padding(Edges::horizontal(px(16.0)))
                .fixed(),
        ))
        .child(mark)
        .child(title_col)
}

pub(crate) fn nav_list(model: &AppModel) -> View {
    let loc = model.locale;
    let section_label = node()
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(0.0)).padding(Edges::axes(px(10.0), px(4.0))),
        ))
        .child(tlabel(
            loc,
            "主菜单",
            "NAVIGATION",
            TypeRole::CaptionXs,
            roles::MUTED,
        ));

    node()
        .style_patch(StylePatch::layout(
            LayoutPatch::column(px(4.0))
                .padding(Edges::axes(px(10.0), px(12.0)))
                .fixed(),
        ))
        .child(section_label)
        .child(nav_row(model, MainTab::Status, "状态", "Status"))
        .child(nav_row(model, MainTab::Rules, "规则", "Rules"))
        .child(nav_row(model, MainTab::Advanced, "高级", "Diagnostics"))
        .child(nav_row(model, MainTab::Settings, "设置", "Settings"))
}

fn nav_row(model: &AppModel, target: MainTab, zh: &'static str, en: &'static str) -> View {
    let tab_sig = model.tab;
    let loc = model.locale;
    let indicator = show(
        move || Ok(tab_sig.get()? == target),
        move || {
            Ok(node().theme_type(roles::NAV_BAR).style_patch(StylePatch::layout(
                LayoutPatch::new().width(px(2.0)).height(px(16.0)).fixed(),
            )))
        },
    );

    let tab_set = model.tab;
    node()
        .bind_variant_when(roles::NAV_ITEM, roles::NAV_ITEM_ACTIVE, move || {
            Ok(tab_sig.get()? == target)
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
                let _ = tab_set.set_if_changed(target);
            }
        })
        .child(indicator)
        .child(tlabel(loc, zh, en, TypeRole::LabelLg, roles::INK))
}

pub(crate) fn locale_switcher(model: &AppModel) -> View {
    let loc = model.locale;
    let l1 = loc;
    let l2 = loc;
    let dark_sig = model.dark;
    let app_sig = model.appearance;
    let track = seg_track([
        seg_option(
            loc,
            Locale::Zh,
            "Chinese",
            label("中文", TypeRole::LabelSm, roles::INK),
            move || {
                let _ = l1.set_if_changed(Locale::Zh);
            },
        ),
        seg_option(
            loc,
            Locale::En,
            "English",
            label("EN", TypeRole::LabelSm, roles::INK),
            move || {
                let _ = l2.set_if_changed(Locale::En);
            },
        ),
    ]);

    let theme_btn = action_chip(
        "Toggle Theme",
        dlabel(TypeRole::LabelSm, roles::SECONDARY, move || {
            let is_dark = dark_sig.get()?;
            let l = loc.get()?;
            Ok(if is_dark {
                l.pick("浅色", "Light")
            } else {
                l.pick("深色", "Dark")
            }
            .to_string())
        }),
        roles::CHIP_BTN,
        32.0,
        10.0,
        move || {
            let next_dark = !dark_sig.get().unwrap_or(true);
            let _ = dark_sig.set(next_dark);
            let _ = app_sig.set(if next_dark {
                oxiview::style::AppearanceMode::Dark
            } else {
                oxiview::style::AppearanceMode::Light
            });
        },
    );

    node()
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(8.0))
                .align_items(Alignment::Center)
                .justify_content(ContentAlignment::Center)
                .padding(Edges::axes(px(12.0), px(10.0)))
                .fixed(),
        ))
        .child(track)
        .child(theme_btn)
}

pub(crate) fn connection_footer(model: &AppModel) -> View {
    let conn_s = model.conn_state;
    let loc = model.locale;
    let ep_s = model.endpoint;
    let up_s = model.uptime_secs;
    let m_toggle = model.clone();
    let m_rates = model.clone();

    let status_dot = node()
        .bind_theme_role(roles::NEUTRAL_DOT, move || {
            Ok(match conn_s.get()? {
                ConnState::Connected => roles::OK_DOT,
                ConnState::Stale | ConnState::Holding | ConnState::Connecting => roles::WARN_DOT,
                ConnState::Error => roles::ERR_DOT,
                ConnState::Disconnected | ConnState::NoConfig => roles::NEUTRAL_DOT,
            })
        })
        .style_patch(StylePatch::layout(
            LayoutPatch::new().width(px(8.0)).height(px(8.0)).fixed(),
        ));

    let status_text = dlabel(TypeRole::LabelSm, roles::INK, move || {
        let l = loc.get()?;
        let text = match conn_s.get()? {
            ConnState::Stale => l.pick("状态未知", "Status unknown"),
            ConnState::Connected => l.pick("已安全连接", "Connected"),
            ConnState::Connecting => l.pick("正在建立隧道…", "Connecting…"),
            ConnState::Holding => l.pick("重连暂停", "Holding"),
            ConnState::Error => l.pick("连接错误", "Error"),
            ConnState::NoConfig => l.pick("尚未配置", "No Config"),
            ConnState::Disconnected => l.pick("未连接", "Disconnected"),
        };
        Ok(text.to_string())
    });

    let toggle_label = dlabel(TypeRole::CaptionXs, roles::INK, move || {
        let l = loc.get()?;
        let t = match conn_s.get()? {
            ConnState::Connected | ConnState::Holding => l.pick("断开", "Off"),
            ConnState::Stale | ConnState::Connecting => l.pick("…", "…"),
            _ => l.pick("连接", "On"),
        };
        Ok(t.to_string())
    });

    let top_row = node()
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(6.0))
                .align_items(Alignment::Center)
                .justify_content(ContentAlignment::SpaceBetween),
        ))
        .child(
            node()
                .style_patch(StylePatch::layout(
                    LayoutPatch::row(px(6.0)).align_items(Alignment::Center),
                ))
                .child(status_dot)
                .child(status_text),
        )
        .child(action_chip(
            "Toggle connection",
            toggle_label,
            roles::CHIP_BTN,
            24.0,
            8.0,
            move || m_toggle.toggle_connect(),
        ));

    let live_details = show(
        move || Ok(conn_s.get()? == ConnState::Connected),
        move || {
            let ep_label = dlabel(TypeRole::CodeSm, roles::SECONDARY, move || {
                Ok(ep_s.get()?.unwrap_or_else(|| "—".into()))
            });
            let uptime_label = dlabel(TypeRole::TabularSm, roles::SECONDARY, move || {
                let l = loc.get()?;
                Ok(format!(
                    "{}: {}",
                    l.pick("时长", "Uptime"),
                    format_uptime(up_s.get()?)
                ))
            });
            let rates_model = m_rates.clone();
            let rates_label = dlabel(TypeRole::TabularSm, roles::INK, move || {
                let _ = rates_model.ul_kibs.get()?;
                let _ = rates_model.dl_kibs.get()?;
                let (ul, dl) = rates_model.format_live_rates();
                Ok(format!("▲ {ul}  ▼ {dl}"))
            });
            Ok(node()
                .style_patch(StylePatch::layout(
                    LayoutPatch::column(px(4.0))
                        .padding(Edges::top(px(8.0)))
                        .border_width(Edges::top(1.0)),
                ))
                .theme_type(roles::TABLE_ROW)
                .child(ep_label)
                .child(uptime_label)
                .child(rates_label))
        },
    );

    let card = node()
        .theme_type(roles::CARD)
        .style_patch(StylePatch::layout(
            LayoutPatch::column(px(8.0))
                .padding(Edges::all(px(12.0)))
                .border_width(Edges::all(1.0)),
        ))
        .child(top_row)
        .child(live_details);

    node()
        .style_patch(StylePatch::layout(
            LayoutPatch::column(px(0.0)).padding(Edges::all(px(12.0))).fixed(),
        ))
        .child(card)
}
