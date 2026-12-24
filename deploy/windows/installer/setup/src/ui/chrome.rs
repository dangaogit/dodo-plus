//! Shared header and footer geometry, plus the native icons used by setup.

use super::{Product, artwork};
use oxiview::{
    Color, Icon, IconName, IconTone, Signal, Toggle, ToggleKind, View, node,
    style::{
        ContentAlignment, Edges, FlexDirection, LayoutPatch, Length,
        Length::{Percent, Points},
        Overflow, Position, StylePatch,
        linear::LinearPalette,
    },
    text::TextStyle,
    window::Error,
};

pub(super) fn brand(product: &Product) -> Color {
    let rgb = product
        .accent
        .as_deref()
        .and_then(|s| s.strip_prefix('#'))
        .and_then(|s| u32::from_str_radix(s, 16).ok())
        .unwrap_or(0x5E6AD2);
    let [_, r, g, b] = rgb.to_be_bytes();
    Color::from_rgba8(r, g, b, 255)
}

pub(super) fn banner(accent: Color) -> Result<View, Error> {
    Ok(node()
        .style_patch(StylePatch {
            hit_test: Some(false),
            overflow: Some(Overflow::Clip),
            layout: LayoutPatch {
                max_width: Some(Percent(0.44)),
                min_width: Some(Points(0.)),
                justify_content: Some(ContentAlignment::End),
                ..LayoutPatch::row(Points(0.))
            },
            ..Default::default()
        })
        .child(artwork::illustration(accent)?))
}

pub(super) fn shield() -> Result<View, Error> {
    Ok(Icon::from_svg_path(
        16.,
        concat!(
            "M8 1.5 13.5 3.5 V7 Q13.5 11.5 8 14.5 Q2.5 11.5 2.5 7 V3.5 Z ",
            "M5.4 7.6 7.2 9.4 10.8 5.8"
        ),
    )?
    .color(Color::from_rgba8(94, 106, 210, 255))
    .size(14.)
    .view())
}

pub(super) fn success() -> Result<View, Error> {
    Ok(Icon::from_svg_path(
        16.,
        concat!(
            "M14.5 8a6.5 6.5 0 1 1-13 0a6.5 6.5 0 1 1 13 0z ",
            "M4.8 8l2.2 2.2 4.2-4.4"
        ),
    )?
    .color(LinearPalette::light().diff_add_accent)
    .size(14.)
    .view())
}

pub(super) enum Shortcut {
    Menu,
    Desktop,
}

impl Shortcut {
    fn icon(&self) -> Result<View, Error> {
        let path = match self {
            Self::Menu => "M2 2h4.5v4.5H2z M9.5 2H14v4.5H9.5z M2 9.5h4.5V14H2z M9.5 9.5H14V14H9.5z",
            Self::Desktop => {
                "M3 2h10q1.5 0 1.5 1.5v6q0 1.5-1.5 1.5H3q-1.5 0-1.5-1.5v-6Q1.5 2 3 2Z M8 11v3 M5 14h6"
            }
        };
        Ok(Icon::from_svg_path(16., path)?.size(16.).view())
    }

    pub(super) fn row(
        &self,
        product: &Product,
        toggle: &Toggle,
        selected: Signal<bool>,
    ) -> Result<View, Error> {
        let label = match self {
            Self::Menu => product.tr("Start menu", "开始菜单"),
            Self::Desktop => product.tr("Desktop", "桌面"),
        };
        let icon = self.icon()?.style_patch(StylePatch::layout(LayoutPatch {
            position: Some(Position::Absolute),
            inset: Some(Edges {
                left: Points(15.),
                top: Points(13.),
                ..Edges::all(Length::Auto)
            }),
            ..Default::default()
        }));
        Ok(toggle
            .bound_view(label, TextStyle::default(), ToggleKind::Checkbox, selected)
            .theme_type("setup-choice")
            .style_patch(StylePatch::layout(LayoutPatch {
                flex_direction: Some(FlexDirection::RowReverse),
                justify_content: Some(ContentAlignment::SpaceBetween),
                height: Some(Points(44.)),
                width: Some(Percent(1.)),
                border_width: Some(Edges::all(1.)),
                padding: Some(Edges {
                    left: Points(40.),
                    right: Points(15.),
                    ..Edges::all(Points(0.))
                }),
                ..Default::default()
            }))
            .child(icon))
    }
}

pub(super) fn options(view: View) -> Result<View, Error> {
    let settings = Icon::from_svg_path(
        16.,
        concat!(
            "M10.75 8a2.75 2.75 0 1 1-5.5 0a2.75 2.75 0 1 1 5.5 0z ",
            "M8 1.4v1.4 M8 13.2v1.4 M1.4 8h1.4 M13.2 8h1.4 ",
            "M3.35 3.35l1 1 M11.65 11.65l1 1 M3.35 12.65l1-1 M11.65 4.35l1-1"
        ),
    )?;
    Ok(view
        .theme_type("setup-options")
        .style_patch(StylePatch::layout(LayoutPatch {
            height: Some(Points(34.)),
            flex_direction: Some(FlexDirection::RowReverse),
            column_gap: Some(Points(8.)),
            padding: Some(Edges::axes(Points(8.), Points(0.))),
            margin: Some(Edges::left(Points(-8.))),
            border_width: Some(Edges::all(0.)),
            ..Default::default()
        }))
        .child(settings.size(14.).view()))
}

pub(super) enum ButtonRole {
    Secondary,
    Primary,
    Launch,
}

pub(super) fn button(view: View, role: ButtonRole) -> View {
    let face = view.style_patch(StylePatch::layout(LayoutPatch {
        min_width: Some(Points(if matches!(role, ButtonRole::Secondary) {
            76.
        } else {
            96.
        })),
        height: Some(Points(34.)),
        column_gap: Some(Points(8.)),
        ..LayoutPatch::fixed()
    }));
    if matches!(role, ButtonRole::Launch) {
        face.child(
            Icon::new(IconName::ArrowRight)
                .tone(IconTone::OnAccent)
                .size(14.)
                .view(),
        )
    } else {
        face
    }
}
