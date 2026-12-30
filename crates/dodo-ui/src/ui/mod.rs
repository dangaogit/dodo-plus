//! `.oxi` view modules and shared Linear Precision helpers for Dodo Plus.

pub mod advanced_screen;
mod profiles;
pub mod rules_screen;
pub mod settings_screen;
pub mod shell;
pub mod sidebar;
pub mod status_screen;

#[cfg(test)]
mod clipboard_tests;

#[cfg(test)]
mod profile_tests;

use crate::i18n::Locale;
use crate::state::AppModel;
use oxiview::base::{Color, PointerCursor};
use oxiview::input::{Action, FocusPolicy, NodeSemantics, PointerEventKind, SemanticRole};
use oxiview::style::linear::TypeRole;
use oxiview::style::{
    Alignment, ContentAlignment, Edges, FlexDirection, LayoutPatch, LayoutStyle, Length,
    StylePatch,
};
use oxiview::text::{TextStyle, linear_tabular_text_style, linear_text_style};
use oxiview::{
    ReactiveError, Signal, TextOverflow, UiError, View, component, effect, node, signal, text,
};

oxiview_macros::oxi_theme!("theme.toml");

pub fn px(v: f64) -> Length {
    Length::Points(v)
}

/// Fluent builder helpers extending `oxiview::style::LayoutPatch`.
pub trait LayoutExt: Sized {
    fn fixed(self) -> Self;
    fn fill(self) -> Self;
    fn flex_grow(self, grow: f64) -> Self;
    fn flex_basis(self, len: Length) -> Self;
    fn min_height(self, len: Length) -> Self;
    fn min_width(self, len: Length) -> Self;
    fn align_self(self, align: Alignment) -> Self;
}

impl LayoutExt for LayoutPatch {
    fn fixed(mut self) -> Self {
        self.flex_shrink = Some(0.0);
        self
    }

    fn fill(mut self) -> Self {
        let zero = Length::Points(0.0);
        self.flex_grow = Some(1.0);
        self.flex_basis = Some(zero);
        self.min_width = Some(zero);
        self.min_height = Some(zero);
        self
    }

    fn flex_grow(mut self, grow: f64) -> Self {
        self.flex_grow = Some(grow);
        self
    }

    fn flex_basis(mut self, len: Length) -> Self {
        self.flex_basis = Some(len);
        self
    }

    fn min_height(mut self, len: Length) -> Self {
        self.min_height = Some(len);
        self
    }

    fn min_width(mut self, len: Length) -> Self {
        self.min_width = Some(len);
        self
    }

    fn align_self(mut self, align: Alignment) -> Self {
        self.align_self = Some(Some(align));
        self
    }
}

/// Reactive theme-role helpers on `oxiview::View`.
pub trait ViewThemeExt: Sized {
    /// Dynamically toggles between `base` and `(base, active)` theme variants based on a reactive predicate.
    fn bind_variant_when(
        self,
        base: roles::Role,
        active: roles::Role,
        pred: impl Fn() -> Result<bool, ReactiveError> + 'static,
    ) -> Self;

    /// Dynamically swaps the node's theme role across any number of semantic roles.
    fn bind_theme_role(
        self,
        initial: roles::Role,
        compute: impl Fn() -> Result<roles::Role, ReactiveError> + 'static,
    ) -> Self;
}

impl ViewThemeExt for View {
    fn bind_variant_when(
        self,
        base: roles::Role,
        active: roles::Role,
        pred: impl Fn() -> Result<bool, ReactiveError> + 'static,
    ) -> Self {
        self.theme_type(base).on_binding(move |id, sender| {
            effect(move || {
                if pred()? {
                    sender
                        .set_theme_variant(id, base, active)
                        .map_err(|e| ReactiveError::User(e.to_string()))?;
                } else {
                    sender
                        .set_theme_type(id, base)
                        .map_err(|e| ReactiveError::User(e.to_string()))?;
                }
                Ok(())
            })
            .map_err(|e| UiError::Reactive(e.to_string()))?;
            Ok(())
        })
    }

    fn bind_theme_role(
        self,
        initial: roles::Role,
        compute: impl Fn() -> Result<roles::Role, ReactiveError> + 'static,
    ) -> Self {
        self.theme_type(initial).on_binding(move |id, sender| {
            effect(move || {
                let role = compute()?;
                sender
                    .set_theme_type(id, role)
                    .map_err(|e| ReactiveError::User(e.to_string()))?;
                Ok(())
            })
            .map_err(|e| UiError::Reactive(e.to_string()))?;
            Ok(())
        })
    }
}

/// Conditional view builder accepting a reactive boolean predicate closure.
pub fn show(
    pred: impl Fn() -> Result<bool, ReactiveError> + 'static,
    factory: impl Fn() -> Result<View, UiError> + 'static,
) -> View {
    component(move || {
        let initial = pred().unwrap_or(false);
        let cond = signal(initial).map_err(|e| UiError::Reactive(e.to_string()))?;
        effect(move || {
            let next = pred()?;
            let _ = cond.set_if_changed(next)?;
            Ok(())
        })
        .map_err(|e| UiError::Reactive(e.to_string()))?;
        Ok(oxiview::show(cond, factory))
    })
}

/// Rebuilds a locale-dependent control (e.g., `TextField` placeholder, `Select` labels, `Toggle` label)
/// cleanly whenever the active `Locale` switches between `Zh` and `En`.
pub fn localized_control(
    locale: Signal<Locale>,
    build: impl Fn(Locale) -> View + 'static,
) -> View {
    let build = std::rc::Rc::new(build);
    let build_zh = std::rc::Rc::clone(&build);
    let build_en = build;
    node()
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(0.0)).width(Length::Percent(1.0)),
        ))
        .child(
            show(
                move || Ok(locale.get()? == Locale::Zh),
                move || Ok(build_zh(Locale::Zh)),
            )
            .style_patch(StylePatch::layout(LayoutPatch::new().width(Length::Percent(1.0)))),
        )
        .child(
            show(
                move || Ok(locale.get()? == Locale::En),
                move || Ok(build_en(Locale::En)),
            )
            .style_patch(StylePatch::layout(LayoutPatch::new().width(Length::Percent(1.0)))),
        )
}

/// Keyed list builder accepting a reactive `Vec<T>` derivation closure.
pub fn keyed_for<T, K>(
    items_fn: impl Fn() -> Result<Vec<T>, ReactiveError> + 'static,
    key_fn: impl Fn(&T) -> K + 'static,
    render_fn: impl Fn(T) -> Result<View, UiError> + 'static,
) -> View
where
    T: Clone + 'static,
    K: Clone + Eq + std::hash::Hash + 'static,
{
    component(move || {
        let initial = items_fn().unwrap_or_default();
        let list_sig = signal(initial).map_err(|e| UiError::Reactive(e.to_string()))?;
        effect(move || {
            let next = items_fn()?;
            list_sig.set(next)?;
            Ok(())
        })
        .map_err(|e| UiError::Reactive(e.to_string()))?;
        Ok(oxiview::keyed_for(list_sig, key_fn, move |item_sig| {
            let item = item_sig
                .get()
                .map_err(|e| UiError::Reactive(e.to_string()))?;
            render_fn(item)
        }))
    })
}

pub fn row(gap: f64) -> LayoutStyle {
    LayoutStyle {
        flex_direction: FlexDirection::Row,
        column_gap: px(gap),
        ..Default::default()
    }
}

pub fn column(gap: f64) -> LayoutStyle {
    LayoutStyle {
        flex_direction: FlexDirection::Column,
        row_gap: px(gap),
        ..Default::default()
    }
}

pub fn fill_col(gap: f64) -> LayoutPatch {
    LayoutPatch::column(px(gap)).fill()
}

pub fn fill_row(gap: f64) -> LayoutPatch {
    LayoutPatch::row(px(gap)).fill()
}

/// Linear Precision text style; active foreground color is overridden by `theme_type`.
pub fn typeface(role: TypeRole) -> TextStyle {
    let fallback = Color::from_rgba8(236, 238, 244, 255);
    if matches!(role, TypeRole::TabularSm | TypeRole::CodeMd | TypeRole::CodeSm) {
        linear_tabular_text_style(role, fallback)
    } else {
        linear_text_style(role, fallback)
    }
}

/// Single-line ellipsized Linear Precision text style for dense table cells and headers.
pub fn typeface_single_line(role: TypeRole) -> TextStyle {
    let mut s = typeface(role);
    s.overflow = TextOverflow::Ellipsis;
    s.max_lines = Some(1);
    s
}

/// Static themed label.
pub fn label(content: &str, role: TypeRole, theme_role: impl Into<String>) -> View {
    text(content, typeface(role)).theme_type(theme_role)
}

/// Static single-line ellipsized themed label.
pub fn label_ellipsis(content: &str, role: TypeRole, theme_role: impl Into<String>) -> View {
    text(content, typeface_single_line(role)).theme_type(theme_role)
}

/// Reactive bilingual themed label.
pub fn tlabel(
    locale: Signal<Locale>,
    zh: &'static str,
    en: &'static str,
    role: TypeRole,
    theme_role: impl Into<String>,
) -> View {
    text("", typeface(role))
        .theme_type(theme_role)
        .bind_text(move || Ok(locale.get()?.pick(zh, en).to_string()))
}

/// Reactive bilingual single-line ellipsized themed label.
pub fn tlabel_ellipsis(
    locale: Signal<Locale>,
    zh: &'static str,
    en: &'static str,
    role: TypeRole,
    theme_role: impl Into<String>,
) -> View {
    text("", typeface_single_line(role))
        .theme_type(theme_role)
        .bind_text(move || Ok(locale.get()?.pick(zh, en).to_string()))
}

/// Reactive formatted themed label.
pub fn dlabel(
    role: TypeRole,
    theme_role: impl Into<String>,
    f: impl Fn() -> Result<String, ReactiveError> + 'static,
) -> View {
    text("", typeface(role))
        .theme_type(theme_role)
        .bind_text(f)
}

/// Horizontal hairline divider.
pub fn hdivider() -> View {
    node()
        .theme_type(roles::DIVIDER)
        .style_patch(StylePatch::layout(
            LayoutPatch::new().height(px(1.0)).fixed(),
        ))
}

/// Compact clickable surface button (used for chip buttons, destructive actions, tab pills).
pub fn action_chip(
    name: impl Into<String>,
    label_view: View,
    theme_role: impl Into<String>,
    height: f64,
    pad_x: f64,
    mut on_click: impl FnMut() + 'static,
) -> View {
    let acc_name = name.into();
    node()
        .theme_type(theme_role)
        .style_patch(StylePatch {
            layout: LayoutPatch::row(px(6.0))
                .height(px(height))
                .align_items(Alignment::Center)
                .justify_content(ContentAlignment::Center)
                .padding(Edges::horizontal(px(pad_x)))
                .border_width(Edges::all(1.0))
                .fixed(),
            cursor: Some(Some(PointerCursor::Hand)),
            ..Default::default()
        })
        .focusable(FocusPolicy::Tab)
        .semantics(NodeSemantics::new(SemanticRole::Button, &acc_name))
        .on_action(Action::new("dodo.activate", acc_name), move |_, _, _| on_click())
        .activate_with("dodo.activate")
        .child(label_view)
}

/// Unified Linear Precision solid-indigo primary action button with reactive label.
pub fn primary_action(
    name: impl Into<String>,
    label_view: View,
    height: f64,
    pad_x: f64,
    on_click: impl FnMut() + 'static,
) -> View {
    action_chip(name, label_view, roles::ACCENT_BTN, height, pad_x, on_click)
}

/// Unified Linear Precision elevated secondary button with reactive label.
pub fn secondary_action(
    name: impl Into<String>,
    label_view: View,
    height: f64,
    pad_x: f64,
    on_click: impl FnMut() + 'static,
) -> View {
    action_chip(name, label_view, roles::CHIP_BTN, height, pad_x, on_click)
}

/// Layout patch for standard elevated cards (`roles::CARD` / `roles::DANGER_CARD`)
/// that preserves theme background, border color, and 8px corner radii.
pub fn card_patch(gap: f64, padding: f64) -> StylePatch {
    StylePatch::layout(
        LayoutPatch::column(px(gap))
            .padding(Edges::all(px(padding)))
            .border_width(Edges::all(1.0)),
    )
}

/// Helper to create a compact segmented option button inside a `seg-track` container.
pub fn seg_option<T: Clone + PartialEq + 'static>(
    sig: Signal<T>,
    value: T,
    title: impl Into<String>,
    label_view: View,
    mut on_select: impl FnMut() + 'static,
) -> View {
    let title = title.into();
    let check_val = value.clone();
    node()
        .bind_variant_when(roles::SEG_ITEM, roles::SEG_ITEM_ACTIVE, move || {
            Ok(sig.get()? == check_val)
        })
        .style_patch(StylePatch {
            layout: LayoutPatch::row(px(4.0))
                .height(px(26.0))
                .align_items(Alignment::Center)
                .justify_content(ContentAlignment::Center)
                .padding(Edges::horizontal(px(10.0)))
                .border_width(Edges::all(1.0))
                .fixed(),
            cursor: Some(Some(PointerCursor::Hand)),
            ..Default::default()
        })
        .focusable(FocusPolicy::Tab)
        .semantics(NodeSemantics::new(SemanticRole::Radio, title))
        .on_pointer(move |evt, _, _| {
            if evt.kind == PointerEventKind::Up {
                on_select();
            }
        })
        .child(label_view)
}

/// Equal-width segmented option button for full-width `seg_track_full` containers.
pub fn seg_option_fill<T: Clone + PartialEq + 'static>(
    sig: Signal<T>,
    value: T,
    title: impl Into<String>,
    label_view: View,
    mut on_select: impl FnMut() + 'static,
) -> View {
    let title = title.into();
    let check_val = value.clone();
    node()
        .bind_variant_when(roles::SEG_ITEM, roles::SEG_ITEM_ACTIVE, move || {
            Ok(sig.get()? == check_val)
        })
        .style_patch(StylePatch {
            layout: LayoutPatch::row(px(4.0))
                .height(px(26.0))
                .align_items(Alignment::Center)
                .justify_content(ContentAlignment::Center)
                .padding(Edges::horizontal(px(8.0)))
                .border_width(Edges::all(1.0))
                .flex_grow(1.0)
                .flex_basis(px(0.0)),
            cursor: Some(Some(PointerCursor::Hand)),
            ..Default::default()
        })
        .focusable(FocusPolicy::Tab)
        .semantics(NodeSemantics::new(SemanticRole::Radio, title))
        .on_pointer(move |evt, _, _| {
            if evt.kind == PointerEventKind::Up {
                on_select();
            }
        })
        .child(label_view)
}

/// Helper container for a compact recessed Segmented track.
pub fn seg_track(children: impl IntoIterator<Item = View>) -> View {
    node()
        .theme_type(roles::SEG_TRACK)
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(2.0))
                .height(px(32.0))
                .align_items(Alignment::Center)
                .padding(Edges::all(px(2.0)))
                .border_width(Edges::all(1.0))
                .fixed(),
        ))
        .children(children)
}

/// Full-width recessed Segmented track whose `seg_option_fill` items split space evenly.
pub fn seg_track_full(children: impl IntoIterator<Item = View>) -> View {
    node()
        .theme_type(roles::SEG_TRACK)
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(2.0))
                .width(Length::Percent(1.0))
                .height(px(32.0))
                .align_items(Alignment::Center)
                .padding(Edges::all(px(2.0)))
                .border_width(Edges::all(1.0))
                .fixed(),
        ))
        .children(children)
}

/// Shared props bundle passed to `.oxi` screens.
#[derive(Clone)]
pub struct ScreenProps {
    pub model: AppModel,
}

impl ScreenProps {
    pub fn new(model: AppModel) -> Self {
        Self { model }
    }
}

/// Wrap entire panes instead of shrinking dense tables beyond their column budget.
pub(crate) fn wrapping_row(gap: f64) -> LayoutPatch {
    LayoutPatch {
        flex_wrap: Some(oxiview::style::FlexWrap::Wrap),
        row_gap: Some(px(gap)),
        ..LayoutPatch::row(px(gap))
            .width(Length::Percent(1.0))
            .align_items(Alignment::Start)
    }
}

pub(crate) fn filter_track<T: Copy + PartialEq + 'static>(
    selected: Signal<T>,
    options: [(T, &'static str, View); 3],
) -> View {
    seg_track(options.map(|(value, title, caption)| {
        seg_option(selected, value, title, caption, move || {
            let _ = selected.set_if_changed(value);
        })
        .style_patch(StylePatch::layout(
            LayoutPatch::new()
                .height(px(24.0))
                .padding(Edges::horizontal(px(6.0))),
        ))
    }))
    .style_patch(StylePatch::layout(LayoutPatch::new().height(px(30.0))))
}

/// Draw the cloud instead of relying on a platform font having a ☁ glyph.
pub(crate) fn cloud_label(dark: Signal<bool>, caption: View) -> View {
    use oxiview::base::{CornerRadii, Rect};
    use oxiview::style::linear::LinearPalette;
    use oxiview::window::{Brush, Primitive};
    let icon = node()
        .style_patch(StylePatch::layout(
            LayoutPatch::new().size(px(13.0), px(12.0)).fixed(),
        ))
        .bind_content(move || {
            let color = LinearPalette::for_dark(dark.get()?).text_primary;
            Ok([
                (0., 5., 13., 10., 2.5),
                (3., 2., 10., 9., 3.5),
                (8., 4., 12., 8., 2.),
            ]
            .into_iter()
            .map(|(x, y, r, b, radius)| {
                Primitive::Fill(
                    Rect::new(x, y, r, b),
                    CornerRadii::uniform(radius),
                    Brush::Solid(color),
                )
            })
            .collect())
        });
    node()
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(3.0)).align_items(Alignment::Center),
        ))
        .child(icon)
        .child(caption)
}

pub(crate) fn source_badge(model: &AppModel, source: crate::rules::RuleSource) -> View {
    use crate::rules::RuleSource;
    let loc = model.locale;
    let (bg, caption) = match source {
        RuleSource::Cloud => (
            roles::ACCENT_BADGE,
            cloud_label(
                model.dark,
                tlabel(loc, "云端", "Cloud", TypeRole::CaptionXs, roles::INK),
            ),
        ),
        RuleSource::Custom => (
            roles::NEUTRAL_BADGE,
            tlabel(loc, "自定义", "Custom", TypeRole::CaptionXs, roles::SECONDARY),
        ),
        RuleSource::Default => return tlabel(loc, "默认", "Default", TypeRole::CaptionXs, roles::MUTED),
    };
    node()
        .theme_type(bg)
        .style_patch(StylePatch::layout(
            LayoutPatch::row(px(0.0))
                .height(px(20.0))
                .align_items(Alignment::Center)
                .padding(Edges::horizontal(px(5.0)))
                .border_width(Edges::all(1.0)),
        ))
        .child(caption)
}

/// Fixed-height rows in a native scrolling viewport. Keep the header outside
/// the viewport and reserve the scrollbar gutter (12 pt + 4 pt gap) there.
pub(crate) fn virtual_rows<T: Clone + 'static>(
    name: &'static str,
    max_rows: usize,
    items: impl Fn() -> Result<Vec<T>, ReactiveError> + 'static,
    render: impl Fn(T) -> View + 'static,
) -> View {
    use oxiview::{ScrollArea, VirtualList, base::Size};
    use std::{cell::RefCell, rc::Rc};
    const ROW: f64 = 32.0;
    component(move || {
        let data = signal(Rc::new(Vec::<T>::new())).map_err(|e| UiError::Reactive(e.to_string()))?;
        effect(move || data.set(Rc::new(items()?))).map_err(|e| UiError::Reactive(e.to_string()))?;
        let viewport = node().on_setup(move |tree, id| {
            tree.set_scroll_content_extent(id, Size::default())?;
            let scroll = tree.scroll_signal(id)?;
            let sender = tree.scoped_command_sender(id)?;
            let list = VirtualList::new(ROW, 2).map_err(|e| UiError::View(e.to_string()))?;
            let cache = Rc::new(RefCell::new((list, Rc::new(Vec::new()))));
            let pending = Rc::new(std::cell::Cell::new(None));
            let render = Rc::new(render);
            effect(move || {
                let rows = data.get()?;
                scroll.get()?;
                let cache = cache.clone();
                let pending = pending.clone();
                let render = render.clone();
                sender
                    .update(id, move |tree| {
                        // Mounting rows can synchronously dispatch a scrollbar update.
                        // Drain the newest snapshot after the current reconciliation.
                        pending.set(Some(rows));
                        let Ok(mut cache) = cache.try_borrow_mut() else {
                            return Ok(());
                        };
                        let (list, last) = &mut *cache;
                        let err = |e: oxiview::widgets::CollectionError| UiError::View(e.to_string());
                        while let Some(rows) = pending.take() {
                            if !Rc::ptr_eq(last, &rows) {
                                list.clear(tree).map_err(err)?;
                                list.set_rows(0..rows.len() as u64).map_err(err)?;
                                tree.set_scroll_content_extent(id, Size::new(0.0, list.total_height()))?;
                                *last = rows.clone();
                            }
                            let state = tree.scroll_state(id)?;
                            list.reconcile(tree, id, state.offset.y(), state.viewport, |row| {
                                render(rows[row.index].clone())
                            })
                            .map_err(err)?;
                        }
                        Ok(())
                    })
                    .map_err(|e| ReactiveError::User(e.to_string()))
            })
            .map_err(|e| UiError::Reactive(e.to_string()))?;
            Ok(())
        });
        let area = ScrollArea::default().virtual_vertical(name, viewport)?;
        Ok(node()
            .bind_style(move || {
                let mut style = oxiview::style::Style::default();
                style.layout.height = px(ROW * data.get()?.len().clamp(1, max_rows) as f64);
                style.layout.flex_shrink = 0.0;
                Ok(style)
            })
            .child(area))
    })
}

#[cfg(test)]
mod table_tests {
    use super::*;
    use oxiview::{
        NodeId, UiTree,
        base::{Point, Size},
    };
    use std::{cell::RefCell, rc::Rc};

    #[test]
    fn virtual_rows_reach_last_record_and_reconcile_after_filtering() {
        fn viewport(tree: &UiTree, id: NodeId) -> Option<NodeId> {
            if tree.scroll_state(id).is_ok() {
                return Some(id);
            }
            tree.children(id)
                .unwrap()
                .iter()
                .find_map(|&child| viewport(tree, child))
        }
        let mut tree = UiTree::new().unwrap();
        let count = signal(100).unwrap();
        let built = Rc::new(RefCell::new(Vec::new()));
        let rows = built.clone();
        let table = virtual_rows(
            "Records",
            6,
            move || Ok((0..count.get()?).collect()),
            move |n| {
                rows.borrow_mut().push(n);
                node()
            },
        );
        tree.mount(tree.root(), table).unwrap();
        let flush = |tree: &mut UiTree| {
            for _ in 0..2 {
                tree.flush_updates(Size::new(480., 192.), |_, _, _| {}).unwrap();
            }
        };
        flush(&mut tree);
        assert!(!built.borrow().contains(&99));
        let id = viewport(&tree, tree.root()).unwrap();
        tree.set_scroll_offset(id, Point::new(0., 3200.)).unwrap();
        flush(&mut tree);
        assert!(built.borrow().contains(&99));
        built.borrow_mut().clear();
        count.set(1).unwrap();
        flush(&mut tree);
        assert_eq!(tree.scroll_offset(id).unwrap().y(), 0.);
        assert_eq!(*built.borrow(), [0]);
    }
}
