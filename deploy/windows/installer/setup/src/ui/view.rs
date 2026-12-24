//! Shared compact template adapted from `oxiview-setup` for Dodo Plus.

use super::{
    Choices, Page, Product, artwork,
    chrome::{self, Shortcut},
};
use oxiview::{
    Button, Icon, IconName, IconTone, NodeId, Progress, ScrollAxes, Signal, Toggle, ToggleKind,
    UiTree, View,
    desktop::{ClipboardRequest, PlatformCommand},
    node, show, signal,
    style::{
        Alignment, Edges, FlexWrap, LayoutPatch,
        Length::{Percent, Points},
        StylePatch,
        linear::{LinearPalette, TypeRole},
    },
    text,
    text::{TextStyle, linear_text_style},
    window::Error,
};
use std::{cell::Cell, rc::Rc};

#[derive(Clone, Copy)]
pub(super) enum Action {
    Options,
    License,
    Next,
    Dismiss,
}

struct Screen {
    mark: View,
    identity: View,
    illustration: View,
    heading: View,
    body: View,
    actions: View,
}

pub(super) struct Ui {
    pub(super) product: Product,
    pub(super) action: Rc<Cell<Option<Action>>>,
    pub(super) accepted: Signal<bool>,
    menu: Signal<bool>,
    desktop: Signal<bool>,
    status: Signal<String>,
    fraction: Signal<f64>,
    determinate: Signal<bool>,
    unknown: Signal<bool>,
    cancellable: Signal<bool>,
    stopping: Cell<bool>,
    pub(super) primary: Button,
    pub(super) secondary: Button,
    pub(super) options: Button,
    pub(super) desktop_choice: Toggle,
    pub(super) menu_choice: Toggle,
    pub(super) path_label: Rc<Cell<Option<NodeId>>>,
    pub(super) license: Toggle,
    pub(super) terms: Button,
}

impl Ui {
    pub(super) fn new(product: Product, preview: bool) -> Result<Self, Error> {
        Ok(Self {
            menu: signal(product.start_menu)?,
            desktop: signal(product.desktop_shortcut && !preview)?,
            accepted: signal(product.license.is_none() || product.repair)?,
            product,
            action: Rc::default(),
            status: signal(String::new())?,
            fraction: signal(0.)?,
            determinate: signal(false)?,
            unknown: signal(true)?,
            cancellable: signal(true)?,
            stopping: Cell::new(false),
            primary: Button::default(),
            secondary: Button::default(),
            options: Button::default(),
            desktop_choice: Toggle::default(),
            menu_choice: Toggle::default(),
            path_label: Rc::default(),
            license: Toggle::default(),
            terms: Button::default(),
        })
    }

    pub(super) fn display(&self, tree: &mut UiTree, page: &Page) -> Result<(), Error> {
        let p = &self.product;
        if matches!(page, Page::PreviewProgress { .. }) {
            self.prepare()?;
            self.report("staging", Some(0.68), true)?;
        }
        if matches!(page, Page::PreviewRollback) {
            self.prepare()?;
            self.report("recovering", None, false)?;
        }
        self.path_label.set(None);
        let accent = chrome::brand(p);
        let mounted = screen(Screen {
            mark: artwork::mark(accent)?,
            identity: identity(p),
            illustration: chrome::banner(accent)?,
            heading: ink(self.heading(page), TypeRole::HeadlineLg),
            body: self.body(page)?,
            actions: self.actions(page)?,
        });
        tree.clear(tree.root())?;
        tree.mount(tree.root(), mounted)?;
        Ok(())
    }

    pub(super) fn choices(&self) -> Result<Choices, Error> {
        Ok(Choices {
            start_menu: self.product.start_menu && self.menu.get()?,
            desktop_shortcut: self.product.desktop_shortcut && self.desktop.get()?,
        })
    }

    pub(super) fn prepare(&self) -> Result<(), Error> {
        self.stopping.set(false);
        self.report("validating", None, true)
    }

    pub(super) fn stopping(&self) -> Result<(), Error> {
        self.stopping.set(true);
        self.report("cancel", None, false)
    }

    pub(super) fn report(
        &self,
        stage: &str,
        fraction: Option<f64>,
        cancellable: bool,
    ) -> Result<(), Error> {
        let p = &self.product;
        let message = match stage {
            _ if self.stopping.get() && cancellable || stage == "cancel" => {
                p.tr("Cancelling safely…", "正在安全取消…")
            }
            "validating" => p.tr("Checking package contents…", "正在检查安装包内容…"),
            "staging" => p.tr("Preparing application files…", "正在准备应用文件…"),
            "verifying" => p.tr("Verifying files…", "正在验证文件…"),
            "committing" => p.tr("Activating this version…", "正在启用当前版本…"),
            "service" => p.tr(
                "Starting Dodo Plus Tunnel Service…",
                "正在启动 Dodo Plus 隧道服务…",
            ),
            "recovering" => p.tr("Restoring the previous state…", "正在恢复之前的状态…"),
            "cleaning" => p.tr("Cleaning up…", "正在清理…"),
            _ => p.tr("Working…", "正在处理…"),
        };
        self.cancellable
            .set_if_changed(cancellable && !self.stopping.get())?;
        self.determinate.set_if_changed(fraction.is_some())?;
        self.unknown.set_if_changed(fraction.is_none())?;
        if let Some(n) = fraction {
            self.fraction.set_if_changed(n)?;
        }
        self.status.set_if_changed(message.to_owned())?;
        Ok(())
    }

    fn heading(&self, page: &Page) -> &'static str {
        let p = &self.product;
        match page {
            Page::Welcome if p.repair => p.tr("Ready to repair", "准备修复"),
            Page::Welcome => p.tr("Ready to install", "准备安装"),
            Page::PreviewRollback => p.tr("Restoring your app", "正在恢复应用"),
            Page::Options => p.tr("Choose shortcuts", "选择快捷方式"),
            Page::License => p.tr("License agreement", "许可协议"),
            Page::Running { .. } | Page::PreviewProgress { .. } if p.repair => {
                p.tr("Repairing your app", "正在修复应用")
            }
            Page::Running { .. } | Page::PreviewProgress { .. } => {
                p.tr("Installing your app", "正在安装应用")
            }
            Page::Installed(_) if p.repair => p.tr("Repair complete", "修复完成"),
            Page::Installed(_) => p.tr("Your app is ready", "应用已就绪"),
            Page::Cancelled => p.tr("Setup cancelled", "安装已取消"),
            Page::Failed(_) => p.tr("Setup could not finish", "安装未能完成"),
            Page::LaunchFailed(_) => {
                p.tr("Installed, but unable to launch", "安装完成，应用未能启动")
            }
        }
    }

    fn body(&self, page: &Page) -> Result<View, Error> {
        let p = &self.product;
        Ok(match page {
            Page::Welcome => self.welcome()?,
            Page::Options => self.options()?,
            Page::License => node()
                .auto_scroll(ScrollAxes::VERTICAL)
                .theme_type("setup-location")
                .style_patch(StylePatch::layout(
                    LayoutPatch::column(Points(0.))
                        .height(Points(196.))
                        .padding(Edges::all(Points(16.)))
                        .border_width(Edges::all(1.)),
                ))
                .child(
                    ink(p.license.as_deref().unwrap_or_default(), TypeRole::BodyMd)
                        .selectable(true)
                        .style_patch(StylePatch::layout(LayoutPatch::fixed())),
                ),
            Page::Running { .. } | Page::PreviewProgress { .. } | Page::PreviewRollback => {
                self.progress()
            }
            Page::Installed(_) => column(16.).children([
                row(8.).children([
                    chrome::success()?,
                    label(
                        if p.machine {
                            p.tr(
                                "Installed for all Windows accounts and registered DodoPlusService.",
                                "已为所有 Windows 用户安装并启动后台隧道服务。",
                            )
                        } else {
                            p.tr(
                                "Installed for your Windows account.",
                                "已为当前 Windows 用户安装。",
                            )
                        },
                        TypeRole::BodyMd,
                        "setup-detail",
                    ),
                ]),
                self.location(),
            ]),
            Page::Cancelled => detail(p.tr(
                "You can run setup again whenever you're ready.",
                "准备好后可再次运行安装程序。",
            )),
            Page::Failed(error) | Page::LaunchFailed(error) => notice(error, true),
        })
    }

    fn welcome(&self) -> Result<View, Error> {
        let p = &self.product;
        let mut body = column(16.).children([
            detail(if p.machine {
                p.tr(
                    "Install for all Windows accounts and configure Dodo Plus Tunnel Service. Administrator approval is required.",
                    "将为所有 Windows 用户安装应用并配置后台隧道服务，需要管理员授权。",
                )
            } else {
                p.tr(
                    "Only your Windows account will use this installation.",
                    "仅为当前 Windows 用户安装。",
                )
            }),
            self.location(),
        ]);
        if p.trusted {
            body = body.child(row(8.).children([
                chrome::shield()?,
                label(
                    p.tr("Manifest signature verified", "安装清单签名已验证"),
                    TypeRole::LabelSm,
                    "setup-detail",
                ),
            ]));
        } else {
            body = body.child(notice(
                p.tr(
                    "Unsigned development build. Install only if you trust its source.",
                    "未签名的开发版本。请确认来源可信后再安装。",
                ),
                false,
            ));
        }
        if p.license.is_some() && !p.repair {
            let accept = self.license.bound_view(
                p.tr("I accept the license agreement", "我同意许可协议"),
                TextStyle::default(),
                ToggleKind::Checkbox,
                self.accepted,
            );
            let read = self.terms.view(
                p.tr("View terms", "查看协议"),
                TextStyle::default(),
                self.dispatch(Action::License),
            );
            body = body.child(row(8.).children([accept, read]));
        }
        Ok(body)
    }

    fn options(&self) -> Result<View, Error> {
        let p = &self.product;
        let mut rows = column(12.);
        if p.start_menu {
            rows = rows.child(Shortcut::Menu.row(p, &self.menu_choice, self.menu)?);
        }
        if p.desktop_shortcut {
            rows = rows.child(Shortcut::Desktop.row(p, &self.desktop_choice, self.desktop)?);
        }
        Ok(column(16.).children([
            detail(p.tr("Choose where to add shortcuts.", "选择创建快捷方式的位置。")),
            rows,
        ]))
    }

    fn progress(&self) -> View {
        let p = &self.product;
        let fraction = self.fraction;
        let status = self.status;
        let line = row(8.).children([
            ink("", TypeRole::BodyMd)
                .style_patch(StylePatch::layout(LayoutPatch::fill()))
                .bind_text(move || status.get()),
            show(self.determinate, move || {
                Ok(label("", TypeRole::TabularSm, "setup-ink")
                    .bind_text(move || Ok(format!("{:.0}%", (fraction.get()? * 100.).floor()))))
            }),
        ]);
        column(12.)
            .style_patch(StylePatch::layout(LayoutPatch {
                margin: Some(Edges::top(Points(16.))),
                ..Default::default()
            }))
            .children([
                line,
                show(self.determinate, move || {
                    Ok(Progress::determinate(fraction).height(5.).view())
                }),
                show(self.unknown, || {
                    Ok(Progress::indeterminate().height(5.).view())
                }),
                detail(p.tr(
                    "Leave this window open until setup finishes.",
                    "请保持此窗口打开，直到安装完成。",
                )),
            ])
    }

    fn dispatch(&self, action: Action) -> impl FnMut() + 'static {
        let queue = self.action.clone();
        move || queue.set(Some(action))
    }

    fn actions(&self, page: &Page) -> Result<View, Error> {
        let p = &self.product;
        let mut actions = row(10.);
        if matches!(page, Page::Welcome) && p.options() {
            actions = actions.child(chrome::options(self.options.view(
                p.tr("Options", "安装选项"),
                TextStyle::default(),
                self.dispatch(Action::Options),
            ))?);
        }
        actions = actions.child(node().style_patch(StylePatch::layout(LayoutPatch::fill())));
        let (dismiss, next) = match page {
            Page::Welcome => (
                p.tr("Cancel", "取消"),
                Some(if p.repair {
                    p.tr("Repair", "修复")
                } else {
                    p.tr("Install", "安装")
                }),
            ),
            Page::Options | Page::License => (p.tr("Back", "返回"), None),
            Page::Running { .. } | Page::PreviewProgress { .. } => (p.tr("Cancel", "取消"), None),
            Page::PreviewRollback => (
                p.tr("Close", "关闭"),
                Some(p.tr("Finish preview", "完成预览")),
            ),
            Page::Installed(_) => (p.tr("Done", "完成"), Some(p.tr("Launch", "启动应用"))),
            Page::Cancelled | Page::Failed(_) => {
                (p.tr("Close", "关闭"), Some(p.tr("Try again", "重试")))
            }
            Page::LaunchFailed(_) => (p.tr("Close", "关闭"), None),
        };
        let secondary = self.secondary.view(
            dismiss,
            TextStyle::default(),
            self.dispatch(Action::Dismiss),
        );
        let secondary = chrome::button(secondary, chrome::ButtonRole::Secondary);
        actions = actions.child(if matches!(page, Page::Running { .. }) {
            self.secondary.bind_enabled(secondary, self.cancellable)
        } else {
            secondary
        });
        if let Some(name) = next {
            let primary =
                self.primary
                    .primary_view(name, TextStyle::default(), self.dispatch(Action::Next));
            let role = if matches!(page, Page::Installed(_)) {
                chrome::ButtonRole::Launch
            } else {
                chrome::ButtonRole::Primary
            };
            let primary = chrome::button(primary, role);
            actions = actions.child(if matches!(page, Page::Welcome) {
                self.primary.bind_enabled(primary, self.accepted)
            } else {
                primary
            });
        }
        Ok(actions)
    }
}

fn label(value: &str, role: TypeRole, theme: &str) -> View {
    text(
        value,
        linear_text_style(role, LinearPalette::light().text_primary),
    )
    .theme_type(theme)
}

fn ink(value: &str, role: TypeRole) -> View {
    label(value, role, "setup-ink")
}

fn detail(value: &str) -> View {
    label(value, TypeRole::BodyMd, "setup-detail")
}

fn shell() -> StylePatch {
    StylePatch::layout(LayoutPatch::column(Points(0.)).size(Percent(1.), Percent(1.)))
}

fn content() -> StylePatch {
    StylePatch::layout(LayoutPatch {
        flex_grow: Some(1.),
        min_height: Some(Points(0.)),
        flex_shrink: Some(1.),
        ..LayoutPatch::column(Points(4.)).padding(Edges::all(Points(24.)))
    })
}

fn header() -> StylePatch {
    StylePatch::layout(LayoutPatch {
        flex_shrink: Some(0.),
        ..LayoutPatch::row(Points(14.))
            .height(Points(106.))
            .align_items(Alignment::Center)
            .padding(Edges::left(Points(24.)))
            .border_width(Edges::bottom(1.))
    })
}

fn footer() -> StylePatch {
    StylePatch::layout(LayoutPatch {
        flex_shrink: Some(0.),
        ..LayoutPatch::column(Points(0.))
            .padding(Edges::axes(Points(24.), Points(16.)))
            .border_width(Edges::top(1.))
    })
}

fn column(gap: f64) -> View {
    node().style_patch(StylePatch::layout(LayoutPatch {
        flex_shrink: Some(0.),
        ..LayoutPatch::column(Points(gap))
    }))
}

fn row(gap: f64) -> View {
    node().style_patch(StylePatch::layout(LayoutPatch {
        flex_wrap: Some(FlexWrap::Wrap),
        row_gap: Some(Points(8.)),
        ..LayoutPatch::row(Points(gap)).align_items(Alignment::Center)
    }))
}

fn identity(p: &Product) -> View {
    let version = format!("{} · v{}", p.publisher, p.version);
    node()
        .style_patch(StylePatch::layout(LayoutPatch {
            flex_grow: Some(1.),
            min_width: Some(Points(0.)),
            ..LayoutPatch::column(Points(0.))
        }))
        .children([
            ink(&p.name, TypeRole::HeadlineMd).ellipsis(),
            label(&version, TypeRole::BodySm, "setup-detail").ellipsis(),
        ])
}

const BREAK: char = '\u{200B}';

fn display_path(path: &str) -> String {
    if path.contains(BREAK) {
        return path.to_owned();
    }
    let split = path.rmatch_indices('\\').nth(1).map(|(index, _)| index);
    let mut display = String::with_capacity(path.len() + 32);
    for (index, ch) in path.char_indices() {
        display.push(ch);
        if ch == '\\' {
            display.push(if Some(index) == split { '\n' } else { BREAK });
        }
    }
    display
}

impl Ui {
    fn location(&self) -> View {
        let p = &self.product;
        let bytes = format!("{:.1} MiB", p.bytes as f64 / 1_048_576.);
        let heading = row(8.).children([
            Icon::new(IconName::Folder).size(14.).view(),
            ink(p.tr("Installation folder", "安装目录"), TypeRole::LabelLg)
                .style_patch(StylePatch::layout(LayoutPatch::fill())),
            label(&bytes, TypeRole::TabularSm, "setup-detail"),
        ]);
        let path = display_path(&p.destination);
        let path_label = self.path_label.clone();
        let mut typography =
            linear_text_style(TypeRole::CodeSm, LinearPalette::light().text_secondary);
        #[cfg(target_os = "macos")]
        {
            typography.family = Some(r#""JetBrains Mono", "SF Mono", Menlo, monospace"#.into());
        }
        typography.line_height = 1.5;
        typography.weight = 400;
        column(8.)
            .theme_type("setup-location")
            .style_patch(StylePatch::layout(
                LayoutPatch::new()
                    .padding(Edges::axes(Points(15.), Points(14.)))
                    .border_width(Edges::all(1.)),
            ))
            .children([
                heading,
                text(&path, typography)
                    .theme_type("setup-detail")
                    .line_clamp(8)
                    .selectable(true)
                    .on_mount(move |id| path_label.set(Some(id))),
            ])
    }

    pub(super) fn copy_path(&self, tree: &mut UiTree, commands: &mut Vec<PlatformCommand>) {
        if self.path_label.get().is_none()
            || self.path_label.get() != tree.focused_node()
            || self.product.destination.contains(BREAK)
        {
            return;
        }
        let start = commands.len();
        tree.drain_text_clipboard_commands(commands);
        for command in &mut commands[start..] {
            if let PlatformCommand::Clipboard(ClipboardRequest::Write { text, .. }) = command {
                text.retain(|ch| !matches!(ch, BREAK | '\n' | '\r'));
            }
        }
    }
}

fn notice(message: &str, error: bool) -> View {
    let (face, tone, icon) = if error {
        ("setup-alert-box", "setup-ink", IconTone::Error)
    } else {
        ("setup-warning", "setup-warning-text", IconTone::Warning)
    };
    node()
        .theme_type(face)
        .style_patch(StylePatch::layout(
            LayoutPatch::row(Points(8.))
                .padding(Edges::all(Points(12.)))
                .border_width(Edges::all(1.))
                .align_items(Alignment::Start),
        ))
        .children([
            Icon::new(IconName::AlertTriangle).tone(icon).view(),
            label(message, TypeRole::BodySm, tone)
                .style_patch(StylePatch::layout(LayoutPatch::fill()))
                .selectable(true),
        ])
}

oxiview::oxi_module!("src/ui/view.oxi");
