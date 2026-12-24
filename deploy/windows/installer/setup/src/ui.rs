//! Native `oxiview` CPU-rendered installer host for Dodo Plus.

mod artwork;
mod chrome;
mod replay;
mod view;
mod worker;

pub(crate) use worker::Progress;

use oxiview::{
    HostTurn, Size, UiTree, WindowAttributes, WindowHost,
    desktop::{KeyCode, PlatformCommand, WindowEvent, WindowWaker},
    style::Theme,
    window::Error,
};
use std::{
    path::PathBuf,
    process::Command,
    sync::{Arc, mpsc},
    time::Duration,
};
use view::{Action, Ui};
use worker::{CANCELLED, Job, Report};

const SIZE: Size = Size::new(556., 448.);
type RunResult = Result<(), String>;

#[derive(Clone)]
pub(crate) struct Product {
    pub(crate) name: String,
    pub(crate) publisher: String,
    pub(crate) version: String,
    pub(crate) destination: String,
    pub(crate) bytes: u64,
    pub(crate) start_menu: bool,
    pub(crate) desktop_shortcut: bool,
    pub(crate) trusted: bool,
    pub(crate) machine: bool,
    pub(crate) chinese: bool,
    pub(crate) repair: bool,
    pub(crate) accent: Option<String>,
    pub(crate) license: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Choices {
    pub(crate) start_menu: bool,
    pub(crate) desktop_shortcut: bool,
}

impl Product {
    fn tr(&self, en: &'static str, zh: &'static str) -> &'static str {
        if self.chinese { zh } else { en }
    }
    fn options(&self) -> bool {
        !self.repair && (self.start_menu || self.desktop_shortcut)
    }
    fn example(chinese: bool) -> Self {
        Self {
            name: "Dodo Plus".into(),
            publisher: "Dodo Plus".into(),
            version: "0.1.0".into(),
            destination: r"C:\Program Files\Oxiview Apps\app.dodoplus.client\stable".into(),
            bytes: 85_400_000,
            start_menu: true,
            desktop_shortcut: true,
            trusted: true,
            machine: true,
            chinese,
            repair: false,
            accent: Some("#5E6AD2".into()),
            license: None,
        }
    }
}

enum Page {
    Welcome,
    Options,
    License,
    Running { job: Job, cancellable: bool },
    PreviewProgress { finish_at: Option<Duration> },
    PreviewRollback,
    Cancelled,
    Failed(String),
    Installed(PathBuf),
    LaunchFailed(String),
}

pub(crate) fn run<F>(product: Product, install: F) -> RunResult
where
    F: Fn(Choices, Progress) -> Result<PathBuf, String> + Send + Sync + 'static,
{
    open(product, Page::Welcome, Some(install))
}

pub(crate) fn preview(scenario: &str, chinese: bool) -> RunResult {
    let p = Product::example(chinese);
    let page = match scenario {
        "welcome" => Page::Welcome,
        "options" => Page::Options,
        "installing" => Page::PreviewProgress { finish_at: None },
        "files-in-use" => Page::Failed(
            p.tr(
                "Close Dodo Plus and try again.",
                "请先退出 Dodo Plus，然后重试。",
            )
            .into(),
        ),
        "disk-full" => Page::Failed(
            p.tr(
                "Free some disk space, then try again.",
                "请先释放磁盘空间，然后重试。",
            )
            .into(),
        ),
        "failure" => Page::Failed(
            p.tr(
                "The package could not be verified. Download a fresh copy.",
                "无法验证安装包。请重新下载安装包。",
            )
            .into(),
        ),
        "rollback" => Page::PreviewRollback,
        "cancelled" => Page::Cancelled,
        "success" => Page::Installed(PathBuf::new()),
        _ => return Err(format!("Unknown preview scenario {scenario:?}")),
    };
    open::<fn(Choices, Progress) -> Result<PathBuf, String>>(p, page, None)
}

pub(crate) fn headless() -> RunResult {
    replay::exercise()
}

#[cfg(windows)]
fn bind_native_window_icon() {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{
        Foundation::{HWND, LPARAM},
        System::{LibraryLoader::GetModuleHandleW, Threading::GetCurrentProcessId},
        UI::WindowsAndMessaging::*,
    };

    unsafe extern "system" fn find_main(hwnd: HWND, param: LPARAM) -> i32 {
        let mut pid = 0;
        let mut class = [0u16; 64];
        unsafe {
            GetWindowThreadProcessId(hwnd, &mut pid);
            if pid == GetCurrentProcessId() {
                let len = GetClassNameW(hwnd, class.as_mut_ptr(), class.len() as i32);
                if len > 0
                    && class[..len as usize]
                        .iter()
                        .copied()
                        .eq("oxiview.NativeWindow".encode_utf16())
                {
                    *(param as *mut HWND) = hwnd;
                    return 0;
                }
            }
        }
        1
    }

    unsafe {
        let mut hwnd: HWND = null_mut();
        EnumWindows(Some(find_main), (&raw mut hwnd) as isize);
        if hwnd.is_null() {
            return;
        }
        let module = GetModuleHandleW(null());
        for (size_metric, msg_kind, cls_idx) in [
            (SM_CXICON, ICON_BIG, GCLP_HICON),
            (SM_CXSMICON, ICON_SMALL, GCLP_HICONSM),
        ] {
            let icon = LoadImageW(
                module,
                1 as *const u16,
                IMAGE_ICON,
                GetSystemMetrics(size_metric),
                GetSystemMetrics(size_metric),
                LR_SHARED | LR_DEFAULTCOLOR,
            );
            if !icon.is_null() {
                SetClassLongPtrW(hwnd, cls_idx, icon as isize);
                PostMessageW(hwnd, WM_SETICON, msg_kind as usize, icon as isize);
            }
        }
    }
}

fn open<F>(product: Product, page: Page, install: Option<F>) -> RunResult
where
    F: Fn(Choices, Progress) -> Result<PathBuf, String> + Send + Sync + 'static,
{
    let preview = install.is_none();
    let (send, recv) = mpsc::channel();
    let title = format!(
        "{} · {}",
        product.name,
        if preview {
            product.tr("Preview", "预览")
        } else {
            product.tr("Setup", "安装")
        }
    );
    let attrs = WindowAttributes {
        title,
        logical_size: SIZE,
        resize_timeout: Duration::from_millis(250),
    };
    oxiview::run_hosted(attrs, move |_, tree| {
        let mut host = Host::mount(tree, product, page, install)?;
        host.exit = Some(send);
        Ok(host)
    })
    .map_err(|e| e.to_string())?;
    if preview {
        return Ok(());
    }
    recv.recv().map_err(|e| e.to_string())?
}

struct Host<F> {
    ui: Ui,
    page: Page,
    install: Option<Arc<F>>,
    closing: bool,
    icon_bound: bool,
    exit: Option<mpsc::Sender<RunResult>>,
}

impl<F> Host<F>
where
    F: Fn(Choices, Progress) -> Result<PathBuf, String> + Send + Sync + 'static,
{
    fn mount(
        tree: &mut UiTree,
        product: Product,
        page: Page,
        install: Option<F>,
    ) -> Result<Self, Error> {
        let theme = Theme::from_toml(include_str!("ui/theme.toml"))
            .map_err(|e| Error::Application(e.to_string()))?;
        tree.set_theme(theme)?;
        let ui = Ui::new(product, install.is_none())?;
        ui.display(tree, &page)?;
        Ok(Self {
            ui,
            page,
            install: install.map(Arc::new),
            closing: false,
            icon_bound: false,
            exit: None,
        })
    }

    fn switch(&mut self, tree: &mut UiTree, page: Page) -> Result<(), Error> {
        self.ui.display(tree, &page)?;
        let restore = match (&self.page, &page) {
            (Page::Options, Page::Welcome) => self.ui.options.node(),
            (Page::License, Page::Welcome) => self.ui.terms.node(),
            _ => None,
        };
        self.page = page;
        if let Some(target) = restore {
            tree.focus(target)?;
        }
        Ok(())
    }

    fn receive(&mut self, tree: &mut UiTree) -> Result<(), Error> {
        let Page::Running { job, cancellable } = &mut self.page else {
            return Ok(());
        };
        match job.take() {
            None => Ok(()),
            Some(Report::Sample {
                stage,
                fraction,
                cancellable: allowed,
            }) => {
                *cancellable = allowed;
                self.ui.report(&stage, fraction, allowed)
            }
            Some(Report::Done(result)) => self.switch(
                tree,
                match result {
                    Ok(path) => Page::Installed(path),
                    Err(e) if e == CANCELLED => Page::Cancelled,
                    Err(e) => Page::Failed(e),
                },
            ),
        }
    }

    fn begin(
        &mut self,
        tree: &mut UiTree,
        waker: &WindowWaker,
        now: Duration,
    ) -> Result<(), Error> {
        if !self.ui.accepted.get()? {
            return Ok(());
        }
        let Some(install) = &self.install else {
            return self.switch(
                tree,
                Page::PreviewProgress {
                    finish_at: Some(now.saturating_add(Duration::from_millis(1600))),
                },
            );
        };
        self.ui.prepare()?;
        let page = match Job::spawn(install.clone(), self.ui.choices()?, waker.clone()) {
            Ok(job) => Page::Running {
                job,
                cancellable: true,
            },
            Err(error) => Page::Failed(error),
        };
        self.switch(tree, page)
    }

    fn advance_preview(&mut self, tree: &mut UiTree, now: Duration) -> Result<(), Error> {
        if self.next_deadline().is_some_and(|at| now >= at) {
            self.switch(tree, Page::Installed(PathBuf::new()))?;
        }
        Ok(())
    }

    fn act(
        &mut self,
        tree: &mut UiTree,
        waker: &WindowWaker,
        action: Action,
        now: Duration,
    ) -> Result<(), Error> {
        match (&self.page, action) {
            (
                Page::Running {
                    job,
                    cancellable: true,
                },
                Action::Dismiss,
            ) => {
                job.cancel();
                self.ui.stopping()?;
            }
            (Page::Running { .. }, _) => {}
            (Page::PreviewProgress { .. }, Action::Dismiss) => {
                self.switch(tree, Page::PreviewRollback)?;
            }
            (Page::PreviewRollback, Action::Next) => self.switch(tree, Page::Cancelled)?,
            (Page::Options | Page::License, Action::Dismiss) => self.switch(tree, Page::Welcome)?,
            (_, Action::Dismiss) => self.closing = true,
            (Page::Welcome, Action::Options) if self.ui.product.options() => {
                self.switch(tree, Page::Options)?;
            }
            (Page::Welcome, Action::License) if self.ui.product.license.is_some() => {
                self.switch(tree, Page::License)?;
            }
            (Page::Welcome, Action::Next) => self.begin(tree, waker, now)?,
            (Page::Failed(_) | Page::Cancelled, Action::Next) => {
                self.switch(tree, Page::Welcome)?;
            }
            (Page::Installed(_), Action::Next) if self.install.is_none() => self.closing = true,
            (Page::Installed(path), Action::Next) => {
                if let Err(e) = Command::new(path).spawn() {
                    self.switch(tree, Page::LaunchFailed(e.to_string()))?;
                } else {
                    self.closing = true;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

impl<F> WindowHost for Host<F>
where
    F: Fn(Choices, Progress) -> Result<PathBuf, String> + Send + Sync + 'static,
{
    fn event(
        &mut self,
        event: &WindowEvent,
        tree: &mut UiTree,
        turn: &mut HostTurn<'_>,
    ) -> Result<(), Error> {
        if !self.icon_bound {
            self.icon_bound = true;
            #[cfg(windows)]
            bind_native_window_icon();
        }
        if matches!(event, WindowEvent::Wake) {
            self.receive(tree)?;
        }
        let requested = match event {
            WindowEvent::CloseRequested if matches!(self.page, Page::Running { .. }) => {
                Some(Action::Dismiss)
            }
            WindowEvent::Key {
                code: KeyCode::Escape,
                pressed: true,
                repeat: false,
                ..
            } => Some(Action::Dismiss),
            _ => self.ui.action.take(),
        };
        if let Some(action) = requested {
            self.act(tree, turn.waker, action, turn.now)?;
        }
        self.advance_preview(tree, turn.now)
    }
    fn next_deadline(&self) -> Option<Duration> {
        match self.page {
            Page::PreviewProgress { finish_at } => finish_at,
            _ => None,
        }
    }
    fn should_close(&mut self, _: &mut UiTree) -> bool {
        !matches!(self.page, Page::Running { .. })
    }
    fn flush_platform(
        &mut self,
        tree: &mut UiTree,
        _: Size,
        commands: &mut Vec<PlatformCommand>,
    ) -> Result<(), Error> {
        self.ui.copy_path(tree, commands);
        if self.closing {
            commands.push(PlatformCommand::Close);
        }
        Ok(())
    }
    fn destroyed(&mut self, _: &mut UiTree) {
        if let Some(exit) = self.exit.take() {
            let result = match &self.page {
                Page::Installed(_) => Ok(()),
                Page::Failed(e) | Page::LaunchFailed(e) => Err(e.clone()),
                _ => Err(CANCELLED.into()),
            };
            let _ = exit.send(result);
        }
    }
}
