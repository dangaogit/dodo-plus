//! Managed `oxiview` window host wiring reactive `AppModel`, polling timers,
//! theme appearance switching, clipboard writes, and native Open/Save file panels.

use crate::i18n::Locale;
use crate::state::{AppModel, MainTab, PlatformIntent};
use crate::ui::ScreenProps;
use crate::ui::shell::app_shell;
use oxiview::base::Size;
use oxiview::desktop::{
    ClipboardRequest, FilePanelKind, FilePanelRequest, PlatformCommand, RequestId,
    SystemPreferences, WindowEvent,
};
use oxiview::style::{AppearanceMode, Theme};
use oxiview::window::FrameTiming;
use oxiview::{HostTurn, UiTree, WindowHost, ui_error};
use std::time::Duration;

/// Embedded Linear Precision theme definition (validated at compile time via `build.rs`).
pub const THEME_TOML: &str = include_str!("../theme.toml");

/// Window host owning the reactive model, poll scheduler, and platform panel replies.
pub struct DodoHost {
    pub model: AppModel,
    last_appearance: AppearanceMode,
    next_poll_at: Option<Duration>,
    poll_count: u64,
    waker_registered: bool,
    live_polling: bool,
    next_request_id: u64,
    pending_open_profile: Option<RequestId>,
    pending_save_bundle: Option<(RequestId, String)>,
    pending_clipboard: Option<RequestId>,
}

impl DodoHost {
    /// Installs the Linear Precision theme, mounts the `.oxi` shell onto `tree`, and
    /// optionally kicks off live `dodo-client` control-socket polling.
    pub fn mount(
        tree: &mut UiTree,
        model: AppModel,
        live_polling: bool,
    ) -> Result<Self, oxiview::window::Error> {
        let theme = Theme::from_toml(THEME_TOML)
            .map_err(|err| oxiview::window::Error::Application(format!("invalid theme.toml: {err}")))?;
        tree.set_theme(theme).map_err(ui_error)?;
        let initial_appearance = model.appearance.get().unwrap_or(AppearanceMode::Dark);
        tree.set_appearance_mode(initial_appearance)
            .map_err(ui_error)?;

        let root = tree.root();
        let view = app_shell(ScreenProps {
            model: model.clone(),
        });
        tree.mount(root, view).map_err(ui_error)?;

        if live_polling {
            model.request_initial_sync();
        }

        Ok(Self {
            model,
            last_appearance: initial_appearance,
            next_poll_at: live_polling.then_some(Duration::from_secs(1)),
            poll_count: 0,
            waker_registered: false,
            live_polling,
            next_request_id: 1,
            pending_open_profile: None,
            pending_save_bundle: None,
            pending_clipboard: None,
        })
    }

    fn alloc_request_id(&mut self) -> RequestId {
        let id = RequestId(self.next_request_id);
        self.next_request_id = self.next_request_id.wrapping_add(1).max(1);
        id
    }

    fn sync_appearance(&mut self, tree: &mut UiTree) -> Result<(), oxiview::window::Error> {
        let desired = self.model.appearance.get().unwrap_or(self.last_appearance);
        if desired != self.last_appearance {
            tree.set_appearance_mode(desired).map_err(ui_error)?;
            self.last_appearance = desired;
        }
        Ok(())
    }

    fn maybe_poll(&mut self, now: Duration) {
        if !self.live_polling {
            return;
        }
        if self.next_poll_at.is_none_or(|deadline| now >= deadline) {
            self.poll_count = self.poll_count.saturating_add(1);
            let on_advanced = self.model.tab.get().unwrap_or(MainTab::Status) == MainTab::Advanced;
            let poll_dns = on_advanced && self.poll_count.is_multiple_of(2);
            self.model.poll_tick(poll_dns);
            self.next_poll_at = Some(now.saturating_add(Duration::from_secs(1)));
        }
    }
}

impl WindowHost for DodoHost {
    fn preferences_changed(
        &mut self,
        tree: &mut UiTree,
        _viewport: Size,
        _preferences: SystemPreferences,
    ) -> Result<(), oxiview::window::Error> {
        // Explicit theme toggle in the sidebar owns the active appearance mode.
        self.sync_appearance(tree)
    }

    fn event(
        &mut self,
        event: &WindowEvent,
        tree: &mut UiTree,
        turn: &mut HostTurn<'_>,
    ) -> Result<(), oxiview::window::Error> {
        if !self.waker_registered {
            self.model.bridge.set_waker(turn.waker.clone());
            self.waker_registered = true;
        }

        match event {
            WindowEvent::FilePanel { id, result } => {
                let loc = self.model.locale.get().unwrap_or(Locale::Zh);
                if self.pending_open_profile == Some(*id) {
                    self.pending_open_profile = None;
                    match result {
                        Ok(Some(path)) => match std::fs::read_to_string(path) {
                            Ok(contents) => {
                                let _ = self.model.profile_yaml.set(contents);
                                self.model.import_profile_yaml();
                            }
                            Err(err) => {
                                let _ = self.model.profile_msg.set(Some(format!(
                                    "{}: {err}",
                                    loc.pick("读取文件失败", "Failed to read file")
                                )));
                            }
                        },
                        Ok(None) => {}
                        Err(err) => {
                            let _ = self.model.profile_msg.set(Some(err.clone()));
                        }
                    }
                } else if self
                    .pending_save_bundle
                    .as_ref()
                    .is_some_and(|(rid, _)| rid == id)
                    && let Some((_, payload)) = self.pending_save_bundle.take() {
                        match result {
                            Ok(Some(path)) => match std::fs::write(path, payload.as_bytes()) {
                                Ok(()) => {
                                    let _ = self.model.bundle_status.set(Some(format!(
                                        "{}: {}",
                                        loc.pick("已保存到", "Saved to"),
                                        path.display()
                                    )));
                                }
                                Err(err) => {
                                    let _ = self.model.bundle_status.set(Some(format!(
                                        "{}: {err}",
                                        loc.pick("保存失败", "Save failed")
                                    )));
                                }
                            },
                            Ok(None) => {}
                            Err(err) => {
                                let _ = self.model.bundle_status.set(Some(err.clone()));
                            }
                        }
                    }
            }
            WindowEvent::Clipboard { id, result }
                if self.pending_clipboard == Some(*id) => {
                    self.pending_clipboard = None;
                    if let Err(err) = result {
                        let _ = self.model.bundle_status.set(Some(err.clone()));
                    }
                }
            _ => {}
        }

        if turn.viewport.width() > 0.0 {
            let _ = self.model.viewport_width.set_if_changed(turn.viewport.width());
        }
        self.model.drain_worker_events();
        self.sync_appearance(tree)?;
        self.maybe_poll(turn.now);
        Ok(())
    }

    fn next_deadline(&self) -> Option<Duration> {
        if self.live_polling {
            self.next_poll_at
        } else {
            None
        }
    }

    fn before_paint(
        &mut self,
        tree: &mut UiTree,
        viewport: Size,
        _resized: bool,
        timing: FrameTiming,
    ) -> Result<(), oxiview::window::Error> {
        if viewport.width() > 0.0 {
            let _ = self.model.viewport_width.set_if_changed(viewport.width());
        }
        self.model.drain_worker_events();
        self.sync_appearance(tree)?;
        self.maybe_poll(timing.predicted_presentation_timestamp);
        Ok(())
    }

    fn flush_platform(
        &mut self,
        _tree: &mut UiTree,
        _viewport: Size,
        commands: &mut Vec<PlatformCommand>,
    ) -> Result<(), oxiview::window::Error> {
        let intents: Vec<PlatformIntent> =
            self.model.platform_intents.borrow_mut().drain(..).collect();
        for intent in intents {
            match intent {
                PlatformIntent::CopyText(text) => {
                    let id = self.alloc_request_id();
                    self.pending_clipboard = Some(id);
                    commands.push(PlatformCommand::Clipboard(ClipboardRequest::Write {
                        id,
                        text,
                    }));
                }
                PlatformIntent::PickProfileYaml => {
                    let id = self.alloc_request_id();
                    self.pending_open_profile = Some(id);
                    commands.push(PlatformCommand::FilePanel(FilePanelRequest {
                        id,
                        kind: FilePanelKind::Open,
                    }));
                }
                PlatformIntent::SaveDiagnosticBundle(text) => {
                    let id = self.alloc_request_id();
                    self.pending_save_bundle = Some((id, text));
                    commands.push(PlatformCommand::FilePanel(FilePanelRequest {
                        id,
                        kind: FilePanelKind::Save {
                            suggested_name: Some("dodo-plus-diagnostic.txt".into()),
                        },
                    }));
                }
            }
        }
        Ok(())
    }

    fn destroyed(&mut self, _tree: &mut UiTree) {
        self.model.bridge.shutdown();
    }
}
