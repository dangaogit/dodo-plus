//! Managed `oxiview` window host wiring reactive `AppModel`, polling timers,
//! theme appearance switching, clipboard writes, and native Open/Save file panels.

use crate::i18n::Locale;
use crate::state::{AppModel, MainTab, PlatformIntent};
use crate::tray::{TrayAction, TrayController, TraySnapshot};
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
    tray: Option<TrayController>,
    window_visible: bool,
    quitting: bool,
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
            model.bridge.set_background(false);
            model.request_initial_sync();
        }

        Ok(Self {
            model,
            last_appearance: initial_appearance,
            next_poll_at: live_polling.then_some(Duration::from_secs(1)),
            poll_count: 0,
            tray: None,
            window_visible: true,
            quitting: false,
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

    fn sync_tray(&mut self) {
        if let Some(tray) = &mut self.tray {
            tray.sync(TraySnapshot::read(&self.model, self.window_visible));
        }
    }

    fn set_visible(&mut self, visible: bool) {
        if self.window_visible != visible {
            self.window_visible = visible;
            self.next_poll_at = None;
            if self.live_polling {
                self.model.bridge.set_background(!visible);
            }
            self.sync_tray();
        }
    }

    fn hide(&mut self) -> bool {
        if !self.window_visible {
            return true;
        }
        if !self
            .tray
            .as_ref()
            .is_some_and(TrayController::hide_main_window)
        {
            return false;
        }
        self.set_visible(false);
        true
    }

    fn drain_tray(&mut self) -> bool {
        let mut refresh = false;
        while !self.quitting
            && let Some(action) = self.tray.as_ref().and_then(TrayController::next_action)
        {
            match action {
                TrayAction::ShowWindow => {
                    if let Some(tray) = &self.tray {
                        tray.show_main_window();
                    }
                    self.set_visible(true);
                    self.next_poll_at = None;
                    refresh = true;
                }
                TrayAction::HideWindow => {
                    self.hide();
                }
                // The menu may have been open across a status change.
                TrayAction::Connect => {
                    if self.model.conn_state.get().is_ok_and(|s| !s.can_disconnect()) {
                        self.model.connect();
                    }
                }
                TrayAction::Disconnect => {
                    if self.model.conn_state.get().is_ok_and(|s| s.can_disconnect()) {
                        self.model.disconnect();
                    }
                }
                TrayAction::SetMode(mode) => self.model.set_mode(mode),
                TrayAction::Quit => self.quitting = true,
            }
        }
        refresh && self.window_visible && !self.quitting
    }

    fn maybe_poll(&mut self, now: Duration) {
        if !self.live_polling || self.quitting {
            return;
        }
        // Wake has no timestamp, so turn.now may be frozen at the last frame.
        let idle_due = self.model.bridge.take_poll_due();
        if !self.window_visible {
            if idle_due {
                self.model.bridge.send(
                    crate::client::RequestTag::PollStatus,
                    dodo_bridge::ControlRequest::GetStatus,
                );
            }
            return;
        }
        if idle_due || self.next_poll_at.is_none_or(|deadline| now >= deadline) {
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
            if self.live_polling {
                self.tray =
                    TrayController::install(TraySnapshot::read(&self.model, true), turn.waker);
            }
            self.waker_registered = true;
        }

        match event {
            WindowEvent::VisibilityChanged { visible, .. } => self.set_visible(*visible),
            #[cfg(target_os = "macos")]
            WindowEvent::Key {
                code: oxiview::desktop::KeyCode::KeyQ,
                modifiers,
                pressed: true,
                ..
            } if modifiers.meta && !modifiers.alt && !modifiers.shift && !modifiers.control => {
                self.quitting = true;
            }
            WindowEvent::FilePanel { id, result } => {
                let loc = self.model.locale.get().unwrap_or(Locale::Zh);
                if self.pending_open_profile == Some(*id) {
                    self.pending_open_profile = None;
                    match result {
                        Ok(Some(path)) => match std::fs::read_to_string(path) {
                            Ok(contents) => {
                                let _ = self.model.profile_yaml.set(contents);
                                // Stage the file in the editor. Adding a profile and
                                // replacing the active one are distinct user actions.
                                let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                                let _ = self.model.profile_name.set(
                                    stem.strip_suffix(".dodo").unwrap_or(stem).to_owned(),
                                );
                                let _ = self.model.profile_msg.set(None);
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
        if self.drain_tray() {
            turn.scheduler.invalidate();
        }
        self.sync_tray();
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
        self.sync_tray();
        Ok(())
    }

    fn flush_platform(
        &mut self,
        _tree: &mut UiTree,
        _viewport: Size,
        commands: &mut Vec<PlatformCommand>,
    ) -> Result<(), oxiview::window::Error> {
        if self.quitting {
            commands.push(PlatformCommand::Close);
            return Ok(());
        }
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

    fn should_close(&mut self, _tree: &mut UiTree) -> bool {
        self.quitting || self.tray.is_none() || !self.hide()
    }

    fn destroyed(&mut self, _tree: &mut UiTree) {
        self.tray.take();
        self.model.bridge.shutdown();
    }
}

#[test]
fn tray_actions_keep_the_model_live_until_explicit_quit() {
    use crate::client::{ClientBridge, RequestTag, WorkerCommand};
    use dodo_core::Mode;
    let mut tree = UiTree::new().unwrap();
    let (bridge, requests) = ClientBridge::recording();
    let model = AppModel::new(bridge, true).unwrap();
    let mut host = DodoHost::mount(&mut tree, model, false).unwrap();
    assert!(host.should_close(&mut tree));
    let (tray, send) = TrayController::mock(TraySnapshot::read(&host.model, true));
    host.tray = Some(tray);
    host.live_polling = true;
    assert!(!host.should_close(&mut tree));
    assert!(!host.window_visible);
    host.maybe_poll(Duration::from_secs(10));
    assert_eq!(host.next_deadline(), None);
    assert!(matches!(
        requests.try_recv(),
        Ok(WorkerCommand::Background(true))
    ));
    assert!(requests.try_recv().is_err());
    send.send(TrayAction::Connect).unwrap();
    send.send(TrayAction::SetMode(Mode::Global)).unwrap();
    assert!(!host.drain_tray());
    assert!(!host.window_visible);
    assert_eq!(host.model.routing_mode.get().unwrap(), Mode::Global);
    for expected in [RequestTag::Connect, RequestTag::SetMode] {
        assert!(
            matches!(requests.try_recv(), Ok(WorkerCommand::Request { tag, .. }) if tag == expected)
        );
    }
    send.send(TrayAction::ShowWindow).unwrap();
    assert!(host.drain_tray());
    assert!(host.window_visible);
    host.maybe_poll(Duration::from_secs(11));
    assert_eq!(host.next_deadline(), Some(Duration::from_secs(12)));
    send.send(TrayAction::HideWindow).unwrap();
    send.send(TrayAction::Quit).unwrap();
    host.drain_tray();
    let mut commands = Vec::new();
    host.flush_platform(&mut tree, crate::DEFAULT_WINDOW_SIZE, &mut commands)
        .unwrap();
    assert!(matches!(commands.as_slice(), [PlatformCommand::Close]));
    assert!(host.should_close(&mut tree));
    host.destroyed(&mut tree);
    assert!(matches!(
        requests.try_iter().last(),
        Some(WorkerCommand::Shutdown)
    ));
}

#[test]
fn stale_tray_selection_never_reverses_the_requested_operation() {
    use crate::client::{ClientBridge, RequestTag, WorkerCommand};
    use crate::state::ConnState::*;
    use dodo_bridge::ControlRequest;

    let mut tree = UiTree::new().unwrap();
    let (bridge, requests) = ClientBridge::recording();
    let model = AppModel::new(bridge, true).unwrap();
    let mut host = DodoHost::mount(&mut tree, model, false).unwrap();
    let (tray, send) = TrayController::mock(TraySnapshot::read(&host.model, true));
    host.tray = Some(tray);
    for state in [Connecting, Connected, Holding] {
        host.model.conn_state.set(state).unwrap();
        send.send(TrayAction::Connect).unwrap();
        host.drain_tray();
        assert!(requests.try_recv().is_err());
        send.send(TrayAction::Disconnect).unwrap();
        host.drain_tray();
        assert!(matches!(
            requests.try_recv(),
            Ok(WorkerCommand::Request {
                tag: RequestTag::Disconnect,
                request: ControlRequest::Disconnect,
            })
        ));
    }
    for state in [Disconnected, NoConfig, Error, Stale] {
        host.model.conn_state.set(state).unwrap();
        send.send(TrayAction::Disconnect).unwrap();
        host.drain_tray();
        assert!(requests.try_recv().is_err());
        send.send(TrayAction::Connect).unwrap();
        host.drain_tray();
        assert!(matches!(
            requests.try_recv(),
            Ok(WorkerCommand::Request {
                tag: RequestTag::Connect,
                request: ControlRequest::Connect,
            })
        ));
        assert_eq!(host.model.conn_state.get().unwrap(), Connecting);
    }
}
