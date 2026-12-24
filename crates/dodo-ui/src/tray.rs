//! Native callbacks only enqueue intents. Reactive state stays on the window host.
use crate::{
    i18n::Locale,
    state::{AppModel, ConnState},
};
use dodo_core::Mode;
use oxiview::desktop::WindowWaker;
use std::sync::mpsc;

#[cfg(windows)]
pub(crate) mod windows;
#[cfg(windows)]
use windows as native;
#[cfg(target_os = "macos")]
pub(crate) mod macos;
#[cfg(target_os = "macos")]
use macos as native;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraySnapshot {
    pub locale: Locale,
    pub conn_state: ConnState,
    pub mode: Mode,
    pub window_visible: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayAction {
    ShowWindow,
    HideWindow,
    Connect,
    Disconnect,
    SetMode(Mode),
    Quit,
}

impl TraySnapshot {
    pub fn read(model: &AppModel, window_visible: bool) -> Self {
        Self {
            locale: model.locale.get().unwrap_or_default(),
            conn_state: model.conn_state.get().unwrap_or_default(),
            mode: model.routing_mode.get().unwrap_or_default(),
            window_visible,
        }
    }

    fn status(self) -> &'static str {
        let l = self.locale;
        match self.conn_state {
            ConnState::Connected => l.pick("已连接", "Connected"),
            ConnState::Connecting => l.pick("连接中", "Connecting"),
            ConnState::Holding => l.pick("重连保护中", "Reconnecting"),
            ConnState::Stale => l.control_unavailable(),
            ConnState::Error => l.pick("连接错误", "Connection error"),
            ConnState::Disconnected | ConnState::NoConfig => l.pick("未连接", "Disconnected"),
        }
    }

    fn tooltip(self) -> String {
        let mut tip = format!("Dodo Plus — {}", self.status());
        if matches!(self.conn_state, ConnState::Connected | ConnState::Holding) {
            let mode = match self.mode {
                Mode::Rule => self.locale.pick("规则", "Rule"),
                Mode::Global => self.locale.pick("全局", "Global"),
                Mode::Off => self.locale.pick("直连", "Direct"),
            };
            tip.push_str(&format!(" ({mode})"));
        }
        tip
    }

    fn menu(self) -> [MenuRow; 9] {
        use TrayAction::*;
        let l = self.locale;
        let visibility = if self.window_visible {
            (l.pick("隐藏到托盘", "Hide to Tray"), HideWindow)
        } else {
            (l.pick("显示主窗口", "Show Dodo Plus"), ShowWindow)
        };
        let connection = if self.conn_state.can_disconnect() {
            MenuRow::Item(l.pick("断开连接", "Disconnect"), Disconnect, false, true)
        } else {
            MenuRow::Item(l.pick("连接", "Connect"), Connect, false, true)
        };
        let mode = |label, m| MenuRow::Item(label, SetMode(m), self.mode == m, true);
        [
            MenuRow::Status(format!("Dodo Plus · {}", self.status())),
            MenuRow::Item(visibility.0, visibility.1, false, true),
            connection,
            MenuRow::Separator,
            mode(l.pick("规则模式", "Rule Mode"), Mode::Rule),
            mode(l.pick("全局模式", "Global Mode"), Mode::Global),
            mode(l.pick("直连模式", "Direct Mode"), Mode::Off),
            MenuRow::Separator,
            MenuRow::Item(
                l.pick("退出 Dodo Plus", "Quit Dodo Plus"),
                Quit,
                false,
                true,
            ),
        ]
    }
}

enum MenuRow {
    Status(String),
    Separator,
    // Label, action, checked, enabled.
    Item(&'static str, TrayAction, bool, bool),
}

struct Events {
    sender: mpsc::Sender<TrayAction>,
    waker: WindowWaker,
}

impl Events {
    fn send(&self, action: TrayAction) {
        if self.sender.send(action).is_ok() {
            let _ = self.waker.wake();
        }
    }
}

pub struct TrayController {
    rx: mpsc::Receiver<TrayAction>,
    snapshot: TraySnapshot,
    #[cfg(any(windows, target_os = "macos"))]
    native: Option<native::Tray>,
}

impl TrayController {
    pub fn install(snapshot: TraySnapshot, waker: &WindowWaker) -> Option<Self> {
        #[cfg(any(windows, target_os = "macos"))]
        if !cfg!(test) {
            let (sender, rx) = mpsc::channel();
            let native = native::Tray::new(
                snapshot,
                Events {
                    sender,
                    waker: waker.clone(),
                },
            )?;
            return Some(Self {
                rx,
                snapshot,
                native: Some(native),
            });
        }
        let _ = (snapshot, waker);
        None
    }

    pub fn next_action(&self) -> Option<TrayAction> {
        self.rx.try_recv().ok()
    }

    pub fn sync(&mut self, snapshot: TraySnapshot) {
        if self.snapshot != snapshot {
            self.snapshot = snapshot;
            #[cfg(any(windows, target_os = "macos"))]
            if let Some(native) = &self.native {
                native.update(snapshot);
            }
        }
    }

    pub fn hide_main_window(&self) -> bool {
        #[cfg(any(windows, target_os = "macos"))]
        if let Some(native) = &self.native {
            return native.hide();
        }
        cfg!(test)
    }

    pub fn show_main_window(&self) {
        #[cfg(any(windows, target_os = "macos"))]
        if let Some(native) = &self.native {
            native.show();
        }
    }

    #[cfg(test)]
    pub fn mock(snapshot: TraySnapshot) -> (Self, mpsc::Sender<TrayAction>) {
        let (tx, rx) = mpsc::channel();
        (
            Self {
                rx,
                snapshot,
                #[cfg(any(windows, target_os = "macos"))]
                native: None,
            },
            tx,
        )
    }
}

#[test]
fn menu_tracks_locale_protection_visibility_and_mode() {
    let mut s = TraySnapshot {
        locale: Locale::Zh,
        conn_state: ConnState::Holding,
        mode: Mode::Rule,
        window_visible: false,
    };
    assert_eq!(s.tooltip(), "Dodo Plus — 重连保护中 (规则)");
    assert!(matches!(
        s.menu()[1],
        MenuRow::Item("显示主窗口", TrayAction::ShowWindow, _, true)
    ));
    assert!(matches!(
        s.menu()[2],
        MenuRow::Item("断开连接", TrayAction::Disconnect, _, true)
    ));
    s.locale = Locale::En;
    s.window_visible = true;
    s.conn_state = ConnState::Disconnected;
    s.mode = Mode::Off;
    assert_eq!(s.tooltip(), "Dodo Plus — Disconnected");
    assert!(matches!(
        s.menu()[1],
        MenuRow::Item("Hide to Tray", TrayAction::HideWindow, _, true)
    ));
    assert!(matches!(
        s.menu()[2],
        MenuRow::Item("Connect", TrayAction::Connect, _, true)
    ));
    assert!(matches!(
        s.menu()[6],
        MenuRow::Item("Direct Mode", _, true, true)
    ));
    assert_eq!(
        s.menu()
            .iter()
            .filter(|r| matches!(r, MenuRow::Item(_, _, true, _)))
            .count(),
        1
    );
}
