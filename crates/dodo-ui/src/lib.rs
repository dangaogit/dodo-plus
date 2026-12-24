//! Dodo Plus desktop UI built on `oxiview` using the declarative `.oxi` paradigm.
//!
//! Talks directly to `dodo-client` via `dodo_bridge::control`
//! and renders the Linear Precision interface specified in `DESIGN.md`.

mod brand;
#[cfg(test)]
#[path = "../../dodo-bridge/win_icon/embed_icon.rs"]
mod embed_icon;
pub mod chart;
pub mod client;
#[cfg(any(windows, test))]
mod credentials_win;
pub mod daemon;
pub mod diagnostics;
pub mod host;
pub mod i18n;
pub mod rules;
pub mod state;
mod tray;
pub mod ui;

use crate::client::ClientBridge;
use crate::host::DodoHost;
use crate::state::{AppModel, MainTab, RulesSubTab, SettingsSection};
use oxiview::base::{PixelSize, Size};
use oxiview::desktop::PhysicalSize;
use oxiview::headless::render_headless_scene;
use oxiview::window::{Application, FrameKind, FrameTiming};
use oxiview::{ManagedWindow, UiTree, WindowAttributes, run_hosted, ui_error};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Default logical window dimensions matching `DESIGN.md`.
pub const DEFAULT_WINDOW_SIZE: Size = Size::new(1180.0, 760.0);

/// Default Unix socket or Windows named pipe served by `dodo-client`.
pub const DEFAULT_CONTROL_SOCK: &str = dodo_bridge::control::DEFAULT_CONTROL_ENDPOINT;

/// Launches the native desktop window connected to `control_sock`.
pub fn run_native(control_sock: PathBuf, dark_initial: bool) -> Result<(), String> {
    #[cfg(windows)]
    let Some(_instance) = tray::windows::start_gui()? else {
        return Ok(());
    };
    let attrs = WindowAttributes {
        title: "Dodo Plus".into(),
        logical_size: DEFAULT_WINDOW_SIZE,
        resize_timeout: if cfg!(windows) {
            Duration::from_secs(2)
        } else {
            Duration::from_millis(250)
        },
    };
    let result = run_hosted(attrs, move |_ctx, tree| {
        let bridge = ClientBridge::spawn(control_sock);
        let model = AppModel::new(bridge, dark_initial)?;
        DodoHost::mount(tree, model, true)
    })
    .map_err(|err| err.to_string());
    #[cfg(target_os = "macos")]
    tray::macos::remove();
    result
}

/// Snapshot descriptor for headless verification and visual preview export.
struct SnapshotSpec {
    name: &'static str,
    tab: MainTab,
    rules_subtab: RulesSubTab,
    settings_section: SettingsSection,
}

const SNAPSHOTS: &[SnapshotSpec] = &[
    SnapshotSpec {
        name: "s1-status",
        tab: MainTab::Status,
        rules_subtab: RulesSubTab::Visual,
        settings_section: SettingsSection::TransportCapacity,
    },
    SnapshotSpec {
        name: "s2-rules-visual",
        tab: MainTab::Rules,
        rules_subtab: RulesSubTab::Visual,
        settings_section: SettingsSection::TransportCapacity,
    },
    SnapshotSpec {
        name: "s3-rules-yaml",
        tab: MainTab::Rules,
        rules_subtab: RulesSubTab::Yaml,
        settings_section: SettingsSection::TransportCapacity,
    },
    SnapshotSpec {
        name: "s4-advanced",
        tab: MainTab::Advanced,
        rules_subtab: RulesSubTab::Visual,
        settings_section: SettingsSection::TransportCapacity,
    },
    SnapshotSpec {
        name: "s6a-settings-transport",
        tab: MainTab::Settings,
        rules_subtab: RulesSubTab::Visual,
        settings_section: SettingsSection::TransportCapacity,
    },
    SnapshotSpec {
        name: "s6b-settings-profile",
        tab: MainTab::Settings,
        rules_subtab: RulesSubTab::Visual,
        settings_section: SettingsSection::ProfileSystem,
    },
];

/// Mounts the full `.oxi` UI headlessly, cycles every screen, and verifies every
/// frame rasterizes cleanly without panics or zero-pixel frames.
pub fn run_headless_check(dark_initial: bool) -> Result<usize, String> {
    render_all_screens(None, dark_initial, DEFAULT_WINDOW_SIZE, i18n::Locale::Zh)
}

/// Renders every screen (`S1`–`S6b`) headlessly via CPU rasterizer and writes
/// PNG files into `out_dir`.
pub fn render_snapshots(out_dir: &Path, dark_initial: bool) -> Result<usize, String> {
    std::fs::create_dir_all(out_dir)
        .map_err(|err| format!("failed to create {}: {err}", out_dir.display()))?;
    render_all_screens(Some(out_dir), dark_initial, DEFAULT_WINDOW_SIZE, i18n::Locale::Zh)
}

fn render_all_screens(
    out_dir: Option<&Path>,
    dark_initial: bool,
    size: Size,
    locale: i18n::Locale,
) -> Result<usize, String> {
    let mut tree = UiTree::new().map_err(|err| err.to_string())?;
    let bridge = ClientBridge::offline();
    let model = AppModel::new(bridge, dark_initial).map_err(|err| err.to_string())?;
    model.locale.set(locale).map_err(|err| err.to_string())?;
    model
        .viewport_width
        .set(size.width())
        .map_err(|err| err.to_string())?;
    model.seed_headless_snapshot();
    let host = DodoHost::mount(&mut tree, model.clone(), false).map_err(|err| err.to_string())?;
    let mut window = ManagedWindow::new(tree, size, host);

    let scale = 1.0_f64;
    let phys = PhysicalSize {
        width: size.width() as u32,
        height: size.height() as u32,
    };
    let pixel_size = PixelSize {
        width: phys.width,
        height: phys.height,
    };

    let mut rendered = 0usize;
    for (idx, spec) in SNAPSHOTS.iter().enumerate() {
        model.tab.set(spec.tab).map_err(|e| e.to_string())?;
        model
            .rules_subtab
            .set(spec.rules_subtab)
            .map_err(|e| e.to_string())?;
        model
            .settings_section
            .set(spec.settings_section)
            .map_err(|e| e.to_string())?;
        window
            .tree_mut()
            .flush_updates(size, |_, _, _| {})
            .map_err(|e| format!("flush {} failed: {e}", spec.name))?;
        window
            .tree_mut()
            .flush_updates(size, |_, _, _| {})
            .map_err(|e| format!("flush2 {} failed: {e}", spec.name))?;

        let timing = FrameTiming {
            predicted_presentation_timestamp: Duration::from_millis((idx as u64 + 1) * 16),
            refresh_interval: Duration::from_millis(16),
            kind: FrameKind::Vsync,
        };
        let scene = window
            .paint(timing, phys, scale)
            .map_err(|err| format!("paint {} failed: {err}", spec.name))?;
        let image = render_headless_scene(&scene, pixel_size)
            .map_err(|err| format!("rasterize {} failed: {err}", spec.name))?;

        let non_zero = image.pixels().iter().any(|&b| b != 0);
        if !non_zero {
            return Err(format!("snapshot {} produced an empty image", spec.name));
        }
        if let Some(dir) = out_dir {
            let file_path = dir.join(format!("{}.png", spec.name));
            write_rgba_png(&file_path, image.width(), image.height(), image.pixels())?;
        }
        rendered += 1;
    }

    // Also verify toggling Dark <-> Light works without error.
    let toggled_mode = if dark_initial {
        oxiview::style::AppearanceMode::Light
    } else {
        oxiview::style::AppearanceMode::Dark
    };
    model.appearance.set(toggled_mode).map_err(|e| e.to_string())?;
    model.dark.set(!dark_initial).map_err(|e| e.to_string())?;
    model.tab.set(MainTab::Status).map_err(|e| e.to_string())?;
    window
        .tree_mut()
        .flush_updates(size, |_, _, _| {})
        .map_err(|e| format!("flush toggled failed: {e}"))?;
    window
        .tree_mut()
        .flush_updates(size, |_, _, _| {})
        .map_err(|e| format!("flush2 toggled failed: {e}"))?;
    let timing = FrameTiming {
        predicted_presentation_timestamp: Duration::from_millis(200),
        refresh_interval: Duration::from_millis(16),
        kind: FrameKind::Vsync,
    };
    let scene = window
        .paint(timing, phys, scale)
        .map_err(|err| format!("paint toggled appearance failed: {err}"))?;
    let image = render_headless_scene(&scene, pixel_size)
        .map_err(|err| format!("rasterize toggled appearance failed: {err}"))?;
    if let Some(dir) = out_dir {
        let suffix = if dark_initial { "light" } else { "dark" };
        let file_path = dir.join(format!("s1-status-{suffix}.png"));
        write_rgba_png(&file_path, image.width(), image.height(), image.pixels())?;
    }
    let _ = ui_error;
    Ok(rendered + 1)
}

fn write_rgba_png(path: &Path, width: u32, height: u32, rgba: &[u8]) -> Result<(), String> {
    let file = std::fs::File::create(path)
        .map_err(|err| format!("failed to create {}: {err}", path.display()))?;
    let mut encoder = png::Encoder::new(std::io::BufWriter::new(file), width, height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder
        .write_header()
        .map_err(|err| format!("png header error for {}: {err}", path.display()))?;
    writer
        .write_image_data(rgba)
        .map_err(|err| format!("png write error for {}: {err}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headless_renders_all_screens_in_dark_and_light() {
        let count = run_headless_check(true).expect("headless dark check");
        assert_eq!(count, SNAPSHOTS.len() + 1);
    }

    #[test]
    fn minimum_window_renders_english_screens() {
        let count = render_all_screens(None, false, Size::new(840.0, 540.0), i18n::Locale::En).unwrap();
        assert_eq!(count, SNAPSHOTS.len() + 1);
    }

    #[test]
    fn theme_toml_parses_cleanly() {
        let theme = oxiview::style::Theme::from_toml(host::THEME_TOML);
        assert!(theme.is_ok(), "theme.toml parse failed: {:?}", theme.err());
    }
}
