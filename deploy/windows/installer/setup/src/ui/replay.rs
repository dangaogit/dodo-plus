//! Offline smoke test. Drives real controls and rasterizes both palettes
//! without touching files, SCM services, or system state.

use super::{Choices, Host, Page, Product, Progress, RunResult, SIZE};
use oxiview::{
    NodeId, Point, Scope, UiTree, WindowHost,
    desktop::{Error, PointerButton, WindowEvent, WindowWake, WindowWaker},
    headless::{PixelSize, RgbaImage, render_headless_scene},
    style::AppearanceMode,
};
use std::{
    path::PathBuf,
    sync::{Arc, mpsc},
    time::Duration,
};

type Check<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
type Task = fn(Choices, Progress) -> Result<PathBuf, String>;

pub(super) fn exercise() -> RunResult {
    let scope = Scope::new().map_err(|e| e.to_string())?;
    scope
        .run(|| Ok(replay()))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

struct Notify(mpsc::Sender<()>);
impl WindowWake for Notify {
    fn wake(&self) -> Result<(), Error> {
        self.0.send(()).map_err(|_| Error::WindowDestroyed)
    }
}

fn channel() -> (WindowWaker, mpsc::Receiver<()>) {
    let (send, recv) = mpsc::channel();
    (WindowWaker::new(Arc::new(Notify(send))), recv)
}

fn require(ok: bool, message: &str) -> Check {
    if !ok {
        return Err(message.to_owned().into());
    }
    Ok(())
}

fn raster(tree: &mut UiTree) -> Check<RgbaImage> {
    tree.flush_updates(SIZE, |_, _, _| {})?;
    let painted = tree.paint(SIZE, 1.0)?;
    let image = render_headless_scene(
        &painted,
        PixelSize {
            width: SIZE.width() as u32,
            height: SIZE.height() as u32,
        },
    )?;
    let pixels = image.pixels().as_chunks::<4>().0;
    require(
        pixels.windows(2).any(|pair| pair.first() != pair.last()),
        "Setup produced an empty frame",
    )?;
    Ok(image)
}

fn click<F>(tree: &mut UiTree, host: &mut Host<F>, waker: &WindowWaker, id: Option<NodeId>) -> Check
where
    F: Fn(Choices, Progress) -> Result<PathBuf, String> + Send + Sync + 'static,
{
    let [x, y, r, b] = tree.bounds(id.ok_or("Missing button")?)?.edges();
    require(
        x >= 0. && y >= 0. && r > x && b > y && r <= SIZE.width() && b <= SIZE.height(),
        "Button outside the viewport",
    )?;
    for pressed in [true, false] {
        tree.dispatch(
            &WindowEvent::PointerButton {
                button: PointerButton::Primary,
                pressed,
                position: Point::new((x + r) * 0.5, (y + b) * 0.5),
                timestamp: Duration::ZERO,
            },
            SIZE,
            |_, _, _| {},
        )?;
        if let Some(action) = host.ui.action.take() {
            host.act(tree, waker, action, Duration::ZERO)?;
        }
    }
    Ok(())
}

fn replay() -> Check {
    let (waker, _rx) = channel();
    for (appearance, zh) in [(AppearanceMode::Light, false), (AppearanceMode::Dark, true)] {
        let mut tree = UiTree::new()?;
        tree.set_appearance_mode(appearance)?;
        let mut product = Product::example(zh);
        product.trusted = true;
        let mut host = Host::<Task>::mount(&mut tree, product, Page::Welcome, None)?;
        let welcome = raster(&mut tree)?;
        let button = host.ui.options.node();
        click(&mut tree, &mut host, &waker, button)?;
        require(
            matches!(host.page, Page::Options),
            "Shortcut options did not open",
        )?;
        raster(&mut tree)?;
        let button = host.ui.desktop_choice.node();
        click(&mut tree, &mut host, &waker, button)?;
        require(
            host.ui.choices()?.desktop_shortcut,
            "Desktop shortcut was not selected",
        )?;
        let button = host.ui.secondary.node();
        click(&mut tree, &mut host, &waker, button)?;
        raster(&mut tree)?;
        let button = host.ui.primary.node();
        click(&mut tree, &mut host, &waker, button)?;
        require(
            matches!(host.page, Page::PreviewProgress { .. }),
            "Preview did not start",
        )?;
        let progress = raster(&mut tree)?;
        require(progress != welcome, "Progress did not paint")?;
        let finish = host.next_deadline().ok_or("Missing preview deadline")?;
        host.advance_preview(&mut tree, finish)?;
        require(
            matches!(host.page, Page::Installed(_)),
            "Preview did not finish",
        )?;
        raster(&mut tree)?;
        let button = host.ui.primary.node();
        click(&mut tree, &mut host, &waker, button)?;
        require(
            host.closing && host.next_deadline().is_none(),
            "Preview launch did not close safely",
        )?;
    }
    Ok(())
}

#[test]
fn preview_both_palettes_keep_shortcuts_and_reach_completion() -> RunResult {
    exercise()
}

#[test]
fn licensed_welcome_controls_scroll_and_accept_cleanly() -> RunResult {
    let scope = Scope::new().map_err(|e| e.to_string())?;
    scope
        .run(|| {
            Ok((|| -> Check {
                let (waker, _rx) = channel();
                let mut tree = UiTree::new()?;
                let mut product = Product::example(true);
                product.license = Some(include_str!("../../../../../../LICENSE").into());
                let mut host = Host::<Task>::mount(&mut tree, product, Page::Welcome, None)?;
                let _ = raster(&mut tree)?;

                tree.dispatch(
                    &WindowEvent::Wheel {
                        position: Point::new(278., 240.),
                        delta_x: 0.,
                        delta_y: 240.,
                        timestamp: Duration::ZERO,
                    },
                    SIZE,
                    |_, _, _| {},
                )?;
                let _ = raster(&mut tree)?;

                let terms = host.ui.terms.node();
                click(&mut tree, &mut host, &waker, terms)?;
                require(matches!(host.page, Page::License), "License page did not open")?;
                let _ = raster(&mut tree)?;

                let back = host.ui.secondary.node();
                click(&mut tree, &mut host, &waker, back)?;
                require(matches!(host.page, Page::Welcome), "Did not return to Welcome")?;
                tree.dispatch(
                    &WindowEvent::Wheel {
                        position: Point::new(278., 240.),
                        delta_x: 0.,
                        delta_y: 240.,
                        timestamp: Duration::ZERO,
                    },
                    SIZE,
                    |_, _, _| {},
                )?;
                let _ = raster(&mut tree)?;

                let accept = host.ui.license.node();
                click(&mut tree, &mut host, &waker, accept)?;
                require(host.ui.accepted.get()?, "License was not accepted")?;
                let install = host.ui.primary.node();
                click(&mut tree, &mut host, &waker, install)?;
                require(
                    matches!(host.page, Page::PreviewProgress { .. }),
                    "Licensed preview did not start",
                )?;
                Ok(())
            })())
        })
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}
