//! Pure-Rust 2D Scene primitive builders for the 30-second throughput chart and datapath progress gauges.

use oxiview::base::{Color, CornerRadii, Point, Rect, Size};
use oxiview::style::linear::LinearPalette;
use oxiview::window::{
    BezierPath, Brush, FillRule, PathCommand, Primitive, StrokeCap, StrokeJoin, StrokeStyle,
};

fn with_alpha(color: Color, alpha: f32) -> Color {
    let [r, g, b, _] = color.to_srgb();
    Color::from_srgb([r, g, b, alpha])
}

/// Draws the 30-second rolling DL/UL dual area+line throughput graph as `Primitive`s.
pub fn throughput_primitives(
    size: Size,
    dl: &[f64],
    ul: &[f64],
    connected: bool,
    dark: bool,
) -> Vec<Primitive> {
    let mut prims = Vec::with_capacity(8);
    let width = size.width().max(1.0);
    let height = size.height().max(1.0);
    let palette = LinearPalette::for_dark(dark);

    // Subtle horizontal gridlines (25%, 50%, 75%)
    let grid_color = with_alpha(palette.border_subtle, 0.55);
    for frac in [0.25, 0.5, 0.75] {
        let y = (height * frac).round();
        if let Ok(line) = BezierPath::new(vec![
            PathCommand::MoveTo(Point::new(0.0, y)),
            PathCommand::LineTo(Point::new(width, y)),
        ]) {
            prims.push(Primitive::StrokePath(
                line,
                StrokeStyle::new(1.0),
                Brush::Solid(grid_color),
            ));
        }
    }

    if !connected || (dl.is_empty() && ul.is_empty()) {
        return prims;
    }

    let max_val = dl
        .iter()
        .chain(ul.iter())
        .copied()
        .fold(10.0_f64, f64::max)
        * 1.15;

    let dl_stroke = palette.accent;
    let dl_fill = with_alpha(dl_stroke, if dark { 0.22 } else { 0.16 });
    let ul_stroke = palette.diff_add_accent;
    let ul_fill = with_alpha(ul_stroke, if dark { 0.20 } else { 0.14 });

    push_series(&mut prims, width, height, dl, max_val, dl_fill, dl_stroke);
    push_series(&mut prims, width, height, ul, max_val, ul_fill, ul_stroke);

    prims
}

fn push_series(
    prims: &mut Vec<Primitive>,
    width: f64,
    height: f64,
    data: &[f64],
    max_val: f64,
    fill_color: Color,
    stroke_color: Color,
) {
    if data.len() < 2 {
        return;
    }
    let pad_top = 8.0;
    let usable_h = (height - pad_top).max(1.0);
    let step_x = width / (data.len() - 1) as f64;

    let mut line_cmds = Vec::with_capacity(data.len());
    let mut area_cmds = Vec::with_capacity(data.len() + 3);
    area_cmds.push(PathCommand::MoveTo(Point::new(0.0, height)));

    for (idx, &val) in data.iter().enumerate() {
        let x = idx as f64 * step_x;
        let ratio = (val / max_val).clamp(0.0, 1.0);
        let y = height - ratio * usable_h;
        let pt = Point::new(x, y);
        if idx == 0 {
            line_cmds.push(PathCommand::MoveTo(pt));
        } else {
            line_cmds.push(PathCommand::LineTo(pt));
        }
        area_cmds.push(PathCommand::LineTo(pt));
    }
    area_cmds.push(PathCommand::LineTo(Point::new(width, height)));
    area_cmds.push(PathCommand::Close);

    if let Ok(area) = BezierPath::new(area_cmds) {
        prims.push(Primitive::FillPath(
            area,
            FillRule::NonZero,
            Brush::Solid(fill_color),
        ));
    }
    if let Ok(line) = BezierPath::new(line_cmds) {
        let style = StrokeStyle {
            width: 1.75,
            cap: StrokeCap::Round,
            join: StrokeJoin::Round,
            ..StrokeStyle::new(1.75)
        };
        prims.push(Primitive::StrokePath(line, style, Brush::Solid(stroke_color)));
    }
}

/// Visual tone for a datapath gauge bar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GaugeTone {
    Idle,
    Ok,
    Warn,
    Crit,
}

/// Draws a crisp rounded progress gauge bar in Linear Precision colors.
pub fn gauge_bar_primitives(size: Size, fraction: f64, tone: GaugeTone, dark: bool) -> Vec<Primitive> {
    let mut prims = Vec::with_capacity(2);
    let width = size.width().max(1.0);
    let height = size.height().max(1.0);
    let radius = height * 0.5;
    let palette = LinearPalette::for_dark(dark);

    // Track
    prims.push(Primitive::Fill(
        Rect::new(0.0, 0.0, width, height),
        CornerRadii::uniform(radius),
        Brush::Solid(palette.container),
    ));

    let pct = fraction.clamp(0.0, 1.0);
    let fill_w = (width * pct).max(if pct > 0.0 { height } else { 0.0 });
    if fill_w > 0.0 {
        let fill = match tone {
            GaugeTone::Crit => palette.error,
            GaugeTone::Warn => palette.warning_border,
            GaugeTone::Ok => palette.diff_add_accent,
            GaugeTone::Idle => palette.text_muted,
        };
        prims.push(Primitive::Fill(
            Rect::new(0.0, 0.0, fill_w.min(width), height),
            CornerRadii::uniform(radius),
            Brush::Solid(fill),
        ));
    }

    prims
}
