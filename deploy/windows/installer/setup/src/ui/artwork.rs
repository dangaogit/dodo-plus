//! Brand mark and native vector artwork for the Dodo Plus setup header.

use oxiview::{
    Color, CornerRadii, PixelSize, Point, ReactiveError, Rect, RgbaImage, UiError, View, effect,
    node,
    style::{
        Alignment, ContentAlignment, LayoutPatch, Length::Points, Overflow, StylePatch,
        linear::LinearPalette,
    },
    window::{BezierPath, Brush, ColorStop, Error, FillRule, PathCommand, Primitive, StrokeStyle},
};
use std::{io::Cursor, sync::OnceLock};

const BRAND_PNG: &[u8] = include_bytes!("../../../../../../crates/dodo-ui/assets/brand-64.png");

fn brand_logo_image() -> Option<RgbaImage> {
    static CACHE: OnceLock<Option<RgbaImage>> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            let mut reader = png::Decoder::new(Cursor::new(BRAND_PNG)).read_info().ok()?;
            let mut rgba = vec![0; 64 * 64 * 4];
            let frame = reader.next_frame(&mut rgba).ok()?;
            if (frame.width, frame.height, frame.color_type, frame.bit_depth)
                != (64, 64, png::ColorType::Rgba, png::BitDepth::Eight)
            {
                return None;
            }
            RgbaImage::new(
                PixelSize {
                    width: frame.width,
                    height: frame.height,
                },
                rgba,
            )
            .ok()
        })
        .clone()
}

fn drawing(width: f64, height: f64, paint: impl Fn(bool) -> Vec<Primitive> + 'static) -> View {
    node()
        .style_patch(StylePatch {
            layout: LayoutPatch::fixed().size(Points(width), Points(height)),
            overflow: Some(Overflow::Clip),
            hit_test: Some(false),
            ..StylePatch::default()
        })
        .on_setup(move |tree, id| {
            let preferences = tree.preference_signals();
            let sender = tree.scoped_command_sender(id)?;
            effect(move || {
                sender
                    .set_content(id, paint(preferences.is_dark()?))
                    .map_err(|error| ReactiveError::User(error.to_string()))
            })
            .map_err(|error| UiError::View(error.to_string()))?;
            Ok(())
        })
}

fn mix(a: Color, b: Color, t: f32) -> Color {
    let from = a.to_srgb();
    let to = b.to_srgb();
    Color::from_srgb(std::array::from_fn(|i| from[i] + (to[i] - from[i]) * t))
}

fn alpha(color: Color, opacity: f32) -> Color {
    let [r, g, b, _] = color.to_srgb();
    Color::from_srgb([r, g, b, opacity])
}

fn path(data: &str) -> Result<BezierPath, Error> {
    BezierPath::from_svg_path(data).map_err(|error| Error::Application(error.to_string()))
}

fn line(path: &BezierPath, width: f64, ink: Color) -> Primitive {
    Primitive::StrokePath(path.clone(), StrokeStyle::round(width), Brush::Solid(ink))
}

fn surface(path: &BezierPath, color: Color) -> Primitive {
    Primitive::FillPath(path.clone(), FillRule::NonZero, Brush::Solid(color))
}

pub(super) fn mark(accent: Color) -> Result<View, Error> {
    if let Some(logo) = brand_logo_image() {
        return Ok(node()
            .style_patch(StylePatch::layout(LayoutPatch {
                align_items: Some(Alignment::Center),
                justify_content: Some(ContentAlignment::Center),
                ..LayoutPatch::fixed().size(Points(40.), Points(40.))
            }))
            .child(oxiview::image(logo).intrinsic_scale(64.0 / 40.0).into()));
    }
    let title = path("M18 14H28")?;
    let tile = Rect::new(0.5, 0.5, 39.5, 39.5);
    let back = Rect::new(9., 13., 25., 29.);
    let front = Rect::new(15., 10., 31., 26.);
    let edge = CornerRadii::uniform(8.);
    let corner = CornerRadii::uniform(3.);
    Ok(drawing(40., 40., move |dark| {
        let p = LinearPalette::for_dark(dark);
        let blue = if dark {
            mix(accent, p.on_accent, 0.3)
        } else {
            accent
        };
        let tint = |amount| Brush::Solid(mix(p.elevated, blue, amount));
        vec![
            Primitive::Fill(tile, edge, tint(0.065)),
            Primitive::Stroke(tile, edge, 1., tint(0.23)),
            Primitive::Fill(back, corner, tint(0.35)),
            Primitive::Stroke(back, corner, 1.25, Brush::Solid(blue)),
            Primitive::Fill(front, corner, Brush::Solid(alpha(blue, 0.94))),
            line(&title, 2., mix(blue, p.on_accent, 0.65)),
        ]
    }))
}

fn grid() -> Result<BezierPath, Error> {
    let mut commands = Vec::with_capacity(22 * 10 * 2);
    for x in (2..220).step_by(10) {
        for y in (12..104).step_by(10) {
            commands.push(PathCommand::MoveTo(Point::new(f64::from(x), f64::from(y))));
            commands.push(PathCommand::LineTo(Point::new(
                f64::from(x) + 0.01,
                f64::from(y),
            )));
        }
    }
    BezierPath::new(commands).map_err(|error| Error::Application(error.to_string()))
}

fn dots(grid: &BezierPath, color: Color) -> Primitive {
    let fade = Brush::LinearGradient(
        Point::new(0., 0.),
        Point::new(46., 0.),
        vec![
            ColorStop {
                position: 0.,
                color: alpha(color, 0.),
            },
            ColorStop {
                position: 1.,
                color,
            },
        ],
    );
    Primitive::StrokePath(grid.clone(), StrokeStyle::round(1.65), fade)
}

pub(super) fn illustration(accent: Color) -> Result<View, Error> {
    let field = grid()?;
    let back =
        path("M68 20 Q68 16 72 15 L148 -1 Q152 -2 152 2 V46 Q152 50 148 51 L72 66 Q68 67 68 63 Z")?;
    let caption = path("M74 23 L102 17")?;
    let middle =
        path("M94 32 Q94 28 98 27 L178 10 Q182 9 182 13 V59 Q182 63 178 64 L98 80 Q94 81 94 77 Z")?;
    let toolbar = path("M94 32 Q94 28 98 27 L178 10 Q182 9 182 13 V17 Q182 20 178 21 L94 38 Z")?;
    let controls = path("M102 31.5 h0.1 M107 30.5 h0.1")?;
    let front = path(
        "M122 45 Q122 42 126 41 L202 25 Q206 24 206 28 V68 Q206 72 202 73 L126 89 Q122 90 122 86 Z",
    )?;
    let title = path("M130 51 L170 42.5")?;
    let panel = path(
        "M130 60 Q130 58 132 57.5 L196 44 Q198 43.5 198 45.5 V61 Q198 63 196 63.5 L132 77 Q130 77.5 130 75.5 Z",
    )?;
    Ok(drawing(220., 104., move |dark| {
        let p = LinearPalette::for_dark(dark);
        let ink = mix(accent, p.on_accent, if dark { 0.30 } else { 0.12 });
        let wash = |strength| mix(p.elevated, ink, strength);
        vec![
            dots(&field, mix(p.border_subtle, ink, 0.09)),
            surface(&back, alpha(wash(0.09), 0.65)),
            line(&back, 0.85, wash(0.31)),
            line(&caption, 1.25, wash(0.35)),
            surface(&middle, alpha(p.elevated, 0.8)),
            surface(&toolbar, wash(0.105)),
            line(&middle, 0.9, wash(0.47)),
            line(&controls, 2.8, wash(0.5)),
            surface(&front, alpha(p.elevated, 0.94)),
            line(&front, 1., wash(0.62)),
            line(&title, 1.8, wash(0.54)),
            surface(&panel, mix(p.elevated, p.container, 0.6)),
            line(&panel, 0.7, mix(p.border_subtle, ink, 0.10)),
        ]
    }))
}
