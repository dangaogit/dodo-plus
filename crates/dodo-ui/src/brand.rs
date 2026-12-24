//! Shared straight-sRGB artwork for the sidebar and macOS status item.
use oxiview::{PixelSize, RgbaImage};
use std::{io::Cursor, sync::OnceLock};

pub const PNG: &[u8] = include_bytes!("../assets/brand-64.png");

pub fn brand_logo_image() -> Option<RgbaImage> {
    static LOGO: OnceLock<Option<RgbaImage>> = OnceLock::new();
    LOGO.get_or_init(|| {
        let mut reader = png::Decoder::new(Cursor::new(PNG)).read_info().ok()?;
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

#[test]
fn brand_logo_image_has_transparent_corners() {
    let logo = brand_logo_image().expect("embedded RGBA logo");
    assert_eq!((logo.width(), logo.height()), (64, 64));
    for pixel in [0, 63, 63 * 64, 64 * 64 - 1] {
        assert_eq!(logo.pixels()[pixel * 4 + 3], 0);
    }
    assert!(logo.pixels().chunks_exact(4).any(|px| px[3] == 255));
}
