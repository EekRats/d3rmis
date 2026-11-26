//! Dark Bauhaus: near-black ground, warm paper text, the three primaries,
//! the three primitives, square corners, a strict grid.

use eframe::egui::{
    self, Align2, Color32, FontData, FontDefinitions, FontFamily, FontId, Painter, Pos2, Rect, Shape, Stroke,
    StrokeKind, TextFormat, Vec2, text::LayoutJob,
};
use std::sync::Arc;

pub const BG: Color32 = Color32::from_rgb(0x12, 0x12, 0x11);
pub const SURFACE: Color32 = Color32::from_rgb(0x1c, 0x1b, 0x19);
pub const RULE: Color32 = Color32::from_rgb(0x34, 0x32, 0x2e);
pub const DIM: Color32 = Color32::from_rgb(0x8c, 0x86, 0x7b);
pub const PAPER: Color32 = Color32::from_rgb(0xec, 0xe5, 0xd5);
pub const RED: Color32 = Color32::from_rgb(0xd4, 0x3a, 0x2a);
pub const YELLOW: Color32 = Color32::from_rgb(0xf1, 0xb5, 0x2b);
pub const BLUE: Color32 = Color32::from_rgb(0x2a, 0x5b, 0xb0);

pub fn install(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::empty();
    for (name, bytes) in [
        ("medium", &include_bytes!("../assets/Montserrat-Medium.otf")[..]),
        ("bold", &include_bytes!("../assets/Montserrat-Bold.otf")[..]),
        ("black", &include_bytes!("../assets/Montserrat-Black.otf")[..]),
    ] {
        fonts.font_data.insert(name.into(), Arc::new(FontData::from_static(bytes)));
    }
    fonts.families.insert(FontFamily::Proportional, vec!["medium".into()]);
    fonts.families.insert(FontFamily::Monospace, vec!["medium".into()]);
    fonts.families.insert(FontFamily::Name("bold".into()), vec!["bold".into()]);
    fonts.families.insert(FontFamily::Name("black".into()), vec!["black".into()]);
    ctx.set_fonts(fonts);

    ctx.set_visuals(egui::Visuals {
        panel_fill: BG,
        window_fill: BG,
        extreme_bg_color: SURFACE,
        ..egui::Visuals::dark()
    });
}

pub fn medium(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

pub fn bold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("bold".into()))
}

pub fn black(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("black".into()))
}

/// Draw text with tracking; returns the occupied rect.
pub fn text(p: &Painter, pos: Pos2, anchor: Align2, s: &str, font: FontId, color: Color32, tracking: f32) -> Rect {
    let mut job = LayoutJob::default();
    job.append(s, 0.0, TextFormat { font_id: font, color, extra_letter_spacing: tracking, ..Default::default() });
    let galley = p.layout_job(job);
    let rect = anchor.anchor_size(pos, galley.size());
    p.galley(rect.min, galley, color);
    rect
}

pub fn text_width(p: &Painter, s: &str, font: FontId) -> f32 {
    p.layout_no_wrap(s.to_owned(), font, PAPER).size().x
}

/// Shorten from the start ("…/very/long/path") to fit `max` points.
pub fn elide_start(p: &Painter, s: &str, font: &FontId, max: f32) -> String {
    if text_width(p, s, font.clone()) <= max {
        return s.to_owned();
    }
    let chars: Vec<char> = s.chars().collect();
    for skip in 1..chars.len() {
        let candidate: String = std::iter::once('…').chain(chars[skip..].iter().copied()).collect();
        if text_width(p, &candidate, font.clone()) <= max {
            return candidate;
        }
    }
    "…".into()
}

/// Shorten from the end ("message tha…") to fit `max` points.
pub fn elide_end(p: &Painter, s: &str, font: &FontId, max: f32) -> String {
    if text_width(p, s, font.clone()) <= max {
        return s.to_owned();
    }
    let chars: Vec<char> = s.chars().collect();
    for keep in (0..chars.len()).rev() {
        let candidate: String = chars[..keep].iter().copied().chain(std::iter::once('…')).collect();
        if text_width(p, &candidate, font.clone()) <= max {
            return candidate;
        }
    }
    "…".into()
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Primitive {
    Circle,
    Square,
    Triangle,
}

/// One of the three primitives, centred in `r`, filled or outlined.
pub fn primitive(p: &Painter, kind: Primitive, r: Rect, fill: Option<Color32>, outline: Stroke) {
    let c = r.center();
    let h = r.width().min(r.height()) / 2.0;
    match kind {
        Primitive::Circle => {
            match fill {
                Some(f) => p.circle_filled(c, h, f),
                None => p.circle_stroke(c, h - outline.width / 2.0, outline),
            };
        }
        Primitive::Square => {
            let sq = Rect::from_center_size(c, Vec2::splat(2.0 * h));
            match fill {
                Some(f) => p.rect_filled(sq, 0.0, f),
                None => p.rect_stroke(sq, 0.0, outline, StrokeKind::Inside),
            };
        }
        Primitive::Triangle => {
            let pts = vec![Pos2::new(c.x, c.y - h), Pos2::new(c.x + h, c.y + h), Pos2::new(c.x - h, c.y + h)];
            match fill {
                Some(f) => p.add(Shape::convex_polygon(pts, f, Stroke::NONE)),
                None => p.add(Shape::closed_line(pts, outline)),
            };
        }
    }
}

/// 64x64 window icon: the three primitives on black.
pub fn icon() -> egui::IconData {
    const N: usize = 64;
    let mut rgba = vec![0u8; N * N * 4];
    for y in 0..N {
        for x in 0..N {
            let (fx, fy) = (x as f32 + 0.5, y as f32 + 0.5);
            let c = if (fx - 20.0).powi(2) + (fy - 20.0).powi(2) <= 14.0f32.powi(2) {
                RED
            } else if (36.0..60.0).contains(&fx) && (4.0..28.0).contains(&fy) {
                YELLOW
            } else if (34.0..60.0).contains(&fy) && (fx - 32.0).abs() <= (fy - 34.0) * 0.55 + 0.5 {
                BLUE
            } else {
                BG
            };
            rgba[(y * N + x) * 4..][..4].copy_from_slice(&[c.r(), c.g(), c.b(), 255]);
        }
    }
    egui::IconData { rgba, width: N as u32, height: N as u32 }
}
