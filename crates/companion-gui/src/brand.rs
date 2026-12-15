//! The abstract app mark and the original-source artwork as a separate editorial plate.
use egui::{
    Align2, Color32, FontId, Id, Image, Painter, Rect, Sense, Shape, Stroke, TextureHandle,
    TextureOptions, Ui, pos2, vec2,
};

use crate::ui_kit::Palette;

pub(crate) const ICON: &[u8] = include_bytes!("../assets/noise-key-logo.png");

fn orbit(center: egui::Pos2, radius: f32, degree: f32) -> egui::Pos2 {
    center + egui::Vec2::angled(degree.to_radians()) * radius
}

fn glyph(painter: &Painter, rect: Rect, ink: Color32, gold: Color32) {
    let unit = rect.width() / 100.0;
    let pt = |x, y| rect.min + vec2(x, y) * unit;
    let center = pt(50.0, 50.0);
    let ring = (0..=52)
        .map(|i| orbit(center, 36.0 * unit, -35.0 + i as f32 * 5.0))
        .collect();
    painter.add(Shape::line(ring, Stroke::new((2.35 * unit).max(0.7), ink)));
    painter.add(Shape::convex_polygon(
        vec![
            pt(22.0, 76.0),
            pt(47.0, 29.0),
            pt(57.0, 25.0),
            pt(68.0, 30.0),
            pt(88.0, 44.0),
            pt(54.0, 65.0),
        ],
        ink,
        Stroke::NONE,
    ));
    painter.add(Shape::convex_polygon(
        vec![pt(43.0, 78.0), pt(61.0, 62.0), pt(75.0, 66.0)],
        ink,
        Stroke::NONE,
    ));
    painter.circle_filled(pt(65.0, 39.0), 3.4 * unit, gold);
}

pub fn mark(ui: &mut Ui, p: Palette) {
    let (r, _) = ui.allocate_exact_size(vec2(34.0, 34.0), Sense::hover());
    glyph(ui.painter(), r, p.text_primary, p.accent_fg);
}

const ART: &[u8] = include_bytes!("../assets/noise-key-chick-cutout.png");

fn illustration(ui: &Ui) -> Option<TextureHandle> {
    let ctx = ui.ctx();
    let key = Id::unique("noise-key-archival-plate");
    if let Some(texture) = ctx.data_mut(|data| data.get_temp::<TextureHandle>(key)) {
        return Some(texture);
    }
    let image = image::load_from_memory_with_format(ART, image::ImageFormat::Png)
        .ok()?
        .into_rgba8();
    let pixels = egui::ColorImage::from_rgba_unmultiplied(
        [image.width() as usize, image.height() as usize],
        image.as_raw(),
    );
    let texture = ctx.load_texture("Noise Key artwork", pixels, TextureOptions::LINEAR);
    ctx.data_mut(|data| data.insert_temp(key, texture.clone()));
    Some(texture)
}

fn mix(from: Color32, to: Color32, fraction: f32) -> Color32 {
    let t = fraction.clamp(0.0, 1.0);
    let channel = |a: u8, b: u8| (a as f32 + (b as f32 - a as f32) * t).round() as u8;
    Color32::from_rgb(
        channel(from.r(), to.r()),
        channel(from.g(), to.g()),
        channel(from.b(), to.b()),
    )
}

fn wash_color(dark: bool, x: f32, y: f32, focal: f32) -> Color32 {
    let (base, spot, edge) = if dark {
        (
            Color32::from_rgb(28, 26, 24),
            Color32::from_rgb(64, 44, 29),
            Color32::from_rgb(41, 33, 27),
        )
    } else {
        (
            Color32::from_rgb(248, 242, 232),
            Color32::from_rgb(237, 214, 178),
            Color32::from_rgb(246, 233, 213),
        )
    };
    let dx = (x - focal) / 0.23;
    let dy = (y - 0.53) / 0.65;
    let glow = 0.74 * (-(dx * dx + dy * dy) * 1.45).exp();
    mix(mix(base, edge, y.powi(5) * 0.20), spot, glow)
}

/// A small fixed mesh and a drafting grid, confined to the header. The wash
/// is static. It does not need a texture, shader pass or animation timer.
pub fn header_backdrop(ui: &Ui, header: Rect, art_area: Rect, p: Palette) {
    let painter = ui.painter_at(header);
    let focal = ((art_area.right() - art_area.height() * 0.53 - header.left()) / header.width())
        .clamp(0.68, 0.93);
    const COLS: u32 = 22;
    const ROWS: u32 = 7;
    let mut mesh = egui::Mesh::default();
    for row in 0..=ROWS {
        let y = row as f32 / ROWS as f32;
        for col in 0..=COLS {
            let x = col as f32 / COLS as f32;
            mesh.colored_vertex(
                header.min + vec2(header.width() * x, header.height() * y),
                wash_color(p.dark, x, y, focal),
            );
        }
    }
    for row in 0..ROWS {
        for col in 0..COLS {
            let a = row * (COLS + 1) + col;
            let b = a + COLS + 1;
            mesh.add_triangle(a, a + 1, b);
            mesh.add_triangle(b, a + 1, b + 1);
        }
    }
    painter.add(Shape::mesh(mesh));

    let spacing = 40.0;
    let (ink, strength) = if p.dark {
        ([199, 169, 137], 23.0)
    } else {
        ([145, 117, 83], 28.0)
    };
    let stroke = |fraction: f32| {
        let intensity = (1.0 - fraction / 0.83).clamp(0.0, 1.0).powi(2) * strength;
        Stroke::new(
            1.0,
            Color32::from_rgba_unmultiplied(ink[0], ink[1], ink[2], intensity.round() as u8),
        )
    };
    let count = ((header.width() - 1.0) / spacing).ceil() as u32;
    for col in 1..count {
        let start = col as f32 * spacing;
        let line = stroke(start / header.width());
        if line.color.a() > 0 {
            let x = header.left() + start;
            painter.line_segment([pos2(x, header.top()), pos2(x, header.bottom())], line);
        }
    }
    // Weighted segments make the horizontal grid vanish under the plate too.
    let mut lines = egui::Mesh::default();
    let mut y = header.top() + spacing - 6.0;
    while y < header.bottom() {
        let start = lines.vertices.len() as u32;
        for i in 0..=COLS {
            let u = i as f32 / COLS as f32;
            let pos = pos2(header.left() + u * header.width(), y);
            let ink = stroke(u).color;
            lines.colored_vertex(pos - vec2(0.0, 0.5), ink);
            lines.colored_vertex(pos + vec2(0.0, 0.5), ink);
            if i > 0 {
                let a = start + (i - 1) * 2;
                lines.add_triangle(a, a + 1, a + 2);
                lines.add_triangle(a + 2, a + 1, a + 3);
            }
        }
        y += spacing;
    }
    painter.add(Shape::mesh(lines));
}

/// Decorative, noninteractive and independent of the device state.
pub fn plate(ui: &Ui, r: Rect, p: Palette, progress: f32) {
    let Some(texture) = illustration(ui) else {
        return;
    };
    let source = texture.size_vec2();
    let scale = ((r.width() - 6.0) / source.x).min(r.height() / source.y);
    if scale <= 0.0 {
        return;
    }
    let size = source * scale;
    let center = pos2(r.right() - size.x * 0.5 - 2.0, r.center().y);
    let art = Rect::from_center_size(center, size);
    let painter = ui.painter_at(r);
    // The registration circle follows the geometry of the supplied print.
    // The alpha-masked crop itself retains the printed lines crossing the chick.
    let brass = if p.dark {
        Color32::from_rgba_unmultiplied(223, 170, 92, 74)
    } else {
        Color32::from_rgba_unmultiplied(142, 98, 47, 86)
    };
    let hairline = Stroke::new(1.0, brass);
    let track = art.min + vec2(362.0, 304.0) * scale;
    let radius = 293.0 * scale;
    painter.circle_stroke(track, radius, hairline);
    painter.line_segment(
        [pos2(track.x, art.top()), pos2(track.x, art.bottom())],
        Stroke::new(1.0, brass.gamma_multiply(0.66)),
    );
    painter.line_segment(
        [pos2(art.left(), track.y), pos2(art.right(), track.y)],
        Stroke::new(1.0, brass.gamma_multiply(0.66)),
    );
    let datum = pos2(r.left() + 7.0, center.y);
    if art.left() - datum.x > 62.0 {
        let pin = pos2(art.left(), center.y);
        painter.line_segment([datum, pin], hairline);
        painter.circle_filled(datum.lerp(pin, 0.14 + 0.12 * progress), 1.5, p.accent_fg);
        painter.text(
            datum - vec2(0.0, 11.0),
            Align2::LEFT_BOTTOM,
            "PLATE 01",
            FontId::monospace(9.5),
            p.text_muted,
        );
    }
    Image::new((texture.id(), size)).paint_at(ui, art);
}
