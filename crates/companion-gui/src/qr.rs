//! QR code rendering (`egui::ColorImage`), private PNG export (`craft-png` + `craft-atomic`),
//! and QR image decoding (`image` + `rqrr`) for `otpauth://` and `opensk-pair://` URIs.

use std::path::Path;

use anyhow::{Result, anyhow, bail};
use craft_atomic::{NewFilePermissions, WriteOptions};
use qrcode::{Color, QrCode};

/// Encodes `payload` into an RGBA8 pixel buffer + `(width, height)` suitable for both
/// `egui::ColorImage` textures and `craft_png::write_8bit`.
pub fn render_qr_rgba(payload: &str, module_px: usize, quiet_modules: usize) -> Result<(u32, u32, Vec<u8>)> {
    let code = QrCode::new(payload.as_bytes()).map_err(|e| anyhow!("QR encode failed: {e}"))?;
    let w = code.width();
    let total_modules = w + quiet_modules * 2;
    let dim = total_modules * module_px;
    let mut rgba = vec![255u8; dim * dim * 4];

    for my in 0..w {
        for mx in 0..w {
            if code[(mx, my)] == Color::Dark {
                let x0 = (mx + quiet_modules) * module_px;
                let y0 = (my + quiet_modules) * module_px;
                for dy in 0..module_px {
                    for dx in 0..module_px {
                        let idx = ((y0 + dy) * dim + (x0 + dx)) * 4;
                        rgba[idx] = 16;
                        rgba[idx + 1] = 18;
                        rgba[idx + 2] = 24;
                        rgba[idx + 3] = 255;
                    }
                }
            }
        }
    }
    Ok((dim as u32, dim as u32, rgba))
}

/// Renders `payload` as a crisp `egui::ColorImage`.
pub fn render_qr_color_image(payload: &str) -> Result<egui::ColorImage> {
    let (w, h, rgba) = render_qr_rgba(payload, 6, 4)?;
    Ok(egui::ColorImage::from_rgba_unmultiplied(
        [w as usize, h as usize],
        &rgba,
    ))
}

/// Exports `payload` as an 8-bit PNG using `craft-png` and saves it atomically (`0600`) via `craft-atomic`.
pub fn export_qr_png(payload: &str, path: &Path) -> Result<()> {
    let (w, h, rgba) = render_qr_rgba(payload, 10, 4)?;
    let mut png_bytes = Vec::new();
    craft_png::write_8bit(&mut png_bytes, w, h, craft_png::Layout::Rgba, &rgba)
        .map_err(|e| anyhow!("PNG encode failed: {e}"))?;
    let opts = WriteOptions::default().with_new_file_permissions(NewFilePermissions::Private);
    opts.atomic_write(path, &png_bytes)
        .map_err(|e| anyhow!("Atomic save failed: {e}"))?;
    Ok(())
}

/// Decodes the first QR code found inside a PNG/JPEG/WebP image file.
pub fn decode_qr_from_image(path: &Path) -> Result<String> {
    let img = image::open(path)
        .map_err(|e| anyhow!("Failed to open image {}: {e}", path.display()))?
        .to_luma8();
    let mut prepared = rqrr::PreparedImage::prepare(img);
    let grids = prepared.detect_grids();
    for grid in grids {
        if let Ok((_meta, content)) = grid.decode() {
            return Ok(content);
        }
    }
    bail!("No readable QR code found in {}", path.display())
}

#[cfg(test)]
mod tests {
    use super::{decode_qr_from_image, export_qr_png, render_qr_rgba};

    #[test]
    fn qr_png_export_and_decode_roundtrip() {
        let uri = "otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub";
        let (w, h, rgba) = render_qr_rgba(uri, 4, 4).unwrap();
        assert_eq!(w, h);
        assert_eq!(rgba.len(), (w * h * 4) as usize);

        let path = std::env::temp_dir().join(format!("opensk-qr-test-{}.png", std::process::id()));
        export_qr_png(uri, &path).unwrap();
        let decoded = decode_qr_from_image(&path).unwrap();
        assert_eq!(decoded, uri);
        let _ = std::fs::remove_file(&path);
    }
}
