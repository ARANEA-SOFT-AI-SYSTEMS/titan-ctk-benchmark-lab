use eframe::egui;
use image::imageops::FilterType;
use image::DynamicImage;

pub const LOGO_BYTES: &[u8] = include_bytes!("../assets/logos/titan_logo.jpeg");

pub struct TitanBranding {
    pub emblem: Option<egui::TextureHandle>,
    pub full_logo: Option<egui::TextureHandle>,
}

fn crop_emblem(img: &DynamicImage) -> DynamicImage {
    let (w, h) = (img.width(), img.height());
    let side = ((h as f32) * 0.52).round() as u32;
    let side = side.min(w).min(h).max(1);
    let x = (w.saturating_sub(side)) / 2;
    let y = (((h as f32) * 0.11).round() as u32).min(h.saturating_sub(side));
    img.crop_imm(x, y, side, side)
}

fn crop_full_logo(img: &DynamicImage) -> DynamicImage {
    let (w, h) = (img.width(), img.height());
    let bx = (((w as f32) * 0.27).round() as u32).min(w.saturating_sub(1));
    let by = (((h as f32) * 0.08).round() as u32).min(h.saturating_sub(1));
    let bw = (((w as f32) * 0.46).round() as u32)
        .min(w.saturating_sub(bx))
        .max(1);
    let bh = (((h as f32) * 0.80).round() as u32)
        .min(h.saturating_sub(by))
        .max(1);
    img.crop_imm(bx, by, bw, bh)
}

fn to_color_image(img: &DynamicImage) -> egui::ColorImage {
    let rgba = img.to_rgba8();
    let size = [rgba.width() as usize, rgba.height() as usize];
    egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw())
}

pub fn load_window_icon() -> Option<egui::IconData> {
    let img = image::load_from_memory(LOGO_BYTES).ok()?;
    let icon_img = crop_emblem(&img).resize_exact(256, 256, FilterType::Lanczos3);
    let rgba = icon_img.to_rgba8();
    let (width, height) = rgba.dimensions();
    Some(egui::IconData {
        rgba: rgba.into_raw(),
        width,
        height,
    })
}

impl TitanBranding {
    pub fn load(ctx: &egui::Context) -> Self {
        let Ok(img) = image::load_from_memory(LOGO_BYTES) else {
            return Self {
                emblem: None,
                full_logo: None,
            };
        };

        let emblem_img = crop_emblem(&img).resize_exact(192, 192, FilterType::Lanczos3);
        let full_img = crop_full_logo(&img);

        let emblem = ctx.load_texture(
            "titan_emblem",
            to_color_image(&emblem_img),
            egui::TextureOptions::LINEAR,
        );
        let full_logo = ctx.load_texture(
            "titan_full_logo",
            to_color_image(&full_img),
            egui::TextureOptions::LINEAR,
        );

        Self {
            emblem: Some(emblem),
            full_logo: Some(full_logo),
        }
    }
}
