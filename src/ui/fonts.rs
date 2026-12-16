use crate::home;
use eframe::egui::{self, FontData, FontDefinitions, FontFamily, FontId};
use std::fs;

pub fn semibold_family() -> FontFamily {
    FontFamily::Name("semibold".into())
}

pub fn bold_family() -> FontFamily {
    FontFamily::Name("bold".into())
}

pub fn regular(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

pub fn semibold(size: f32) -> FontId {
    FontId::new(size, semibold_family())
}

pub fn bold(size: f32) -> FontId {
    FontId::new(size, bold_family())
}

pub fn mono(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}

/// Load crisp Windows 11 Segoe UI Variable / Segoe UI weights + Cascadia Mono / Consolas.
pub fn configure(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let dir = home("SystemRoot").join("Fonts");

    let mut load = |key: &str, candidates: &[&str]| -> bool {
        for name in candidates {
            if let Ok(bytes) = fs::read(dir.join(name)) {
                fonts
                    .font_data
                    .insert(key.into(), FontData::from_owned(bytes).into());
                return true;
            }
        }
        false
    };

    let has_reg = load("ui_reg", &["SegUIVar.ttf", "segoeui.ttf"]);
    let has_semi = load("ui_semi", &["seguisb.ttf", "SegUIVar.ttf", "segoeui.ttf"]);
    let has_bold = load("ui_bold", &["segoeuib.ttf", "seguisb.ttf", "segoeui.ttf"]);
    let has_mono = load(
        "ui_mono",
        &["CascadiaMono.ttf", "CascadiaCode.ttf", "consola.ttf"],
    );

    if has_reg {
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "ui_reg".into());
    }

    let mut semi_list = fonts
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    if has_semi {
        semi_list.insert(0, "ui_semi".into());
    }
    fonts.families.insert(semibold_family(), semi_list);

    let mut bold_list = fonts
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    if has_bold {
        bold_list.insert(0, "ui_bold".into());
    }
    fonts.families.insert(bold_family(), bold_list);

    if has_mono {
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "ui_mono".into());
    }

    ctx.set_fonts(fonts);
}
