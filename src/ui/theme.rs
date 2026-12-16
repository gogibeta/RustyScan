use eframe::egui::{self, vec2, Color32, Stroke, Visuals};
use std::cell::Cell;

thread_local! {
    static LIGHT_MODE: Cell<bool> = const { Cell::new(false) };
}

pub fn is_light() -> bool {
    LIGHT_MODE.with(|v| v.get())
}

#[derive(Clone, Copy)]
pub struct Tokens {
    pub bg_canvas: Color32,
    pub bg_sidebar: Color32,
    pub bg_surface: Color32,
    pub bg_surface_hover: Color32,
    pub bg_elevated: Color32,
    pub border_subtle: Color32,
    pub border_strong: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub text_muted: Color32,
    pub accent: Color32,
    pub accent_soft: Color32,
    pub accent_fg: Color32,
    pub success: Color32,
    pub success_soft: Color32,
    pub warning: Color32,
    pub warning_soft: Color32,
    pub danger: Color32,
    pub danger_soft: Color32,
    pub info: Color32,
    pub info_soft: Color32,
}

const fn hex(v: u32) -> Color32 {
    Color32::from_rgb(
        ((v >> 16) & 0xFF) as u8,
        ((v >> 8) & 0xFF) as u8,
        (v & 0xFF) as u8,
    )
}

/// Disciplined native Windows utility palette with WCAG AA+ text contrast in Light and Dark.
pub fn tokens() -> Tokens {
    if is_light() {
        Tokens {
            bg_canvas: hex(0xF3F5F8),
            bg_sidebar: hex(0xFAFBFC),
            bg_surface: hex(0xFFFFFF),
            bg_surface_hover: hex(0xF1F5F9),
            bg_elevated: hex(0xEDF1F6),
            border_subtle: hex(0xDCE3EC),
            border_strong: hex(0xBAC6D6),
            text_primary: hex(0x111827),
            text_secondary: hex(0x374151),
            text_muted: hex(0x5B6778),
            accent: hex(0x0F6CBD),
            accent_soft: hex(0xE6F1FB),
            accent_fg: hex(0xFFFFFF),
            success: hex(0x0E7A5F),
            success_soft: hex(0xE3F6F0),
            warning: hex(0x9A5200),
            warning_soft: hex(0xFEF3DC),
            danger: hex(0xC42B1C),
            danger_soft: hex(0xFDE8E6),
            info: hex(0x1D5FB8),
            info_soft: hex(0xE8F0FC),
        }
    } else {
        Tokens {
            bg_canvas: hex(0x14171D),
            bg_sidebar: hex(0x191D25),
            bg_surface: hex(0x1E232D),
            bg_surface_hover: hex(0x262D3A),
            bg_elevated: hex(0x252B37),
            border_subtle: hex(0x2F3746),
            border_strong: hex(0x434E63),
            text_primary: hex(0xF3F6FA),
            text_secondary: hex(0xB8C2D1),
            text_muted: hex(0x8895A8),
            accent: hex(0x4CC2FF),
            accent_soft: Color32::from_rgba_unmultiplied(76, 194, 255, 28),
            accent_fg: hex(0x0D1117),
            success: hex(0x3DD6A4),
            success_soft: Color32::from_rgba_unmultiplied(61, 214, 164, 26),
            warning: hex(0xF5BD4F),
            warning_soft: Color32::from_rgba_unmultiplied(245, 189, 79, 26),
            danger: hex(0xFF7B72),
            danger_soft: Color32::from_rgba_unmultiplied(255, 123, 114, 28),
            info: hex(0x79B8FF),
            info_soft: Color32::from_rgba_unmultiplied(121, 184, 255, 26),
        }
    }
}

/// Apply native Windows utility visuals and sync Win11 DWM immersive dark titlebar.
pub fn apply(ctx: &egui::Context, light: bool) {
    LIGHT_MODE.with(|v| v.set(light));
    ctx.set_theme(if light {
        egui::ThemePreference::Light
    } else {
        egui::ThemePreference::Dark
    });

    let t = tokens();
    let mut style = (*ctx.style()).clone();
    style.visuals = if light {
        Visuals::light()
    } else {
        Visuals::dark()
    };
    style.visuals.override_text_color = Some(t.text_primary);
    style.visuals.panel_fill = t.bg_canvas;
    style.visuals.window_fill = t.bg_surface;
    style.visuals.extreme_bg_color = t.bg_sidebar;
    style.visuals.selection.bg_fill = t.accent_soft;
    style.visuals.selection.stroke = Stroke::new(1.5_f32, t.accent);
    style.visuals.widgets.noninteractive.bg_fill = t.bg_surface;
    style.visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, t.border_subtle);
    style.visuals.widgets.inactive.bg_fill = t.bg_elevated;
    style.visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, t.border_subtle);
    style.visuals.widgets.hovered.bg_fill = t.bg_surface_hover;
    style.visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, t.border_strong);
    style.visuals.widgets.active.bg_fill = t.accent_soft;
    style.visuals.widgets.active.bg_stroke = Stroke::new(1.5_f32, t.accent);
    style.visuals.hyperlink_color = t.accent;
    style.spacing.item_spacing = vec2(8.0, 6.0);
    style.spacing.button_padding = vec2(12.0, 6.0);
    style
        .text_styles
        .insert(egui::TextStyle::Body, egui::FontId::proportional(13.5));
    style
        .text_styles
        .insert(egui::TextStyle::Button, egui::FontId::proportional(13.0));
    style
        .text_styles
        .insert(egui::TextStyle::Monospace, egui::FontId::monospace(12.0));
    ctx.set_style(style);

    sync_win11_titlebar(!light);
}

fn sync_win11_titlebar(dark: bool) {
    use windows_sys::Win32::{
        Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE},
        UI::WindowsAndMessaging::FindWindowW,
    };
    unsafe {
        let title = crate::wide("RustyScan".as_ref());
        let hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
        if !hwnd.is_null() {
            let val: i32 = if dark { 1 } else { 0 };
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
                (&val as *const i32).cast(),
                std::mem::size_of::<i32>() as u32,
            );
        }
    }
}
