use super::{fonts, theme};
use eframe::egui::{
    self as e, vec2, Align, Color32, Layout, Pos2, Rect, RichText, Stroke, Ui, Vec2,
};

#[derive(Clone, Copy)]
pub enum BtnKind {
    Primary,
    Secondary,
    Danger,
}

pub fn text_reg(s: impl ToString, size: f32, c: Color32) -> RichText {
    RichText::new(s.to_string())
        .font(fonts::regular(size))
        .color(c)
}

pub fn text_semi(s: impl ToString, size: f32, c: Color32) -> RichText {
    RichText::new(s.to_string())
        .font(fonts::semibold(size))
        .color(c)
}

pub fn text_bold(s: impl ToString, size: f32, c: Color32) -> RichText {
    RichText::new(s.to_string())
        .font(fonts::bold(size))
        .color(c)
}

pub fn text_mono(s: impl ToString, size: f32, c: Color32) -> RichText {
    RichText::new(s.to_string())
        .font(fonts::mono(size))
        .color(c)
}

/// Clean, restrained native surface panel (1px border, compact padding).
pub fn card(ui: &mut Ui, f: impl FnOnce(&mut Ui)) {
    let t = theme::tokens();
    e::Frame::new()
        .fill(t.bg_surface)
        .corner_radius(8)
        .inner_margin(14)
        .stroke(Stroke::new(1.0_f32, t.border_subtle))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            f(ui);
        });
    ui.add_space(8.0);
}

pub fn button(ui: &mut Ui, label: &str, kind: BtnKind) -> bool {
    let t = theme::tokens();
    let (fill, fg, stroke) = match kind {
        BtnKind::Primary => (t.accent, t.accent_fg, Stroke::NONE),
        BtnKind::Secondary => (
            t.bg_elevated,
            t.text_primary,
            Stroke::new(1.0_f32, t.border_subtle),
        ),
        BtnKind::Danger => (
            t.danger_soft,
            t.danger,
            Stroke::new(1.0_f32, t.danger.gamma_multiply(0.45)),
        ),
    };
    ui.add(
        e::Button::new(text_semi(label, 13.0, fg))
            .fill(fill)
            .stroke(stroke)
            .min_size(vec2(72.0, 30.0))
            .corner_radius(6.0),
    )
    .on_hover_cursor(e::CursorIcon::PointingHand)
    .clicked()
}

pub fn compact_button(ui: &mut Ui, label: &str, kind: BtnKind) -> bool {
    let t = theme::tokens();
    let (fill, fg, stroke) = match kind {
        BtnKind::Primary => (t.accent, t.accent_fg, Stroke::NONE),
        BtnKind::Secondary => (
            t.bg_elevated,
            t.text_primary,
            Stroke::new(1.0_f32, t.border_subtle),
        ),
        BtnKind::Danger => (
            t.danger_soft,
            t.danger,
            Stroke::new(1.0_f32, t.danger.gamma_multiply(0.45)),
        ),
    };
    ui.add(
        e::Button::new(text_semi(label, 12.0, fg))
            .fill(fill)
            .stroke(stroke)
            .min_size(vec2(48.0, 24.0))
            .corner_radius(5.0),
    )
    .on_hover_cursor(e::CursorIcon::PointingHand)
    .clicked()
}

pub fn pill(ui: &mut Ui, label: &str, fg: Color32, bg: Color32) {
    e::Frame::new()
        .fill(bg)
        .corner_radius(5)
        .inner_margin(e::Margin::symmetric(7, 2))
        .show(ui, |u| {
            u.label(text_semi(label, 11.0, fg));
        });
}

/// Painted monochrome status indicator dot (avoids missing Unicode glyph boxes).
pub fn status_dot(ui: &mut Ui, color: Color32) {
    let (r, _) = ui.allocate_exact_size(vec2(10.0, 12.0), e::Sense::hover());
    ui.painter().circle_filled(r.center(), 4.0, color);
}

/// Painted vector chevron expand/collapse toggle (eliminates Unicode `▸`/`▾` tofu boxes).
pub fn chevron_button(ui: &mut Ui, expanded: bool, tooltip: &str) -> bool {
    let t = theme::tokens();
    let (rect, resp) = ui.allocate_exact_size(vec2(22.0, 22.0), e::Sense::click());
    let bg = if resp.hovered() || resp.has_focus() {
        t.bg_surface_hover
    } else {
        Color32::TRANSPARENT
    };
    let p = ui.painter();
    if bg != Color32::TRANSPARENT {
        p.rect_filled(rect, 4.0, bg);
    }
    if resp.has_focus() {
        p.rect_stroke(
            rect,
            4.0,
            Stroke::new(1.2_f32, t.accent),
            e::StrokeKind::Inside,
        );
    }
    let c = rect.center();
    let color = if resp.hovered() {
        t.text_primary
    } else {
        t.text_secondary
    };
    let stroke = Stroke::new(1.7_f32, color);
    if expanded {
        // Downward chevron (v)
        let p1 = Pos2::new(c.x - 4.0, c.y - 2.0);
        let p2 = Pos2::new(c.x, c.y + 2.5);
        let p3 = Pos2::new(c.x + 4.0, c.y - 2.0);
        p.line_segment([p1, p2], stroke);
        p.line_segment([p2, p3], stroke);
    } else {
        // Rightward chevron (>)
        let p1 = Pos2::new(c.x - 2.0, c.y - 4.0);
        let p2 = Pos2::new(c.x + 2.5, c.y);
        let p3 = Pos2::new(c.x - 2.0, c.y + 4.0);
        p.line_segment([p1, p2], stroke);
        p.line_segment([p2, p3], stroke);
    }
    resp.on_hover_cursor(e::CursorIcon::PointingHand)
        .on_hover_text(tooltip)
        .clicked()
}

/// Responsive two-sided row that NEVER overlaps controls.
/// When `available_width() >= min_single_row_width`, places `left` on the left and `right`
/// right-aligned in the remaining space; otherwise stacks `left` above `right` cleanly.
pub fn split_row(
    ui: &mut Ui,
    min_single_row_width: f32,
    left: impl FnOnce(&mut Ui),
    right: impl FnOnce(&mut Ui),
) {
    if ui.available_width() >= min_single_row_width {
        ui.horizontal(|u| {
            u.set_width(u.available_width());
            left(u);
            u.with_layout(Layout::right_to_left(Align::Center), right);
        });
    } else {
        ui.vertical(|u| {
            u.horizontal_wrapped(left);
            u.add_space(4.0);
            u.horizontal_wrapped(right);
        });
    }
}

/// Clean underline/segmented sub-tab button for secondary navigation strips.
pub fn subtab_button(ui: &mut Ui, label: &str, active: bool) -> bool {
    let t = theme::tokens();
    let (fill, fg, stroke) = if active {
        (t.accent_soft, t.accent, Stroke::new(1.0_f32, t.accent))
    } else {
        (
            Color32::TRANSPARENT,
            t.text_secondary,
            Stroke::new(1.0_f32, t.border_subtle),
        )
    };
    ui.add(
        e::Button::new(text_semi(label, 12.5, fg))
            .fill(fill)
            .stroke(stroke)
            .min_size(vec2(64.0, 28.0))
            .corner_radius(6.0),
    )
    .on_hover_cursor(e::CursorIcon::PointingHand)
    .clicked()
}

pub fn search_input(ui: &mut Ui, query: &mut String, hint: &str) -> bool {
    let t = theme::tokens();
    let res = ui.add(
        e::TextEdit::singleline(query)
            .hint_text(text_reg(hint, 13.0, t.text_muted))
            .font(fonts::regular(13.0))
            .desired_width(f32::INFINITY)
            .margin(vec2(10.0, 7.0)),
    );
    ui.add_space(6.0);
    res.changed()
}

pub fn right_align(ui: &mut Ui, f: impl FnOnce(&mut Ui)) {
    ui.with_layout(Layout::right_to_left(Align::Center), f);
}

pub fn shield_emblem(ui: &mut Ui, size: f32, active: bool) {
    let t = theme::tokens();
    let (r, _) = ui.allocate_exact_size(Vec2::splat(size), e::Sense::hover());
    let p = ui.painter();
    let c = r.center();
    let accent = if active { t.success } else { t.warning };
    let at = |x: f32, y: f32| c + vec2(x, y) * size;

    if size >= 48.0 {
        p.circle_filled(c, size * 0.46, accent.gamma_multiply(0.10));
        p.circle_stroke(
            c,
            size * 0.46,
            Stroke::new(1.0_f32, accent.gamma_multiply(0.30)),
        );
    }
    let scale = if size >= 48.0 { 0.66 } else { 0.90 };
    let pts = [
        (0.0, -0.46),
        (0.37, -0.31),
        (0.35, 0.08),
        (0.24, 0.28),
        (0.0, 0.46),
        (-0.24, 0.28),
        (-0.35, 0.08),
        (-0.37, -0.31),
    ]
    .map(|(x, y)| at(x * scale, y * scale));

    p.add(e::Shape::convex_polygon(
        pts.to_vec(),
        accent.gamma_multiply(0.16),
        Stroke::new(1.8_f32, accent),
    ));
    let w = Stroke::new((size * 0.055).max(1.7), accent);
    p.line_segment(
        [
            at(-0.13 * scale, 0.01 * scale),
            at(-0.02 * scale, 0.12 * scale),
        ],
        w,
    );
    p.line_segment(
        [
            at(-0.02 * scale, 0.12 * scale),
            at(0.16 * scale, -0.10 * scale),
        ],
        w,
    );
}

pub fn nav_icon(ui: &mut Ui, idx: usize, color: Color32) {
    let (r, _) = ui.allocate_exact_size(Vec2::splat(16.0), e::Sense::hover());
    let p = ui.painter();
    let w = Stroke::new(1.5_f32, color);
    let a = |x: f32, y: f32| r.min + vec2(x, y);
    let l = |x1, y1, x2, y2| {
        p.line_segment([a(x1, y1), a(x2, y2)], w);
    };
    match idx {
        0 => {
            for (x, y) in [(2.0, 2.0), (9.0, 2.0), (2.0, 9.0), (9.0, 9.0)] {
                p.rect_stroke(
                    Rect::from_min_size(a(x, y), vec2(5.0, 5.0)),
                    1.2,
                    w,
                    e::StrokeKind::Middle,
                );
            }
        }
        1 => {
            p.circle_stroke(a(7.0, 7.0), 4.5, w);
            l(10.5, 10.5, 14.5, 14.5);
        }
        2 => {
            l(8.0, 2.0, 14.5, 13.5);
            l(14.5, 13.5, 1.5, 13.5);
            l(1.5, 13.5, 8.0, 2.0);
            l(8.0, 6.2, 8.0, 9.5);
            p.circle_filled(a(8.0, 11.6), 0.85, color);
        }
        3 => {
            l(8.0, 1.8, 14.2, 8.0);
            l(14.2, 8.0, 8.0, 14.2);
            l(8.0, 14.2, 1.8, 8.0);
            l(1.8, 8.0, 8.0, 1.8);
        }
        4 => {
            p.rect_stroke(
                Rect::from_min_size(a(3.0, 7.2), vec2(10.0, 7.2)),
                1.8,
                w,
                e::StrokeKind::Middle,
            );
            p.circle_stroke(a(8.0, 5.2), 2.8, w);
        }
        5 => {
            l(9.5, 1.8, 4.0, 9.0);
            l(4.0, 9.0, 8.5, 9.0);
            l(8.5, 9.0, 6.8, 14.5);
            l(6.8, 14.5, 12.2, 7.2);
            l(12.2, 7.2, 7.8, 7.2);
        }
        6 => {
            p.circle_stroke(a(8.0, 8.0), 5.8, w);
            l(2.2, 8.0, 13.8, 8.0);
            l(8.0, 2.2, 8.0, 13.8);
        }
        7 => {
            p.rect_stroke(
                Rect::from_min_size(a(1.8, 2.8), vec2(12.4, 10.4)),
                1.8,
                w,
                e::StrokeKind::Middle,
            );
            l(1.8, 6.0, 14.2, 6.0);
        }
        8 => {
            l(2.5, 4.8, 13.5, 4.8);
            l(4.2, 4.8, 5.2, 14.0);
            l(11.8, 4.8, 10.8, 14.0);
            l(5.2, 14.0, 10.8, 14.0);
            l(6.2, 2.8, 9.8, 2.8);
        }
        9 => {
            l(1.5, 8.5, 4.5, 8.5);
            l(4.5, 8.5, 6.8, 3.0);
            l(6.8, 3.0, 9.4, 13.5);
            l(9.4, 13.5, 11.6, 8.5);
            l(11.6, 8.5, 14.5, 8.5);
        }
        11 => {
            p.rect_stroke(
                Rect::from_min_size(a(3.0, 3.5), vec2(10.0, 9.0)),
                1.5,
                w,
                e::StrokeKind::Middle,
            );
            for x in [5.5, 8.0, 10.5] {
                l(x, 1.2, x, 3.5);
                l(x, 12.5, x, 14.8);
            }
            l(5.5, 8.0, 10.5, 8.0);
        }
        _ => {
            p.circle_stroke(a(8.0, 8.0), 4.4, w);
            p.circle_filled(a(8.0, 8.0), 1.5, color);
        }
    }
}
