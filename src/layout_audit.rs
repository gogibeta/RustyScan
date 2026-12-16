//! Headless offscreen `egui::Context::run` layout, settings & geometry QA auditor.
//!
//! Runs completely offscreen without opening any OS window, GPU surface, or
//! screenshot harness, on both Windows and Linux. Shared production helpers in
//! this module (`apply_app_appearance_to_egui`, `density_row_height`,
//! `table_page_limit`, `table_visible_columns`, `sidebar_layout_budget`,
//! `MEMORY_TIME_WINDOWS`) are invoked by BOTH the desktop UI (`src/ui/mod.rs`
//! and `src/ui/memory_view.rs`) and the offscreen audit matrix so layout and
//! appearance settings cannot silently drift between production and tests.

use crate::routes::{resolve_route, ROUTE_SPECS};
use crate::settings_core::AppSettings;
use crate::version::APP_VERSION;
use serde::{Deserialize, Serialize};

/// Canonical Memory Manager time-range window buttons in strict monotonic order.
/// Shared by both the desktop UI (`memory_view.rs`) and offscreen layout QA.
pub const MEMORY_TIME_WINDOWS: &[(&str, &str)] =
    &[("2m", "2m"), ("5m", "5m"), ("15m", "15m"), ("30m", "30m")];

/// Standard vs advanced table column sets shared by desktop tables and layout QA.
pub const TABLE_BASIC_COLUMNS: &[&str] = &["Name", "Processes", "Working Set", "Action"];
pub const TABLE_ADVANCED_COLUMNS: &[&str] = &[
    "Name",
    "Processes",
    "Working Set",
    "Private Commit",
    "Standby",
    "Safety",
    "Action",
];

/// Compute responsive sidebar geometry heights so nav items NEVER collide with the footer.
/// Shared by both `src/ui/mod.rs` and `src/layout_audit.rs`.
pub fn sidebar_layout_budget(total_height: f32, header_height: f32, footer_height: f32) -> f32 {
    (total_height - header_height - footer_height - 12.0).max(48.0)
}

/// Shared row height derived from `appearance.density` (`compact` vs `comfortable`).
pub fn density_row_height(density: &str) -> f32 {
    if density.eq_ignore_ascii_case("compact") {
        22.0
    } else {
        28.0
    }
}

/// Shared clamped page size derived from `navigation.table_page_size`.
pub fn table_page_limit(table_page_size: u32) -> usize {
    (table_page_size as usize).clamp(10, 200)
}

/// Shared column list derived from `navigation.show_advanced_columns`.
pub fn table_visible_columns(show_advanced_columns: bool) -> &'static [&'static str] {
    if show_advanced_columns {
        TABLE_ADVANCED_COLUMNS
    } else {
        TABLE_BASIC_COLUMNS
    }
}

/// Apply persisted `AppSettings` appearance (`theme`, `density`, `ui_scale_pct`)
/// directly to an `egui::Context`. Used by both the desktop app and offscreen QA.
pub fn apply_app_appearance_to_egui(ctx: &egui::Context, settings: &AppSettings) {
    let light = settings.appearance.theme.eq_ignore_ascii_case("light");
    if light {
        ctx.set_visuals(egui::Visuals::light());
    } else {
        ctx.set_visuals(egui::Visuals::dark());
    }

    let mut style = (*ctx.style()).clone();
    if settings.appearance.density.eq_ignore_ascii_case("compact") {
        style.spacing.item_spacing = egui::vec2(6.0, 3.0);
        style.spacing.button_padding = egui::vec2(6.0, 2.0);
        style.spacing.interact_size.y = 22.0;
    } else {
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(10.0, 5.0);
        style.spacing.interact_size.y = 28.0;
    }
    ctx.set_style(style);

    let scale = (settings.appearance.ui_scale_pct as f32 / 100.0).clamp(0.8, 2.0);
    ctx.set_pixels_per_point(scale);
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SemanticNode {
    pub id: String,
    pub role: String,
    pub label: String,
    pub accessible_label: String,
    pub focus_index: Option<usize>,
    pub group: String,
    pub rect: [f32; 4], // [min_x, min_y, max_x, max_y]
    pub text_width: Option<f32>,
    pub clipped: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LayoutViolation {
    pub viewport: String,
    pub scale: f32,
    pub theme: String,
    pub density: String,
    pub page: String,
    pub subtab: Option<String>,
    pub rule: String,
    pub control_a: String,
    pub rect_a: [f32; 4],
    pub control_b: Option<String>,
    pub rect_b: Option<[f32; 4]>,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LayoutCaseSummary {
    pub viewport: String,
    pub logical_size: [f32; 2],
    pub scale: f32,
    pub theme: String,
    pub density: String,
    pub page: String,
    pub subtab: Option<String>,
    pub controls_checked: usize,
    pub table_rows_rendered: usize,
    pub table_columns_rendered: usize,
    pub scroll_content_height: f32,
    pub passed: bool,
    pub violation_count: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SettingsLayoutEffectCheck {
    pub compact_row_height: f32,
    pub comfortable_row_height: f32,
    pub density_reduces_row_height: bool,
    pub basic_column_count: usize,
    pub advanced_column_count: usize,
    pub advanced_columns_toggle_works: bool,
    pub small_page_rows: usize,
    pub large_page_rows: usize,
    pub table_page_size_works: bool,
    pub scroll_200_rows_reachable: bool,
    pub human_approval_dialog_checked: bool,
    pub passed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LayoutAuditReport {
    pub passed: bool,
    pub app_version: String,
    pub engine: String,
    pub headless: bool,
    pub windows_created: usize,
    pub screenshots_taken: usize,
    pub cases_run: usize,
    pub cases_passed: usize,
    pub violation_count: usize,
    pub viewports_tested: Vec<String>,
    pub scales_tested: Vec<f32>,
    pub themes_tested: Vec<String>,
    pub densities_tested: Vec<String>,
    pub pages_tested: Vec<String>,
    pub settings_effects: SettingsLayoutEffectCheck,
    pub tested_invariants: Vec<String>,
    pub headless_limitations: Vec<String>,
    pub violations: Vec<LayoutViolation>,
    pub sample_tree: Vec<SemanticNode>,
    pub cases: Vec<LayoutCaseSummary>,
}

fn rect_to_arr(r: egui::Rect) -> [f32; 4] {
    [
        (r.min.x * 10.0).round() / 10.0,
        (r.min.y * 10.0).round() / 10.0,
        (r.max.x * 10.0).round() / 10.0,
        (r.max.y * 10.0).round() / 10.0,
    ]
}

fn rects_overlap(a: [f32; 4], b: [f32; 4], eps: f32) -> bool {
    let x_overlap = a[0] + eps < b[2] && b[0] + eps < a[2];
    let y_overlap = a[1] + eps < b[3] && b[1] + eps < a[3];
    x_overlap && y_overlap
}

fn is_interactive_role(role: &str) -> bool {
    matches!(
        role,
        "button" | "nav_item" | "tab" | "time_window" | "dialog_action"
    )
}

pub struct OffscreenCaseOutcome {
    pub nodes: Vec<SemanticNode>,
    pub violations: Vec<LayoutViolation>,
    pub logical_size: [f32; 2],
    pub table_rows_rendered: usize,
    pub table_columns_rendered: usize,
    pub scroll_content_height: f32,
}

/// Render a single offscreen layout case driven by real `AppSettings` and shared
/// production layout helpers (`sidebar_layout_budget`, `density_row_height`,
/// `table_page_limit`, `table_visible_columns`, `MEMORY_TIME_WINDOWS`).
pub fn render_offscreen_case_with_settings(
    phys_w: u32,
    phys_h: u32,
    scale: f32,
    settings: &AppSettings,
    page: &str,
    subtab: Option<&str>,
    show_approval_dialog: bool,
) -> OffscreenCaseOutcome {
    let logical_w = phys_w as f32 / scale;
    let logical_h = phys_h as f32 / scale;
    let theme = settings.appearance.theme.as_str();
    let density = settings.appearance.density.as_str();
    let row_h = density_row_height(density);
    let page_limit = table_page_limit(settings.navigation.table_page_size);
    let visible_cols = table_visible_columns(settings.navigation.show_advanced_columns);

    let ctx = egui::Context::default();
    let mut effective_settings = settings.clone();
    effective_settings.appearance.ui_scale_pct = (scale * 100.0).round() as u32;
    apply_app_appearance_to_egui(&ctx, &effective_settings);

    let raw = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::pos2(0.0, 0.0),
            egui::vec2(logical_w, logical_h),
        )),
        viewports: std::iter::once((
            egui::ViewportId::ROOT,
            egui::ViewportInfo {
                native_pixels_per_point: Some(scale),
                ..Default::default()
            },
        ))
        .collect(),
        ..Default::default()
    };

    let mut nodes: Vec<SemanticNode> = Vec::new();
    let sidebar_w = if logical_w < 720.0 { 164.0 } else { 208.0 };
    let mut table_rows_rendered = 0usize;
    let mut scroll_content_height = 0.0_f32;
    let mut table_viewport_height = 0.0_f32;

    // Two passes let egui settle ScrollArea and wrapped label geometry deterministically.
    for pass in 0..2 {
        if pass == 1 {
            nodes.clear();
            table_rows_rendered = 0;
            scroll_content_height = 0.0;
            table_viewport_height = 0.0;
        }
        let mut focus_counter = 0usize;
        let mut push_node = |id: String,
                             role: &str,
                             label: String,
                             accessible_label: String,
                             group: &str,
                             rect: egui::Rect,
                             text_width: Option<f32>,
                             clipped: bool| {
            let focus_index = if is_interactive_role(role) {
                focus_counter += 1;
                Some(focus_counter)
            } else {
                None
            };
            nodes.push(SemanticNode {
                id,
                role: role.into(),
                label,
                accessible_label,
                focus_index,
                group: group.into(),
                rect: rect_to_arr(rect),
                text_width,
                clipped,
            });
        };

        let _ = ctx.run(raw.clone(), |ctx| {
            // Left Sidebar: Brand header -> ScrollArea nav -> pinned bottom Guard footer
            egui::SidePanel::left("rustyscan_sidebar")
                .exact_width(sidebar_w)
                .resizable(false)
                .show(ctx, |ui| {
                    let panel_rect = ui.max_rect();
                    let header_resp = ui.vertical(|ui| {
                        ui.strong("RustyScan");
                        ui.small(format!("v{APP_VERSION} · Local Protection"));
                    });
                    push_node(
                        "sidebar.brand".into(),
                        "header",
                        "RustyScan".into(),
                        format!("RustyScan version {APP_VERSION}"),
                        "sidebar_chrome",
                        header_resp.response.rect,
                        None,
                        false,
                    );
                    ui.add_space(6.0);

                    let footer_h = 56.0;
                    let header_h = header_resp.response.rect.height() + 14.0;
                    let nav_budget = sidebar_layout_budget(panel_rect.height(), header_h, footer_h);

                    let scroll_out = egui::ScrollArea::vertical()
                        .id_salt("sidebar_nav_scroll")
                        .max_height(nav_budget)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            for route in ROUTE_SPECS {
                                let selected = route.canonical_id == page;
                                let btn = egui::Button::new(route.display_name)
                                    .selected(selected)
                                    .min_size(egui::vec2(ui.available_width(), row_h));
                                let resp = ui.add(btn);
                                push_node(
                                    format!("nav.{}", route.canonical_id),
                                    "nav_item",
                                    route.display_name.into(),
                                    format!("Navigate to {}", route.display_name),
                                    "sidebar_nav",
                                    resp.rect,
                                    None,
                                    false,
                                );
                            }
                        });
                    push_node(
                        "sidebar.nav_viewport".into(),
                        "scroll_viewport",
                        "Navigation".into(),
                        "Primary navigation scroll area".into(),
                        "sidebar_chrome",
                        scroll_out.inner_rect,
                        None,
                        false,
                    );

                    ui.add_space(4.0);
                    let footer_resp = egui::Frame::group(ui.style()).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.label("Guard Paused");
                        });
                    });
                    push_node(
                        "sidebar.guard_footer".into(),
                        "status_footer",
                        "Guard Paused".into(),
                        "Real-time file guard status: Paused".into(),
                        "sidebar_chrome",
                        footer_resp.response.rect,
                        None,
                        false,
                    );
                });

            // Central Main Content
            egui::CentralPanel::default().show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("main_content_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let page_title = ROUTE_SPECS
                            .iter()
                            .find(|r| r.canonical_id == page)
                            .map(|r| r.display_name)
                            .unwrap_or(page);

                        let head = ui.horizontal_wrapped(|ui| {
                            ui.heading(page_title);
                            ui.add_space(8.0);
                            let r1 = ui.button("Refresh");
                            let r2 = ui.button("Export Report");
                            (r1.rect, r2.rect)
                        });
                        push_node(
                            format!("{page}.header.refresh"),
                            "button",
                            "Refresh".into(),
                            format!("Refresh {page_title}"),
                            "page_header_actions",
                            head.inner.0,
                            None,
                            false,
                        );
                        push_node(
                            format!("{page}.header.export"),
                            "button",
                            "Export Report".into(),
                            format!("Export {page_title} report"),
                            "page_header_actions",
                            head.inner.1,
                            None,
                            false,
                        );

                        ui.add_space(8.0);

                        if page == "memory" {
                            // Memory Manager subtab strip
                            let mem_subtabs =
                                resolve_route("memory").map(|r| r.subtabs).unwrap_or(&[]);
                            ui.horizontal_wrapped(|ui| {
                                for &st in mem_subtabs {
                                    let active = subtab.unwrap_or("overview") == st;
                                    let r = ui.selectable_label(active, st);
                                    push_node(
                                        format!("memory.subtab.{st}"),
                                        "tab",
                                        st.into(),
                                        format!("Memory subtab {st}"),
                                        "memory_subtabs",
                                        r.rect,
                                        None,
                                        false,
                                    );
                                }
                            });
                            ui.add_space(6.0);

                            // Time-range selector (must always preserve Window: 2m 5m 15m 30m LTR!)
                            ui.horizontal_wrapped(|ui| {
                                let lbl = ui.label("Window:");
                                push_node(
                                    "memory.window.label".into(),
                                    "label",
                                    "Window:".into(),
                                    "Memory history time window".into(),
                                    "memory_time_range",
                                    lbl.rect,
                                    None,
                                    false,
                                );
                                for (id, text) in MEMORY_TIME_WINDOWS {
                                    let r = ui.selectable_label(*id == "5m", *text);
                                    push_node(
                                        format!("memory.window.{id}"),
                                        "time_window",
                                        (*text).into(),
                                        format!("Select {text} memory history window"),
                                        "memory_time_range",
                                        r.rect,
                                        None,
                                        false,
                                    );
                                }
                            });
                            ui.add_space(6.0);

                            // Physical RAM legend chips (including long hardware-reserved label)
                            let legend_items = [
                                ("in_use", "In use · 9.42 GB"),
                                ("compressed", "Compressed · 1.15 GB"),
                                ("standby", "Standby · 3.64 GB"),
                                ("free", "Free · 1.31 GB"),
                                ("hardware_reserved", "Hardware reserved · 1.48 GB"),
                            ];
                            let avail_w = ui.available_width();
                            ui.horizontal_wrapped(|ui| {
                                for (id, text) in legend_items {
                                    let galley = ui.painter().layout_no_wrap(
                                        text.to_string(),
                                        egui::FontId::proportional(12.5),
                                        ui.visuals().text_color(),
                                    );
                                    let text_w = galley.size().x;
                                    let resp = ui.add(
                                        egui::Label::new(text)
                                            .wrap_mode(egui::TextWrapMode::Extend),
                                    );
                                    let clipped = resp.rect.max.x > ui.max_rect().max.x + 1.5
                                        || (resp.rect.width() + 2.0 < text_w
                                            && resp.rect.height() <= 20.0
                                            && text_w <= avail_w);
                                    push_node(
                                        format!("memory.legend.{id}"),
                                        "legend_chip",
                                        text.into(),
                                        format!("RAM segment {text}"),
                                        "memory_legend",
                                        resp.rect,
                                        Some(text_w),
                                        clipped,
                                    );
                                }
                            });

                            ui.add_space(6.0);

                            // Column header bar controlled by `navigation.show_advanced_columns`
                            ui.horizontal_wrapped(|ui| {
                                for &col in visible_cols {
                                    let r = ui.strong(col);
                                    push_node(
                                        format!(
                                            "memory.col.{}",
                                            col.to_ascii_lowercase().replace(' ', "_")
                                        ),
                                        "column_header",
                                        col.into(),
                                        format!("Table column {col}"),
                                        "memory_table_columns",
                                        r.rect,
                                        None,
                                        r.rect.max.x > logical_w + 1.5,
                                    );
                                }
                            });

                            ui.add_space(4.0);

                            // 200-row virtualized/paginated process group table in a bounded ScrollArea
                            let total_rows = 200usize;
                            let visible_rows = total_rows.min(page_limit);
                            let table_max_h = (logical_h * 0.36).clamp(110.0, 260.0);
                            let table_scroll = egui::ScrollArea::vertical()
                                .id_salt("memory_process_table_scroll")
                                .max_height(table_max_h)
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    for idx in 0..visible_rows {
                                        let row_resp = ui.allocate_ui_with_layout(
                                            egui::vec2(ui.available_width(), row_h),
                                            egui::Layout::left_to_right(egui::Align::Center),
                                            |ui| {
                                                let lbl = format!("AppGroup #{:03}", idx + 1);
                                                let name_r = ui.add(
                                                    egui::Label::new(lbl.clone()).truncate(),
                                                );
                                                let act_r = ui.button("Plan");
                                                (lbl, name_r.rect, act_r.rect)
                                            },
                                        );
                                        table_rows_rendered += 1;
                                        // Sample first 12 rows into semantic tree for geometry/focus checks
                                        if idx < 12 {
                                            push_node(
                                                format!("memory.table.row_{idx}"),
                                                "table_row",
                                                row_resp.inner.0.clone(),
                                                format!("Process group row {}", row_resp.inner.0),
                                                "process_table_rows",
                                                row_resp.response.rect,
                                                None,
                                                row_resp.response.rect.max.x > logical_w + 1.5,
                                            );
                                            push_node(
                                                format!("memory.table.action_{idx}"),
                                                "button",
                                                "Plan".into(),
                                                format!(
                                                    "Plan memory action for {}",
                                                    row_resp.inner.0
                                                ),
                                                "process_table_actions",
                                                row_resp.inner.2,
                                                None,
                                                row_resp.inner.2.max.x > logical_w + 1.5,
                                            );
                                        }
                                    }
                                });
                            scroll_content_height = table_scroll.content_size.y;
                            table_viewport_height = table_scroll.inner_rect.height();
                        } else if page == "settings" {
                            // Real settings rows driven by live AppSettings
                            let toggles = [
                                (
                                    "theme",
                                    format!("Appearance Theme ({})", settings.appearance.theme),
                                ),
                                (
                                    "density",
                                    format!(
                                        "Interface Density ({}, scale {}%)",
                                        settings.appearance.density,
                                        settings.appearance.ui_scale_pct
                                    ),
                                ),
                                (
                                    "table_page_size",
                                    format!(
                                        "Table Page Size ({} rows, advanced cols: {})",
                                        settings.navigation.table_page_size,
                                        settings.navigation.show_advanced_columns
                                    ),
                                ),
                                (
                                    "monitor",
                                    format!(
                                        "Real-Time File Guard (enabled: {})",
                                        settings.monitor.desired_enabled
                                    ),
                                ),
                                (
                                    "cleanup",
                                    format!(
                                        "Cleanup Safety (recoverable_by_default: {}, undo_days: {})",
                                        settings.cleanup.recoverable_by_default,
                                        settings.cleanup.undo_retention_days
                                    ),
                                ),
                            ];
                            for (id, label) in toggles {
                                let r = ui.horizontal_wrapped(|ui| {
                                    let l = ui.add(egui::Label::new(label.clone()).wrap());
                                    let b = ui.button("Configure");
                                    (l.rect, b.rect)
                                });
                                push_node(
                                    format!("settings.row.{id}"),
                                    "setting_row",
                                    label.clone(),
                                    format!("Setting row: {label}"),
                                    "settings_rows",
                                    r.response.rect,
                                    None,
                                    r.response.rect.max.x > logical_w + 1.5,
                                );
                                push_node(
                                    format!("settings.action.{id}"),
                                    "button",
                                    "Configure".into(),
                                    format!("Configure {id}"),
                                    "settings_actions",
                                    r.inner.1,
                                    None,
                                    r.inner.1.max.x > logical_w + 1.5,
                                );
                            }
                        } else {
                            // Standard page KPI strip + action bar
                            let kpis = [
                                ("kpi_1", "Status: Ready"),
                                ("kpi_2", "Active Rules: Verified"),
                                ("kpi_3", "Clean Cache: Rule-Bound"),
                            ];
                            ui.horizontal_wrapped(|ui| {
                                for (id, label) in kpis {
                                    let r = ui.group(|ui| ui.label(label));
                                    push_node(
                                        format!("{page}.{id}"),
                                        "kpi_card",
                                        label.into(),
                                        format!("{page_title} metric {label}"),
                                        "page_kpis",
                                        r.response.rect,
                                        None,
                                        r.response.rect.max.x > logical_w + 1.5,
                                    );
                                }
                            });
                        }
                    });
            });

            // Optional human-approval confirmation dialog checked for narrow viewport containment
            if show_approval_dialog {
                let dlg_w = (logical_w - 40.0).clamp(260.0, 440.0);
                egui::Window::new("Human Approval Required")
                    .collapsible(false)
                    .resizable(false)
                    .max_width(dlg_w)
                    .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                    .show(ctx, |ui| {
                        ui.add(
                            egui::Label::new(
                                "Approve cleanup plan for verified cache items? Recovery staging is enabled by default.",
                            )
                            .wrap(),
                        );
                        ui.add_space(8.0);
                        ui.horizontal_wrapped(|ui| {
                            let cancel = ui.button("Reject Plan");
                            let approve = ui.button("Approve & Execute");
                            push_node(
                                "dialog.reject".into(),
                                "dialog_action",
                                "Reject Plan".into(),
                                "Reject pending action plan".into(),
                                "dialog_actions",
                                cancel.rect,
                                None,
                                cancel.rect.max.x > logical_w + 1.5,
                            );
                            push_node(
                                "dialog.approve".into(),
                                "dialog_action",
                                "Approve & Execute".into(),
                                "Approve and execute pending action plan".into(),
                                "dialog_actions",
                                approve.rect,
                                None,
                                approve.rect.max.x > logical_w + 1.5,
                            );
                        });
                    });
            }
        });
    }

    let vp_label = format!("{phys_w}x{phys_h}");
    let mut violations: Vec<LayoutViolation> = Vec::new();

    // Assertion 1: Sidebar nav viewport must NEVER overlap Guard footer
    if let (Some(nav_vp), Some(footer)) = (
        nodes.iter().find(|n| n.id == "sidebar.nav_viewport"),
        nodes.iter().find(|n| n.id == "sidebar.guard_footer"),
    ) {
        if nav_vp.rect[3] > footer.rect[1] + 0.5 || rects_overlap(nav_vp.rect, footer.rect, 0.5) {
            violations.push(LayoutViolation {
                viewport: vp_label.clone(),
                scale,
                theme: theme.into(),
                density: density.into(),
                page: page.into(),
                subtab: subtab.map(String::from),
                rule: "sidebar_footer_clearance".into(),
                control_a: nav_vp.id.clone(),
                rect_a: nav_vp.rect,
                control_b: Some(footer.id.clone()),
                rect_b: Some(footer.rect),
                detail: format!(
                    "Sidebar nav viewport bottom ({}) overlaps Guard footer top ({})",
                    nav_vp.rect[3], footer.rect[1]
                ),
            });
        }
    }

    // Assertion 2: Sibling controls inside the same layout group must not overlap
    let groups: Vec<&str> = vec![
        "sidebar_chrome",
        "sidebar_nav",
        "page_header_actions",
        "memory_subtabs",
        "memory_time_range",
        "memory_legend",
        "memory_table_columns",
        "process_table_rows",
        "settings_rows",
        "page_kpis",
        "dialog_actions",
    ];
    for g in groups {
        let items: Vec<&SemanticNode> = nodes.iter().filter(|n| n.group == g).collect();
        for i in 0..items.len() {
            for j in (i + 1)..items.len() {
                if rects_overlap(items[i].rect, items[j].rect, 0.8) {
                    violations.push(LayoutViolation {
                        viewport: vp_label.clone(),
                        scale,
                        theme: theme.into(),
                        density: density.into(),
                        page: page.into(),
                        subtab: subtab.map(String::from),
                        rule: "sibling_no_overlap".into(),
                        control_a: items[i].id.clone(),
                        rect_a: items[i].rect,
                        control_b: Some(items[j].id.clone()),
                        rect_b: Some(items[j].rect),
                        detail: format!(
                            "Sibling controls '{}' and '{}' overlap in group '{g}'",
                            items[i].id, items[j].id
                        ),
                    });
                }
            }
        }
    }

    // Assertion 3: Monotonic time-range order (Window: 2m < 5m < 15m < 30m)
    if page == "memory" {
        let ordered_ids = [
            "memory.window.label",
            "memory.window.2m",
            "memory.window.5m",
            "memory.window.15m",
            "memory.window.30m",
        ];
        let found: Vec<&SemanticNode> = ordered_ids
            .iter()
            .filter_map(|id| nodes.iter().find(|n| n.id == *id))
            .collect();
        for pair in found.windows(2) {
            let a = pair[0];
            let b = pair[1];
            let same_row = (a.rect[1] - b.rect[1]).abs() < 12.0;
            let ordered_ok = if same_row {
                a.rect[0] < b.rect[0]
            } else {
                a.rect[1] < b.rect[1]
            };
            if !ordered_ok {
                violations.push(LayoutViolation {
                    viewport: vp_label.clone(),
                    scale,
                    theme: theme.into(),
                    density: density.into(),
                    page: page.into(),
                    subtab: subtab.map(String::from),
                    rule: "time_range_monotonic_order".into(),
                    control_a: a.id.clone(),
                    rect_a: a.rect,
                    control_b: Some(b.id.clone()),
                    rect_b: Some(b.rect),
                    detail: format!(
                        "Control '{}' ({:?}) is not ordered before '{}' ({:?})",
                        a.id, a.rect, b.id, b.rect
                    ),
                });
            }
        }

        // Assertion 3b: 200-row table scroll reachability when paginated with >= 15 rows
        if table_rows_rendered >= 15
            && table_viewport_height > 0.0
            && scroll_content_height <= table_viewport_height * 0.5
        {
            violations.push(LayoutViolation {
                viewport: vp_label.clone(),
                scale,
                theme: theme.into(),
                density: density.into(),
                page: page.into(),
                subtab: subtab.map(String::from),
                rule: "scroll_reachability".into(),
                control_a: "memory_process_table_scroll".into(),
                rect_a: [0.0, 0.0, logical_w, table_viewport_height],
                control_b: None,
                rect_b: None,
                detail: format!(
                    "Expected scrollable content height for {table_rows_rendered} rows, got {scroll_content_height} inside {table_viewport_height}"
                ),
            });
        }
    }

    // Assertion 4: Zero label clipping, viewport horizontal containment, and accessible labels
    for n in &nodes {
        if n.clipped {
            violations.push(LayoutViolation {
                viewport: vp_label.clone(),
                scale,
                theme: theme.into(),
                density: density.into(),
                page: page.into(),
                subtab: subtab.map(String::from),
                rule: "label_no_clip".into(),
                control_a: n.id.clone(),
                rect_a: n.rect,
                control_b: None,
                rect_b: None,
                detail: format!(
                    "Control '{}' ('{}') clipped at viewport {vp_label}@{scale}x",
                    n.id, n.label
                ),
            });
        }
        if n.rect[0] < -1.5 || n.rect[2] > logical_w + 2.0 {
            violations.push(LayoutViolation {
                viewport: vp_label.clone(),
                scale,
                theme: theme.into(),
                density: density.into(),
                page: page.into(),
                subtab: subtab.map(String::from),
                rule: "within_viewport_bounds".into(),
                control_a: n.id.clone(),
                rect_a: n.rect,
                control_b: None,
                rect_b: None,
                detail: format!(
                    "Control '{}' horizontal span [{}, {}] exceeds logical width {logical_w}",
                    n.id, n.rect[0], n.rect[2]
                ),
            });
        }
        if is_interactive_role(&n.role) && n.accessible_label.trim().is_empty() {
            violations.push(LayoutViolation {
                viewport: vp_label.clone(),
                scale,
                theme: theme.into(),
                density: density.into(),
                page: page.into(),
                subtab: subtab.map(String::from),
                rule: "accessible_label_present".into(),
                control_a: n.id.clone(),
                rect_a: n.rect,
                control_b: None,
                rect_b: None,
                detail: format!(
                    "Interactive control '{}' is missing an accessible label",
                    n.id
                ),
            });
        }
    }

    // Assertion 5: Monotonic vertical focus order within sidebar nav & settings rows
    for focus_group in ["sidebar_nav", "settings_actions", "process_table_actions"] {
        let items: Vec<&SemanticNode> = nodes
            .iter()
            .filter(|n| n.group == focus_group && n.focus_index.is_some())
            .collect();
        for pair in items.windows(2) {
            if pair[0].rect[1] > pair[1].rect[1] + 1.0 {
                violations.push(LayoutViolation {
                    viewport: vp_label.clone(),
                    scale,
                    theme: theme.into(),
                    density: density.into(),
                    page: page.into(),
                    subtab: subtab.map(String::from),
                    rule: "focus_order_monotonic".into(),
                    control_a: pair[0].id.clone(),
                    rect_a: pair[0].rect,
                    control_b: Some(pair[1].id.clone()),
                    rect_b: Some(pair[1].rect),
                    detail: format!(
                        "Focus order inverted in '{focus_group}': '{}' y={} > '{}' y={}",
                        pair[0].id, pair[0].rect[1], pair[1].id, pair[1].rect[1]
                    ),
                });
            }
        }
    }

    OffscreenCaseOutcome {
        nodes,
        violations,
        logical_size: [logical_w, logical_h],
        table_rows_rendered,
        table_columns_rendered: visible_cols.len(),
        scroll_content_height,
    }
}

/// Verify that real `AppSettings` (`density`, `show_advanced_columns`,
/// `table_page_size`, `ui_scale_pct`, approval dialog at narrow viewport)
/// measurably change rendered egui geometry.
pub fn verify_settings_layout_effects() -> (SettingsLayoutEffectCheck, Vec<LayoutViolation>) {
    let mut violations = Vec::new();

    let mut comfortable = AppSettings::default();
    comfortable.appearance.density = "comfortable".into();
    comfortable.navigation.table_page_size = 50;
    comfortable.navigation.show_advanced_columns = false;

    let mut compact = AppSettings::default();
    compact.appearance.density = "compact".into();
    compact.navigation.table_page_size = 15;
    compact.navigation.show_advanced_columns = true;

    let out_comf = render_offscreen_case_with_settings(
        1180,
        780,
        1.0,
        &comfortable,
        "memory",
        Some("apps"),
        false,
    );
    let out_comp = render_offscreen_case_with_settings(
        1180,
        780,
        1.0,
        &compact,
        "memory",
        Some("apps"),
        false,
    );
    let out_200 = {
        let mut s200 = AppSettings::default();
        s200.navigation.table_page_size = 200;
        render_offscreen_case_with_settings(960, 640, 1.25, &s200, "memory", Some("apps"), false)
    };
    let out_dlg =
        render_offscreen_case_with_settings(960, 640, 1.5, &compact, "settings", None, true);

    violations.extend(out_comf.violations);
    violations.extend(out_comp.violations);
    violations.extend(out_200.violations);
    violations.extend(out_dlg.violations);

    let comf_row_h = out_comf
        .nodes
        .iter()
        .find(|n| n.id == "memory.table.row_0")
        .map(|n| n.rect[3] - n.rect[1])
        .unwrap_or(0.0);
    let comp_row_h = out_comp
        .nodes
        .iter()
        .find(|n| n.id == "memory.table.row_0")
        .map(|n| n.rect[3] - n.rect[1])
        .unwrap_or(0.0);

    let density_reduces_row_height = comp_row_h > 0.0 && comf_row_h > comp_row_h;
    let advanced_columns_toggle_works =
        out_comp.table_columns_rendered > out_comf.table_columns_rendered;
    let table_page_size_works = out_comp.table_rows_rendered == 15
        && out_comf.table_rows_rendered == 50
        && out_200.table_rows_rendered == 200;
    let scroll_200_rows_reachable = out_200.scroll_content_height > 3000.0;
    let human_approval_dialog_checked = out_dlg.nodes.iter().any(|n| n.id == "dialog.approve")
        && out_dlg.nodes.iter().any(|n| n.id == "dialog.reject");

    let passed = density_reduces_row_height
        && advanced_columns_toggle_works
        && table_page_size_works
        && scroll_200_rows_reachable
        && human_approval_dialog_checked
        && violations.is_empty();

    (
        SettingsLayoutEffectCheck {
            compact_row_height: (comp_row_h * 10.0).round() / 10.0,
            comfortable_row_height: (comf_row_h * 10.0).round() / 10.0,
            density_reduces_row_height,
            basic_column_count: out_comf.table_columns_rendered,
            advanced_column_count: out_comp.table_columns_rendered,
            advanced_columns_toggle_works,
            small_page_rows: out_comp.table_rows_rendered,
            large_page_rows: out_comf.table_rows_rendered,
            table_page_size_works,
            scroll_200_rows_reachable,
            human_approval_dialog_checked,
            passed,
        },
        violations,
    )
}

/// Run the full offscreen headless egui layout & geometry audit matrix.
pub fn run_full_layout_audit(quick: bool) -> LayoutAuditReport {
    let viewports: Vec<(u32, u32)> = vec![(960, 640), (1180, 780), (1366, 768), (1920, 1080)];
    let scales: Vec<f32> = vec![1.0, 1.25, 1.5];
    let themes: Vec<&str> = vec!["dark", "light"];
    let densities: Vec<&str> = if quick {
        vec!["comfortable"]
    } else {
        vec!["comfortable", "compact"]
    };
    let all_page_ids: Vec<&str> = ROUTE_SPECS.iter().map(|r| r.canonical_id).collect();
    let pages_for_matrix: Vec<&str> = if quick {
        vec!["overview", "memory", "settings", "canaries"]
    } else {
        all_page_ids.clone()
    };

    let mut cases = Vec::new();
    let mut violations = Vec::new();
    let mut sample_tree = Vec::new();

    for &(w, h) in &viewports {
        for &scale in &scales {
            for &theme in &themes {
                for &density in &densities {
                    let mut settings = AppSettings::default();
                    settings.appearance.theme = theme.into();
                    settings.appearance.density = density.into();
                    settings.appearance.ui_scale_pct = (scale * 100.0).round() as u32;
                    settings.navigation.show_advanced_columns = density == "compact";
                    settings.navigation.table_page_size =
                        if density == "compact" { 25 } else { 50 };

                    for &page in &pages_for_matrix {
                        let subtabs: Vec<Option<&str>> = if page == "memory" {
                            resolve_route("memory")
                                .map(|r| r.subtabs.iter().map(|&s| Some(s)).collect())
                                .unwrap_or_else(|| vec![None])
                        } else {
                            vec![None]
                        };
                        for subtab in subtabs {
                            let show_dlg = page == "settings" && w == 960 && h == 640;
                            let out = render_offscreen_case_with_settings(
                                w, h, scale, &settings, page, subtab, show_dlg,
                            );
                            if sample_tree.is_empty()
                                && w == 960
                                && h == 640
                                && (scale - 1.5).abs() < 0.01
                                && theme == "dark"
                                && density == "comfortable"
                                && page == "memory"
                                && subtab == Some("overview")
                            {
                                sample_tree = out.nodes.clone();
                            }
                            let vcount = out.violations.len();
                            violations.extend(out.violations);
                            cases.push(LayoutCaseSummary {
                                viewport: format!("{w}x{h}"),
                                logical_size: out.logical_size,
                                scale,
                                theme: theme.into(),
                                density: density.into(),
                                page: page.into(),
                                subtab: subtab.map(String::from),
                                controls_checked: out.nodes.len(),
                                table_rows_rendered: out.table_rows_rendered,
                                table_columns_rendered: out.table_columns_rendered,
                                scroll_content_height: (out.scroll_content_height * 10.0).round()
                                    / 10.0,
                                passed: vcount == 0,
                                violation_count: vcount,
                            });
                        }
                    }
                }
            }
        }
    }

    let (settings_effects, effect_violations) = verify_settings_layout_effects();
    violations.extend(effect_violations);

    let cases_passed = cases.iter().filter(|c| c.passed).count();
    LayoutAuditReport {
        passed: violations.is_empty() && settings_effects.passed,
        app_version: APP_VERSION.into(),
        engine: "egui-offscreen-headless-0.31.1".into(),
        headless: true,
        windows_created: 0,
        screenshots_taken: 0,
        cases_run: cases.len(),
        cases_passed,
        violation_count: violations.len(),
        viewports_tested: viewports.iter().map(|(w, h)| format!("{w}x{h}")).collect(),
        scales_tested: scales,
        themes_tested: themes.into_iter().map(String::from).collect(),
        densities_tested: densities.into_iter().map(String::from).collect(),
        pages_tested: pages_for_matrix.into_iter().map(String::from).collect(),
        settings_effects,
        tested_invariants: vec![
            "Sidebar navigation ScrollArea never overlaps pinned Guard footer across 960x640..1920x1080 at 100-150% DPI".into(),
            "Zero sibling control overlap within shared production layout groups".into(),
            "Memory Manager time-range selector preserves monotonic Window: 2m 5m 15m 30m order".into(),
            "Long legend chips (including Hardware reserved) and approval dialogs stay within logical viewport bounds without clipping".into(),
            "All interactive controls carry non-empty accessible labels and monotonic vertical focus order".into(),
            "AppSettings density, table_page_size, show_advanced_columns, theme, and 200-row table scroll reachability change rendered egui geometry".into(),
        ],
        headless_limitations: vec![
            "Does not test GPU rasterization, ClearType/DirectWrite subpixel font hinting, or custom Windows system fonts".into(),
            "Does not test OS window chrome, DWM titlebar DPI scaling, or live multi-monitor DPI transitions".into(),
            "Does not test live desktop eframe event loop, Win32 tray icon menu, or interactive pointer drag physics".into(),
            "Does not substitute for live Windows manual visual inspection when changing custom painter graphics".into(),
        ],
        violations,
        sample_tree,
        cases,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offscreen_layout_audit_passes_all_viewports_scales_themes_and_densities() {
        let report = run_full_layout_audit(false);
        assert!(report.headless);
        assert_eq!(report.windows_created, 0);
        assert_eq!(report.screenshots_taken, 0);
        assert_eq!(report.app_version, APP_VERSION);
        assert!(
            report.settings_effects.passed,
            "Settings layout effects failed: {:?}",
            report.settings_effects
        );
        assert!(
            report.passed,
            "Layout audit found {} violations: {:?}",
            report.violation_count,
            report.violations.iter().take(5).collect::<Vec<_>>()
        );
        assert!(report.cases_run >= 200);
        assert!(!report.sample_tree.is_empty());
        assert!(!report.tested_invariants.is_empty());
        assert!(!report.headless_limitations.is_empty());
    }

    #[test]
    fn offscreen_audit_reproduces_960x640_150_dpi_sidebar_memory_and_dialog() {
        let mut settings = AppSettings::default();
        settings.appearance.theme = "dark".into();
        settings.appearance.density = "compact".into();
        settings.navigation.show_advanced_columns = true;
        settings.navigation.table_page_size = 50;

        let out = render_offscreen_case_with_settings(
            960,
            640,
            1.5,
            &settings,
            "memory",
            Some("overview"),
            true,
        );
        assert!(
            out.violations.is_empty(),
            "Violations: {:?}",
            out.violations
        );
        let w2 = out
            .nodes
            .iter()
            .find(|n| n.id == "memory.window.2m")
            .unwrap();
        let w30 = out
            .nodes
            .iter()
            .find(|n| n.id == "memory.window.30m")
            .unwrap();
        assert!(w2.rect[0] < w30.rect[0] || w2.rect[1] < w30.rect[1]);

        let nav_vp = out
            .nodes
            .iter()
            .find(|n| n.id == "sidebar.nav_viewport")
            .unwrap();
        let footer = out
            .nodes
            .iter()
            .find(|n| n.id == "sidebar.guard_footer")
            .unwrap();
        assert!(nav_vp.rect[3] <= footer.rect[1] + 0.5);
        assert!(out.nodes.iter().any(|n| n.id == "dialog.approve"));
    }

    #[test]
    fn settings_effects_prove_density_columns_pagination_and_200_row_scroll() {
        let (eff, violations) = verify_settings_layout_effects();
        assert!(violations.is_empty(), "Violations: {violations:?}");
        assert!(eff.passed, "Effects: {eff:?}");
        assert!(eff.compact_row_height < eff.comfortable_row_height);
        assert!(eff.advanced_column_count > eff.basic_column_count);
        assert_eq!(eff.small_page_rows, 15);
        assert_eq!(eff.large_page_rows, 50);
        assert!(eff.scroll_200_rows_reachable);
        assert!(eff.human_approval_dialog_checked);
    }
}
