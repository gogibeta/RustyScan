pub mod components;
pub mod fonts;
pub mod memory_view;
pub mod theme;

use super::*;
use crate::desktop::*;
use components::*;
use eframe::egui::{self as e, vec2, Align, Key, Layout, Stroke, Ui};
use std::{collections::BTreeMap, process::Child, thread, time::Duration};
use RustyScan::{
    agent_core::{
        human_approve_and_execute_plan, human_reject_plan, load_audit_entries, load_plans,
        ActionPlan, AgentPolicy, AuditEntry, DesktopHeartbeat, PlanStatus, UiStateSync,
        DESKTOP_HEARTBEAT_FILE, UI_CMD_FILE, UI_STATE_FILE,
    },
    data_root::{now_iso_utc, now_unix_secs},
    layout_audit::{
        apply_app_appearance_to_egui, density_row_height, sidebar_layout_budget, table_page_limit,
    },
    routes::{resolve_route, route_by_index},
    settings_core::{load_settings_in, AppSettings},
    version::{install_button_label, setup_window_title, APP_VERSION},
};

const PAGE_MEMORY: usize = 11;

const NAVS: [&str; 12] = [
    "Overview",
    "Scan",
    "Alerts",
    "Canaries",
    "Quarantine",
    "Startup",
    "Network",
    "Browsers",
    "Cleanup",
    "Activity",
    "Settings",
    "Memory",
];

const SIDEBAR_ORDER: [usize; 12] = [0, 1, 2, 3, 4, 5, 6, 11, 7, 8, 9, 10];

fn page_index_for_slug(slug: &str) -> Option<usize> {
    resolve_route(slug).map(|r| r.index)
}

fn strv(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

struct Task {
    child: Child,
    mode: String,
    start: Instant,
}

#[derive(Clone)]
enum ModalAction {
    RecycleCleanup {
        permanent: bool,
    },
    QuarantineFile {
        path: PathBuf,
        reason: String,
    },
    DeleteVaultItem {
        id: String,
    },
    RestoreVaultItem {
        id: String,
        policy: vault::RestoreConflictPolicy,
    },
    ClearImport,
    ClearCleanCache,
    KillPid {
        pid: u32,
    },
}

struct ConfirmModal {
    title: String,
    body: String,
    confirm_label: String,
    danger: bool,
    action: ModalAction,
}

#[derive(Clone)]
struct UiTestConfig {
    page: usize,
    subtab: Option<usize>,
    width: f32,
    height: f32,
    scale: Option<f32>,
    out_path: Option<PathBuf>,
    timeout_secs: u64,
    fixture: bool,
    started_at: Instant,
    ready_frames: u32,
    requested_shot: bool,
}

impl UiTestConfig {
    fn from_args() -> Option<Self> {
        let args: Vec<String> = env::args().collect();
        let page = args
            .iter()
            .find_map(|s| s.strip_prefix("--ui-test=")?.parse::<usize>().ok())
            .filter(|p| *p < NAVS.len())?;

        let arg_val = |prefix: &str| -> Option<String> {
            args.iter()
                .find_map(|s| s.strip_prefix(prefix).map(String::from))
        };

        let subtab = arg_val("--ui-test-subtab=").and_then(|v| v.parse().ok());
        let width = arg_val("--ui-test-width=")
            .and_then(|v| v.parse::<f32>().ok())
            .unwrap_or(1180.0)
            .clamp(960.0, 3840.0);
        let height = arg_val("--ui-test-height=")
            .and_then(|v| v.parse::<f32>().ok())
            .unwrap_or(780.0)
            .clamp(640.0, 2160.0);
        let scale = arg_val("--ui-test-scale=")
            .and_then(|v| v.parse::<f32>().ok())
            .map(|s| s.clamp(0.75, 2.5));
        let out_path = arg_val("--ui-test-out=").map(PathBuf::from);
        let timeout_secs = arg_val("--ui-test-timeout=")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(15)
            .clamp(2, 120);
        let fixture = args.iter().any(|a| a == "--ui-test-fixture");

        Some(Self {
            page,
            subtab,
            width,
            height,
            scale,
            out_path,
            timeout_secs,
            fixture,
            started_at: Instant::now(),
            ready_frames: 0,
            requested_shot: false,
        })
    }
}

type CleanJob = thread::JoinHandle<Result<(Vec<cleaner::Item>, String), String>>;

struct Desk {
    setup: bool,
    autostart: bool,
    page: usize,
    report: Value,
    browsers: Value,
    mode: String,
    task: Option<Task>,
    progress: Value,
    message: String,
    query: String,
    hide: BTreeMap<String, String>,
    last_dismissed: Option<(String, String)>,
    muted: bool,
    evt: Value,
    active: bool,
    status: Value,
    timer: Instant,
    preview: Vec<cleaner::Item>,
    permanent_clean: bool,
    cleanjob: Option<CleanJob>,
    catalog: Value,
    tab: usize,
    settings_tab: usize,
    extra: Vec<String>,
    startup_allowlist: Vec<String>,
    new_allow_entry: String,
    rules: usize,
    rule_digest: String,
    fast: bool,
    ui_test: Option<UiTestConfig>,
    frame: u32,
    activity_page: usize,
    // Cached view models
    cached_alerts: Vec<(String, Value, String)>,
    vault_items: Vec<vault::VaultEntry>,
    honeypot_state: honeypot::HoneypotState,
    startup_items: Vec<startup::StartupEntry>,
    network_rows: Vec<network::ConnectionRow>,
    modal: Option<ConfirmModal>,
    cache_entries: usize,
    memory_ui: memory_view::MemoryViewState,
    // Local Agent Access state (opt-in, disabled by default)
    agent_policy: AgentPolicy,
    agent_plans: Vec<ActionPlan>,
    agent_audit: Vec<AuditEntry>,
    app_settings: AppSettings,
}

fn load_rule_summary() -> (usize, String) {
    let mut a = Audit {
        dir: data().join("Reports"),
        ..Default::default()
    };
    a.load_db();
    (a.db.len() + a.extra.len(), a.db_fingerprint)
}

impl Desk {
    fn new(setup: bool, ui_test: Option<UiTestConfig>) -> Self {
        let mode = ["quick", "full", "registry", "folder"]
            .into_iter()
            .max_by_key(|m| {
                fs::metadata(data().join(format!("Reports/{m}.json")))
                    .and_then(|v| v.modified())
                    .ok()
            })
            .unwrap_or("quick");
        let open_memory = env::args().any(|a| a == "--memory");
        let initial_page =
            ui_test
                .as_ref()
                .map(|c| c.page)
                .unwrap_or(if open_memory { PAGE_MEMORY } else { 0 });
        let (rules, rule_digest) = load_rule_summary();
        let data_dir = data();
        let mut memory_ui = memory_view::MemoryViewState::new();
        if let Some(ref cfg) = ui_test {
            if let Some(sub) = cfg.subtab {
                memory_ui.sub_tab = memory_view::MemorySubTab::from_index(sub);
            }
            if cfg.fixture {
                memory_ui.load_deterministic_fixture();
            }
        }

        let mut this = Self {
            setup,
            autostart: setup || install::enabled(),
            page: initial_page,
            report: Value::Null,
            browsers: Value::Null,
            mode: mode.into(),
            task: None,
            progress: Value::Null,
            message: String::new(),
            query: String::new(),
            hide: serde_json::from_value(get("dismissed.json")).unwrap_or_default(),
            last_dismissed: None,
            muted: false,
            evt: get("events.json"),
            active: live(),
            status: get("status.json"),
            timer: Instant::now(),
            preview: vec![],
            permanent_clean: false,
            cleanjob: None,
            catalog: cleaner::catalog(),
            tab: 0,
            settings_tab: 0,
            extra: serde_json::from_value(get("folders.json")).unwrap_or_default(),
            startup_allowlist: startup::load_allowlist(),
            new_allow_entry: String::new(),
            rules,
            rule_digest,
            fast: true,
            ui_test,
            frame: 0,
            activity_page: 0,
            cached_alerts: vec![],
            vault_items: vault::list(),
            honeypot_state: honeypot::load_state(),
            startup_items: startup::list_entries(),
            network_rows: vec![],
            modal: None,
            cache_entries: cache::CleanCache::entry_count(),
            memory_ui,
            agent_policy: AgentPolicy::load(&data_dir),
            agent_plans: load_plans(&data_dir),
            agent_audit: load_audit_entries(&data_dir, 25),
            app_settings: load_settings_in(&data_dir),
        };
        this.load(mode);
        this.rebuild_alerts();
        if this.ui_test.as_ref().is_some_and(|c| c.page == 8) {
            this.preview = cleaner::preview().unwrap_or_default();
        }
        this.sync_ui_state();
        this
    }

    fn refresh_agent_state(&mut self) {
        let dir = data();
        self.agent_policy = AgentPolicy::load(&dir);
        self.agent_plans = load_plans(&dir);
        self.agent_audit = load_audit_entries(&dir, 25);
        self.app_settings = load_settings_in(&dir);
    }

    fn pending_plan_count(&self) -> usize {
        self.agent_plans
            .iter()
            .filter(|p| p.status == PlanStatus::Pending)
            .count()
    }

    fn active_subtab_slug(&self) -> Option<String> {
        match self.page {
            PAGE_MEMORY => Some(self.memory_ui.sub_tab.as_slug().into()),
            10 => Some(
                match self.settings_tab {
                    1 => "agent_access",
                    _ => "general",
                }
                .into(),
            ),
            _ => None,
        }
    }

    fn apply_subtab(&mut self, page: usize, subtab: Option<&str>) {
        let Some(sub) = subtab else {
            return;
        };
        match page {
            PAGE_MEMORY => {
                if let Some(t) = memory_view::MemorySubTab::from_slug(sub) {
                    self.memory_ui.sub_tab = t;
                }
            }
            10 => {
                if sub.eq_ignore_ascii_case("agent_access") || sub.eq_ignore_ascii_case("agent") {
                    self.settings_tab = 1;
                } else {
                    self.settings_tab = 0;
                }
            }
            _ => {}
        }
    }

    fn sync_ui_state(&self) {
        let canonical = route_by_index(self.page).canonical_id.to_string();
        let subtab = self.active_subtab_slug();
        let now_iso = now_iso_utc();
        let hb = DesktopHeartbeat {
            pid: std::process::id(),
            active_page: canonical.clone(),
            active_subtab: subtab.clone(),
            updated_at_unix: now_unix_secs(),
            updated_at: now_iso.clone(),
        };
        let _ = put_typed(DESKTOP_HEARTBEAT_FILE, &hb);

        let st = UiStateSync {
            desktop_running: true,
            saved_route: canonical.clone(),
            saved_subtab: subtab.clone(),
            active_page: Some(canonical),
            active_subtab: subtab,
            theme: if theme::is_light() { "light" } else { "dark" }.into(),
            open_alerts: self.open_alert_count(),
            pending_plans: self.pending_plan_count(),
            monitor_active: self.active,
            updated_at: now_iso,
        };
        let _ = put_typed(UI_STATE_FILE, &st);
    }

    fn poll_external_navigation(&mut self) {
        let open_req = get("open_page.json");
        if let Some(slug) = open_req.as_str() {
            if let Some(idx) = page_index_for_slug(slug) {
                self.navigate_to(idx);
            }
            let _ = put("open_page.json", &Value::Null);
        }
        let cmds = get(UI_CMD_FILE);
        if let Some(arr) = cmds.as_array() {
            if !arr.is_empty() {
                for cmd in arr {
                    if cmd["cmd"] == "navigate" {
                        if let Some(slug) = cmd["page"].as_str() {
                            if let Some(idx) = page_index_for_slug(slug) {
                                self.apply_subtab(idx, cmd["subtab"].as_str());
                                self.navigate_to(idx);
                            }
                        }
                    }
                }
                let _ = put(UI_CMD_FILE, &json!([]));
            }
        }
    }

    fn navigate_to(&mut self, i: usize) {
        if i >= NAVS.len() {
            return;
        }
        self.page = i;
        self.query.clear();
        match i {
            4 => self.vault_items = vault::list(),
            5 => self.startup_items = startup::list_entries(),
            6 => self.network_rows = network::snapshot_tcp(),
            10 => self.refresh_agent_state(),
            PAGE_MEMORY => self.memory_ui.set_visible(true),
            _ => {}
        }
        self.sync_ui_state();
    }

    fn is_ui_test_ready(&self) -> bool {
        let Some(ref cfg) = self.ui_test else {
            return false;
        };
        match cfg.page {
            PAGE_MEMORY => self.memory_ui.is_terminal_or_populated(),
            _ => self.frame >= 4,
        }
    }

    fn rebuild_alerts(&mut self) {
        let dir = data();
        let view = RustyScan::scan_core::list_unified_alerts(&dir, true);
        self.hide = serde_json::from_value(get("dismissed.json")).unwrap_or_default();
        let mut out: Vec<(String, Value, String)> = view
            .alerts
            .into_iter()
            .map(|a| (a.alert_id, json!(a.row), a.time))
            .collect();
        out.sort_by_key(|(_, v, _)| match strv(&v[0]) {
            "Match" => 0,
            "Review" => 1,
            _ => 2,
        });
        self.cached_alerts = out;
    }

    fn open_alert_count(&self) -> usize {
        self.cached_alerts
            .iter()
            .filter(|r| !self.hide.contains_key(&r.0))
            .count()
    }

    fn load(&mut self, mode: &str) {
        self.activity_page = 0;
        self.mode = mode.to_string();
        self.report = get(&format!("Reports/{mode}.json"));
        self.browsers = if self.report["profiles"]
            .as_array()
            .is_some_and(|v| !v.is_empty())
        {
            self.report["profiles"].clone()
        } else {
            get("Reports/quick.json")["profiles"].clone()
        };
        if !self.browsers.is_array() {
            self.browsers = get("Reports/full.json")["profiles"].clone()
        }
        self.rebuild_alerts();
    }

    fn start(&mut self, mode: &str, path: Option<PathBuf>) {
        if self.task.is_some() {
            return;
        }
        let mut c = command();
        c.arg(format!("--{mode}"));
        if let Some(p) = path {
            c.arg(p);
        }
        if self.fast {
            c.arg("--fast");
        }
        match c.spawn() {
            Ok(child) => {
                self.task = Some(Task {
                    child,
                    mode: mode.into(),
                    start: Instant::now(),
                });
                self.progress = Value::Null;
                self.message.clear();
            }
            Err(e) => self.message = e.to_string(),
        }
    }

    fn tick(&mut self, ctx: &e::Context) {
        if self.task.is_some() {
            self.progress = get("progress.json");
        }
        if self.timer.elapsed().as_secs() >= 2 {
            self.active = live();
            self.status = get("status.json");
            let new_evt = get("events.json");
            if new_evt != self.evt {
                self.evt = new_evt;
                self.rebuild_alerts();
            }
            self.poll_external_navigation();
            self.refresh_agent_state();
            self.sync_ui_state();
            self.timer = Instant::now();
        }
        if let Some(job) = &mut self.task {
            if let Ok(Some(exit)) = job.child.try_wait() {
                let m = job.mode.clone();
                self.task = None;
                self.progress = Value::Null;
                self.cache_entries = cache::CleanCache::entry_count();
                if matches!(exit.code(), Some(0 | 1 | 3)) {
                    self.load(&m);
                    self.message = format!("{m} scan completed. Review findings in Alerts.");
                } else {
                    self.message = if exit.code() == Some(4) {
                        "Another scan is already running.".into()
                    } else {
                        format!("Scan stopped ({exit}). Previous report retained.")
                    }
                }
            }
        }
        if self.cleanjob.as_ref().is_some_and(|t| t.is_finished()) {
            let j = self.cleanjob.take().unwrap();
            match j.join().unwrap_or(Err("Cleanup stopped".into())) {
                Ok((v, msg)) => {
                    self.preview = v;
                    self.message = msg
                }
                Err(msg) => self.message = msg,
            }
        }
        ctx.request_repaint_after(Duration::from_millis(
            if self.task.is_some() || self.cleanjob.is_some() {
                250
            } else {
                2000
            },
        ));
    }

    fn control_monitor(&mut self) {
        let state = !self.active;
        self.message = match monitor(state) {
            Ok(_) => {
                if state {
                    "Starting background guard...".into()
                } else {
                    "Stopping monitor. Sign-in preference stays unchanged.".into()
                }
            }
            Err(e) => e.to_string(),
        };
    }

    fn execute_modal(&mut self, action: ModalAction) {
        match action {
            ModalAction::RecycleCleanup { permanent } => {
                let rows = std::mem::take(&mut self.preview);
                self.cleanjob = Some(thread::spawn(move || {
                    cleaner::apply(rows, permanent).map(|msg| (vec![], msg))
                }));
            }
            ModalAction::QuarantineFile { path, reason } => {
                self.message = match vault::quarantine(&path, &reason) {
                    Ok(entry) => {
                        self.vault_items = vault::list();
                        format!("Encrypted and quarantined '{}' in Vault.", entry.file_name)
                    }
                    Err(e) => format!("Quarantine failed: {e}"),
                };
            }
            ModalAction::RestoreVaultItem { id, policy } => {
                self.message = match vault::restore_with_policy(&id, policy) {
                    Ok(p) => {
                        self.vault_items = vault::list();
                        format!("Restored to {}. Rescan before opening.", p.display())
                    }
                    Err(e) => format!("Restore stopped: {e}"),
                };
            }
            ModalAction::DeleteVaultItem { id } => {
                self.message = match vault::delete_entry(&id) {
                    Ok(()) => {
                        self.vault_items = vault::list();
                        "Permanently deleted item from Quarantine Vault.".into()
                    }
                    Err(e) => format!("Delete failed: {e}"),
                };
            }
            ModalAction::ClearImport => {
                self.message = match put("fingerprints.json", &Value::Null) {
                    Ok(_) => {
                        let (r, d) = load_rule_summary();
                        self.rules = r;
                        self.rule_digest = d;
                        "Imported signature list cleared. Active rule digest updated automatically."
                            .into()
                    }
                    Err(e) => e.to_string(),
                };
            }
            ModalAction::ClearCleanCache => {
                self.message = match cache::CleanCache::clear() {
                    Ok(_) => {
                        self.cache_entries = 0;
                        "Clean-file scan cache cleared.".into()
                    }
                    Err(e) => e.to_string(),
                };
            }
            ModalAction::KillPid { pid } => {
                self.message = match honeypot::terminate_process(pid) {
                    Ok(()) => format!("Terminated process PID {pid}."),
                    Err(e) => format!("Could not terminate PID {pid}: {e}"),
                };
                self.network_rows = network::snapshot_tcp();
            }
        }
    }

    fn handle_shortcuts(&mut self, ctx: &e::Context) {
        if ctx.wants_keyboard_input() {
            return;
        }
        ctx.input(|i| {
            if i.key_pressed(Key::Escape) && self.modal.is_some() {
                self.modal = None;
                return;
            }
            if i.modifiers.ctrl {
                let target = if i.key_pressed(Key::Num1) {
                    Some(0)
                } else if i.key_pressed(Key::Num2) {
                    Some(1)
                } else if i.key_pressed(Key::Num3) {
                    Some(2)
                } else if i.key_pressed(Key::Num4) {
                    Some(PAGE_MEMORY)
                } else if i.key_pressed(Key::Num5) {
                    Some(4)
                } else if i.key_pressed(Key::Num6) {
                    Some(5)
                } else if i.key_pressed(Key::Num7) {
                    Some(6)
                } else if i.key_pressed(Key::Num8) {
                    Some(8)
                } else if i.key_pressed(Key::Num9) {
                    Some(10)
                } else {
                    None
                };
                if let Some(idx) = target {
                    self.navigate_to(idx);
                }
            }
        });
    }

    fn sidebar(&mut self, ui: &mut Ui, open_alerts: usize) {
        let t = theme::tokens();
        let pending_plans = self.pending_plan_count();

        ui.add_space(6.0);
        ui.horizontal(|u| {
            shield_emblem(u, 26.0, self.active);
            u.add_space(4.0);
            u.vertical(|u| {
                u.label(text_bold("RustyScan", 15.5, t.text_primary));
                u.label(text_mono(format!("v{APP_VERSION}"), 10.5, t.text_muted));
            });
        });
        ui.add_space(10.0);

        let footer_reserve = 56.0_f32;
        let nav_max_h = sidebar_layout_budget(ui.available_height() + 56.0, 56.0, footer_reserve)
            .min((ui.available_height() - footer_reserve).max(120.0));
        e::ScrollArea::vertical()
            .id_salt("sidebar_nav_scroll")
            .max_height(nav_max_h)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for &i in &SIDEBAR_ORDER {
                    let name = NAVS[i];
                    if i == 0 || i == 5 {
                        if i == 5 {
                            ui.add_space(10.0);
                        }
                        ui.horizontal(|u| {
                            u.add_space(8.0);
                            u.label(text_semi(
                                if i == 0 { "PROTECTION" } else { "SYSTEM" },
                                10.0,
                                t.text_muted,
                            ));
                        });
                        ui.add_space(3.0);
                    }

                    let selected = self.page == i;
                    let nav_row_h = density_row_height(&self.app_settings.appearance.density) + 4.0;
                    let (rect, res) = ui.allocate_exact_size(
                        vec2(ui.available_width(), nav_row_h),
                        e::Sense::click(),
                    );
                    if res.clicked() {
                        self.navigate_to(i);
                    }
                    if selected {
                        ui.painter().rect_filled(rect, 6.0, t.accent_soft);
                        let bar = e::Rect::from_min_size(
                            rect.left_top() + vec2(0.0, 5.0),
                            vec2(3.0, rect.height() - 10.0),
                        );
                        ui.painter().rect_filled(bar, 1.5, t.accent);
                    } else if res.hovered() {
                        ui.painter().rect_filled(rect, 6.0, t.bg_surface_hover);
                    }

                    let fg = if selected { t.accent } else { t.text_secondary };
                    let text_c = if selected {
                        t.text_primary
                    } else {
                        t.text_secondary
                    };
                    ui.scope_builder(
                        e::UiBuilder::new().max_rect(e::Rect::from_min_size(
                            rect.min + vec2(10.0, 8.0),
                            vec2(16.0, 16.0),
                        )),
                        |u| nav_icon(u, i, fg),
                    );
                    ui.painter().text(
                        rect.left_center() + vec2(34.0, 0.0),
                        e::Align2::LEFT_CENTER,
                        name,
                        if selected {
                            fonts::semibold(13.0)
                        } else {
                            fonts::regular(13.0)
                        },
                        text_c,
                    );

                    if i == 2 && open_alerts > 0 {
                        ui.painter().text(
                            rect.right_center() - vec2(10.0, 0.0),
                            e::Align2::RIGHT_CENTER,
                            open_alerts.to_string(),
                            fonts::mono(11.5),
                            t.danger,
                        );
                    } else if i == 4 && !self.vault_items.is_empty() {
                        ui.painter().text(
                            rect.right_center() - vec2(10.0, 0.0),
                            e::Align2::RIGHT_CENTER,
                            self.vault_items.len().to_string(),
                            fonts::mono(11.5),
                            t.warning,
                        );
                    } else if i == 10 && pending_plans > 0 {
                        ui.painter().text(
                            rect.right_center() - vec2(10.0, 0.0),
                            e::Align2::RIGHT_CENTER,
                            format!("{pending_plans}"),
                            fonts::mono(11.5),
                            t.accent,
                        );
                    }
                    res.on_hover_cursor(e::CursorIcon::PointingHand);
                }
            });

        ui.separator();
        ui.with_layout(Layout::bottom_up(Align::Min), |u| {
            u.add_space(4.0);
            let rss = fmtbytes(current_rss_bytes());
            u.label(text_mono(
                format!("RAM {rss} | {} sigs", self.rules),
                10.5,
                t.text_muted,
            ));
            u.horizontal(|u| {
                let c = if self.active { t.success } else { t.warning };
                status_dot(u, c);
                u.label(text_semi(
                    if self.active {
                        "Guard Active"
                    } else {
                        "Guard Paused"
                    },
                    11.5,
                    c,
                ));
            });
        });
    }

    fn overview(&mut self, ui: &mut Ui, open_alerts: usize) {
        let t = theme::tokens();
        let pending_plans = self.pending_plan_count();

        if pending_plans > 0 {
            card(ui, |u| {
                split_row(
                    u,
                    540.0,
                    |u| {
                        pill(
                            u,
                            &format!("{pending_plans} Pending Agent Plan(s)"),
                            t.warning,
                            t.warning_soft,
                        );
                        u.label(text_reg(
                            "A local agent requested a guarded action that requires your review.",
                            12.5,
                            t.text_primary,
                        ));
                    },
                    |u| {
                        if compact_button(u, "Review in Settings", BtnKind::Primary) {
                            self.settings_tab = 1;
                            self.navigate_to(10);
                        }
                    },
                );
            });
        }

        let active = self.active;
        let hp_enabled = self.honeypot_state.enabled;
        let canary_len = self.honeypot_state.canaries.len();
        let watched_val = self.status["watched"].to_string();
        let processed_val = self.status["processed"].to_string();
        let cache_entries = self.cache_entries;
        let can_scan = self.task.is_none();
        let mut do_quick = false;
        let mut do_guard = false;
        let mut go_memory = false;
        card(ui, |u| {
            split_row(
                u,
                680.0,
                |u| {
                    shield_emblem(u, 52.0, active);
                    u.add_space(8.0);
                    u.vertical(|u| {
                        u.horizontal_wrapped(|u| {
                            pill(
                                u,
                                if active { "Guard Active" } else { "Guard Paused" },
                                if active { t.success } else { t.warning },
                                if active {
                                    t.success_soft
                                } else {
                                    t.warning_soft
                                },
                            );
                            if hp_enabled {
                                pill(
                                    u,
                                    &format!("{canary_len} Canaries Armed"),
                                    t.info,
                                    t.info_soft,
                                );
                            }
                        });
                        u.add_space(4.0);
                        u.label(text_bold(
                            if active {
                                "Background guard is monitoring this device"
                            } else {
                                "Background monitoring is paused"
                            },
                            17.5,
                            t.text_primary,
                        ));
                        u.label(text_reg(
                            if active {
                                format!(
                                    "Watching {watched_val} roots | {processed_val} files checked | {cache_entries} cached clean files"
                                )
                            } else {
                                "Start the real-time guard to watch downloads, browser extensions, and canary files."
                                    .into()
                            },
                            12.5,
                            t.text_secondary,
                        ));
                    });
                },
                |u| {
                    if can_scan && button(u, "Quick Scan", BtnKind::Primary) {
                        do_quick = true;
                    }
                    if button(
                        u,
                        if active { "Pause Guard" } else { "Start Guard" },
                        BtnKind::Secondary,
                    ) {
                        do_guard = true;
                    }
                    if button(u, "Memory", BtnKind::Secondary) {
                        go_memory = true;
                    }
                },
            );
        });
        if do_quick {
            self.start("quick", None);
        }
        if do_guard {
            self.control_monitor();
        }
        if go_memory {
            self.navigate_to(PAGE_MEMORY);
        }

        let stats = &self.report["stats"];
        let num_str = |i: usize| {
            stats[i][1]
                .as_u64()
                .map(|v| v.to_string())
                .unwrap_or_else(|| "0".into())
        };
        let match_count = stats[0][1].as_u64().unwrap_or(0);

        let cols_count = if ui.available_width() >= 680.0 { 4 } else { 2 };
        let items = [
            (
                "Matches",
                num_str(0),
                if match_count > 0 { t.danger } else { t.success },
            ),
            (
                "Open Alerts",
                open_alerts.to_string(),
                if open_alerts > 0 {
                    t.warning
                } else {
                    t.text_primary
                },
            ),
            (
                "Quarantine Vault",
                self.vault_items.len().to_string(),
                if self.vault_items.is_empty() {
                    t.text_primary
                } else {
                    t.info
                },
            ),
            (
                "Browser Profiles",
                self.browsers
                    .as_array()
                    .map(|v| v.len().to_string())
                    .unwrap_or_else(|| "-".into()),
                t.accent,
            ),
        ];

        for chunk in items.chunks(cols_count) {
            ui.columns(chunk.len(), |cols| {
                for (i, (label, val, color)) in chunk.iter().enumerate() {
                    card(&mut cols[i], |u| {
                        u.label(text_semi(label, 11.5, t.text_muted));
                        u.add_space(2.0);
                        u.label(text_bold(val, 22.0, *color));
                    });
                }
            });
        }

        card(ui, |u| {
            split_row(
                u,
                460.0,
                |u| {
                    u.label(text_semi("Last Scan Summary", 14.5, t.text_primary));
                },
                |u| {
                    if compact_button(u, "View Activity", BtnKind::Secondary) {
                        self.navigate_to(9);
                    }
                },
            );
            u.add_space(4.0);
            if self.report.is_null() {
                u.label(text_reg(
                    "Run a Quick Scan to create a local baseline and inspect browsers, startup items, and recent files.",
                    12.5,
                    t.text_secondary,
                ));
            } else {
                u.label(text_mono(
                    format!(
                        "{} | {}",
                        self.mode.to_uppercase(),
                        strv(&self.report["when"])
                    ),
                    12.0,
                    t.accent,
                ));
                u.label(text_reg(
                    self.report["metrics"]
                        .as_array()
                        .unwrap_or(&vec![])
                        .iter()
                        .map(strv)
                        .collect::<Vec<_>>()
                        .join(" | "),
                    12.5,
                    t.text_secondary,
                ));
            }
        });

        card(ui, |u| {
            split_row(
                u,
                460.0,
                |u| {
                    u.label(text_semi("Priority Review Queue", 14.5, t.text_primary));
                },
                |u| {
                    if compact_button(u, "All Alerts", BtnKind::Secondary) {
                        self.navigate_to(2);
                    }
                },
            );
            u.add_space(4.0);
            let mut shown = 0;
            for (_, v, _) in self
                .cached_alerts
                .iter()
                .filter(|r| !self.hide.contains_key(&r.0))
                .take(4)
            {
                shown += 1;
                let lvl = strv(&v[0]);
                u.horizontal_wrapped(|u| {
                    pill(
                        u,
                        lvl,
                        if lvl == "Match" { t.danger } else { t.warning },
                        if lvl == "Match" {
                            t.danger_soft
                        } else {
                            t.warning_soft
                        },
                    );
                    u.label(text_semi(strv(&v[1]), 12.5, t.text_primary));
                    u.label(text_mono(strv(&v[2]), 11.5, t.text_secondary));
                });
            }
            if shown == 0 {
                u.label(text_reg("No open alerts.", 12.5, t.text_secondary));
            }
        });
    }

    fn scans(&mut self, u: &mut Ui) {
        let t = theme::tokens();
        for (m, title, desc) in [
            (
                "quick",
                "Quick Daily Scan",
                "Parallel hash, PE heuristic, and pattern scan of Downloads, Desktop, Temp, Startup, running processes, tasks, and browser profiles.",
            ),
            (
                "folder",
                "Custom File or Folder",
                "Inspect a specific file or directory including nested ZIP/gzip streams, PE entropy, and IOC patterns.",
            ),
            (
                "registry",
                "Registry & Persistence Audit",
                "Baseline Windows Run keys, Scheduled Tasks, Services, hosts file, and browser policies.",
            ),
            (
                "full",
                "Full Local Drive Scan",
                "Parallel scan across fixed drives using the rule-bound clean-file cache to skip unchanged verified files.",
            ),
        ] {
            card(u, |u| {
                u.label(text_semi(title, 15.0, t.text_primary));
                u.label(text_reg(desc, 12.5, t.text_secondary));
                u.add_space(6.0);
                u.horizontal_wrapped(|u| {
                    u.add_enabled_ui(self.task.is_none(), |u| {
                        if m == "folder" {
                            if button(u, "Choose File", BtnKind::Primary) {
                                if let Some(p) = rfd::FileDialog::new().pick_file() {
                                    self.start(m, Some(p));
                                }
                            }
                            if button(u, "Choose Folder", BtnKind::Secondary) {
                                if let Some(p) = rfd::FileDialog::new().pick_folder() {
                                    self.start(m, Some(p));
                                }
                            }
                        } else if button(u, "Start Scan", BtnKind::Primary) {
                            self.start(m, None);
                        }
                    });
                    if data().join(format!("Reports/{m}.json")).exists()
                        && button(u, "Last Report", BtnKind::Secondary)
                    {
                        self.load(m);
                        self.navigate_to(9);
                    }
                });
            });
        }
    }

    fn alerts_page(&mut self, u: &mut Ui) {
        let t = theme::tokens();
        let mut undo_dismiss = false;
        split_row(
            u,
            520.0,
            |u| {
                if subtab_button(u, "Open Alerts", !self.muted) {
                    self.muted = false;
                }
                if subtab_button(u, &format!("Dismissed ({})", self.hide.len()), self.muted) {
                    self.muted = true;
                }
            },
            |u| {
                if self.last_dismissed.is_some()
                    && compact_button(u, "Undo Last Dismiss", BtnKind::Secondary)
                {
                    undo_dismiss = true;
                }
            },
        );
        if undo_dismiss {
            if let Some((k, _)) = self.last_dismissed.take() {
                let _ = RustyScan::scan_core::restore_alert(&data(), &k);
                self.rebuild_alerts();
                self.message = "Restored last dismissed alert.".into();
            }
        }
        u.add_space(6.0);
        search_input(
            u,
            &mut self.query,
            "Filter alerts by path, rule, or profile...",
        );
        let q = self.query.to_lowercase();
        let mut shown = 0;

        if self.muted {
            for (key, label) in self.hide.clone() {
                if !label.to_lowercase().contains(&q) {
                    continue;
                }
                shown += 1;
                card(u, |u| {
                    u.label(text_reg(label, 12.5, t.text_primary));
                    u.add_space(4.0);
                    if compact_button(u, "Restore Alert", BtnKind::Secondary) {
                        let _ = RustyScan::scan_core::restore_alert(&data(), &key);
                        self.rebuild_alerts();
                    }
                });
            }
        } else {
            let alerts = self.cached_alerts.clone();
            for (k, v, when) in alerts {
                if self.hide.contains_key(&k) || !v.to_string().to_lowercase().contains(&q) {
                    continue;
                }
                shown += 1;
                card(u, |u| {
                    let level = strv(&v[0]);
                    let section = strv(&v[1]);
                    let target = strv(&v[2]);
                    let why = strv(&v[3]);
                    let confidence = if level == "Match" && section.contains("fingerprint") {
                        "High confidence (hash match)"
                    } else if level == "Match" {
                        "Elevated confidence"
                    } else {
                        "Needs review"
                    };
                    split_row(
                        u,
                        560.0,
                        |u| {
                            pill(
                                u,
                                &level.to_uppercase(),
                                if level == "Match" {
                                    t.danger
                                } else {
                                    t.warning
                                },
                                if level == "Match" {
                                    t.danger_soft
                                } else {
                                    t.warning_soft
                                },
                            );
                            pill(u, section, t.info, t.info_soft);
                            u.label(text_reg(confidence, 11.5, t.text_muted));
                        },
                        |u| {
                            u.label(text_mono(&when, 11.5, t.text_muted));
                        },
                    );
                    u.add_space(4.0);
                    u.label(text_mono(target, 12.5, t.text_primary));
                    u.label(text_reg(why, 12.5, t.text_secondary));
                    u.add_space(6.0);
                    u.horizontal_wrapped(|u| {
                        let p = Path::new(target);
                        if p.is_absolute() && p.is_file() {
                            if compact_button(u, "Quarantine to Vault", BtnKind::Danger) {
                                self.modal = Some(ConfirmModal {
                                    title: "Quarantine File".into(),
                                    body: format!(
                                        "Encrypt and move '{}' into the DPAPI-protected Quarantine Vault? You can restore or delete it anytime from the Quarantine tab.",
                                        p.display()
                                    ),
                                    confirm_label: "Quarantine".into(),
                                    danger: true,
                                    action: ModalAction::QuarantineFile {
                                        path: p.to_path_buf(),
                                        reason: why.to_string(),
                                    },
                                });
                            }
                            if compact_button(u, "Rescan", BtnKind::Secondary) {
                                self.start("folder", Some(p.to_path_buf()));
                            }
                        }
                        if compact_button(u, "Dismiss", BtnKind::Secondary) {
                            let label = format!("{section} | {target} | {why}");
                            if let Ok((canon_key, _)) =
                                RustyScan::scan_core::dismiss_alert(&data(), &k, &label)
                            {
                                self.last_dismissed = Some((canon_key, label));
                                self.rebuild_alerts();
                            }
                        }
                    });
                });
            }
        }
        if shown == 0 {
            u.label(text_reg("No matching alerts.", 13.0, t.text_secondary));
        }
    }

    fn honeypot_page(&mut self, u: &mut Ui) {
        let t = theme::tokens();
        card(u, |u| {
            split_row(
                u,
                500.0,
                |u| {
                    u.label(text_semi("Canary Tripwires", 15.0, t.text_primary));
                },
                |u| {
                    pill(
                        u,
                        if self.honeypot_state.enabled {
                            "Armed"
                        } else {
                            "Disarmed"
                        },
                        if self.honeypot_state.enabled {
                            t.success
                        } else {
                            t.text_muted
                        },
                        if self.honeypot_state.enabled {
                            t.success_soft
                        } else {
                            t.bg_elevated
                        },
                    );
                },
            );
            u.label(text_reg(
                "Plants harmless decoy files in isolated canary paths under RustyScan local storage. If an external process touches a canary while the guard is active, RustyScan raises an alert and records the accessing process.",
                12.5,
                t.text_secondary,
            ));
            u.add_space(8.0);
            u.horizontal_wrapped(|u| {
                if !self.honeypot_state.enabled {
                    if button(u, "Arm Canary Files", BtnKind::Primary) {
                        match honeypot::arm() {
                            Ok(st) => {
                                self.honeypot_state = st;
                                self.message =
                                    "Canary files armed. Keep the Guard active to monitor them."
                                        .into();
                            }
                            Err(e) => self.message = format!("Failed to arm canaries: {e}"),
                        }
                    }
                } else if button(u, "Disarm & Remove Canaries", BtnKind::Danger) {
                    match honeypot::disarm() {
                        Ok(st) => {
                            self.honeypot_state = st;
                            self.message = "All decoy canary files removed.".into();
                        }
                        Err(e) => self.message = format!("Failed to disarm: {e}"),
                    }
                }
            });
        });

        for c in &self.honeypot_state.canaries {
            card(u, |u| {
                u.horizontal_wrapped(|u| {
                    u.label(text_semi(&c.label, 13.5, t.text_primary));
                    pill(u, &c.category, t.info, t.info_soft);
                });
                u.label(text_mono(&c.path, 11.5, t.text_secondary));
            });
        }
    }

    fn vault_page(&mut self, u: &mut Ui) {
        let t = theme::tokens();
        card(u, |u| {
            split_row(
                u,
                460.0,
                |u| {
                    u.label(text_semi(
                        "Encrypted Quarantine Vault",
                        15.0,
                        t.text_primary,
                    ));
                },
                |u| {
                    if compact_button(u, "Refresh", BtnKind::Secondary) {
                        self.vault_items = vault::list();
                    }
                },
            );
            u.label(text_reg(
                "Quarantined files are encrypted with ChaCha20-Poly1305 using a Windows DPAPI-protected per-user key. Restoring refuses to overwrite an existing file by default; use Restore as Copy if the original path is occupied.",
                12.5,
                t.text_secondary,
            ));
        });

        if self.vault_items.is_empty() {
            u.label(text_reg(
                "Quarantine Vault is empty.",
                13.0,
                t.text_secondary,
            ));
            return;
        }
        for item in self.vault_items.clone() {
            let conflict = Path::new(&item.original_path).exists();
            card(u, |u| {
                u.horizontal_wrapped(|u| {
                    pill(u, "Encrypted", t.danger, t.danger_soft);
                    u.label(text_semi(&item.file_name, 13.5, t.text_primary));
                    u.label(text_mono(fmtbytes(item.size), 11.5, t.text_muted));
                    if conflict {
                        pill(u, "Path Exists", t.warning, t.warning_soft);
                    }
                });
                u.label(text_mono(&item.original_path, 11.5, t.text_secondary));
                u.label(text_reg(
                    format!("{} | {}", item.quarantined_at, item.reason),
                    12.0,
                    t.text_muted,
                ));
                u.add_space(6.0);
                u.horizontal_wrapped(|u| {
                    if !conflict && compact_button(u, "Restore", BtnKind::Secondary) {
                        self.modal = Some(ConfirmModal {
                            title: "Restore Quarantined File".into(),
                            body: format!(
                                "Decrypt and restore '{}' to its original path?",
                                item.file_name
                            ),
                            confirm_label: "Restore".into(),
                            danger: false,
                            action: ModalAction::RestoreVaultItem {
                                id: item.id.clone(),
                                policy: vault::RestoreConflictPolicy::Refuse,
                            },
                        });
                    }
                    if conflict && compact_button(u, "Restore as Renamed Copy", BtnKind::Secondary) {
                        self.modal = Some(ConfirmModal {
                            title: "Restore as Renamed Copy".into(),
                            body: format!(
                                "A file already exists at '{}'. Decrypt and restore '{}' next to it with a '.restored' suffix without overwriting the existing file?",
                                item.original_path, item.file_name
                            ),
                            confirm_label: "Restore Copy".into(),
                            danger: false,
                            action: ModalAction::RestoreVaultItem {
                                id: item.id.clone(),
                                policy: vault::RestoreConflictPolicy::Rename,
                            },
                        });
                    }
                    if compact_button(u, "Delete Permanently", BtnKind::Danger) {
                        self.modal = Some(ConfirmModal {
                            title: "Delete Permanently".into(),
                            body: format!(
                                "Permanently destroy '{}' from the Quarantine Vault? This cannot be undone.",
                                item.file_name
                            ),
                            confirm_label: "Delete".into(),
                            danger: true,
                            action: ModalAction::DeleteVaultItem {
                                id: item.id.clone(),
                            },
                        });
                    }
                });
            });
        }
    }

    fn startup_page(&mut self, u: &mut Ui) {
        let t = theme::tokens();
        card(u, |u| {
            split_row(
                u,
                460.0,
                |u| {
                    u.label(text_semi(
                        "Startup & Persistence Manager",
                        15.0,
                        t.text_primary,
                    ));
                },
                |u| {
                    if compact_button(u, "Refresh", BtnKind::Secondary) {
                        self.startup_items = startup::list_entries();
                    }
                },
            );
            u.label(text_reg(
                "Inspect Windows Run keys and disable unwanted user-level auto-start entries. Protected items on your startup allowlist (configurable in Settings) are locked against accidental disabling.",
                12.5,
                t.text_secondary,
            ));
        });

        search_input(
            u,
            &mut self.query,
            "Filter startup entries by name or command...",
        );
        let q = self.query.to_lowercase();
        for item in self.startup_items.clone() {
            if !format!("{} {}", item.name, item.command)
                .to_lowercase()
                .contains(&q)
            {
                continue;
            }
            card(u, |u| {
                split_row(
                    u,
                    600.0,
                    |u| {
                        u.label(text_semi(&item.name, 13.5, t.text_primary));
                        pill(
                            u,
                            if item.enabled { "Enabled" } else { "Disabled" },
                            if item.enabled {
                                t.success
                            } else {
                                t.text_muted
                            },
                            if item.enabled {
                                t.success_soft
                            } else {
                                t.bg_elevated
                            },
                        );
                        if item.protected {
                            pill(u, "Protected", t.info, t.info_soft);
                        }
                        if item.suspicious {
                            pill(u, "Suspicious", t.danger, t.danger_soft);
                        }
                        pill(u, &item.location, t.text_secondary, t.bg_elevated);
                    },
                    |u| {
                        if item.can_toggle {
                            let lbl = if item.enabled { "Disable" } else { "Re-enable" };
                            let kind = if item.enabled {
                                BtnKind::Danger
                            } else {
                                BtnKind::Primary
                            };
                            if compact_button(u, lbl, kind) {
                                self.message = match startup::toggle_user_entry(&item) {
                                    Ok(m) => {
                                        self.startup_items = startup::list_entries();
                                        m
                                    }
                                    Err(e) => e.to_string(),
                                };
                            }
                        }
                    },
                );
                u.label(text_mono(&item.command, 11.5, t.text_secondary));
            });
        }
    }

    fn network_page(&mut self, u: &mut Ui) {
        let t = theme::tokens();
        card(u, |u| {
            split_row(
                u,
                480.0,
                |u| {
                    u.label(text_semi("Active TCP Connections", 15.0, t.text_primary));
                },
                |u| {
                    if compact_button(u, "Refresh Snapshot", BtnKind::Primary) {
                        self.network_rows = network::snapshot_tcp();
                    }
                },
            );
            u.label(text_reg(
                "Maps active IPv4 TCP connections to Windows processes and flags external traffic from temporary/Downloads executables or local blocklist matches.",
                12.5,
                t.text_secondary,
            ));
        });

        search_input(u, &mut self.query, "Filter by process, IP, or port...");
        let q = self.query.to_lowercase();
        for r in self.network_rows.clone().into_iter().take(120) {
            if !format!(
                "{} {} {} {}",
                r.process_name, r.remote_addr, r.local_addr, r.state
            )
            .to_lowercase()
            .contains(&q)
            {
                continue;
            }
            card(u, |u| {
                split_row(
                    u,
                    660.0,
                    |u| {
                        if r.suspicious {
                            pill(u, "Suspicious", t.danger, t.danger_soft);
                        }
                        pill(u, r.state, t.info, t.info_soft);
                        u.label(text_semi(
                            format!("{} (PID {})", r.process_name, r.pid),
                            13.0,
                            t.text_primary,
                        ));
                    },
                    |u| {
                        u.label(text_mono(
                            format!("{} -> {}", r.local_addr, r.remote_addr),
                            12.0,
                            t.accent,
                        ));
                    },
                );
                if !r.process_path.is_empty() {
                    u.label(text_mono(&r.process_path, 11.5, t.text_muted));
                }
                if r.suspicious {
                    u.label(text_reg(&r.reason, 12.0, t.danger));
                    u.horizontal_wrapped(|u| {
                        if compact_button(u, "Suspend", BtnKind::Secondary) {
                            match honeypot::suspend_process(r.pid) {
                                Ok(_) => {
                                    self.message =
                                        format!("Suspended PID {} ({}).", r.pid, r.process_name)
                                }
                                Err(err) => {
                                    self.message =
                                        format!("Could not suspend PID {}: {}", r.pid, err)
                                }
                            }
                        }
                        if compact_button(u, "Terminate Process", BtnKind::Danger) {
                            self.modal = Some(ConfirmModal {
                                title: "Terminate Process".into(),
                                body: format!(
                                    "Force-terminate {} (PID {})?",
                                    r.process_name, r.pid
                                ),
                                confirm_label: "Terminate".into(),
                                danger: true,
                                action: ModalAction::KillPid { pid: r.pid },
                            });
                        }
                    });
                }
            });
        }
    }

    fn browsers_page(&mut self, u: &mut Ui) {
        let t = theme::tokens();
        search_input(u, &mut self.query, "Search by browser or profile name...");
        let q = self.query.to_lowercase();
        if !self.browsers.is_array() {
            if button(u, "Scan Browsers", BtnKind::Primary) {
                self.start("quick", None);
            }
            return;
        }
        for r in self.browsers.as_array().unwrap() {
            if !format!("{} {}", strv(&r[0]), strv(&r[1]))
                .to_lowercase()
                .contains(&q)
            {
                continue;
            }
            let size = |i: usize| fmtbytes(strv(&r[i]).parse().unwrap_or(0));
            card(u, |u| {
                split_row(
                    u,
                    500.0,
                    |u| {
                        u.label(text_semi(strv(&r[1]), 14.0, t.text_primary));
                        pill(u, strv(&r[0]), t.success, t.success_soft);
                    },
                    |u| {
                        u.label(text_mono(
                            format!("{} extensions", strv(&r[2])),
                            11.5,
                            t.text_muted,
                        ));
                    },
                );
                u.label(text_reg(
                    format!(
                        "Cache {} | Over 30 days {} | Site & DB files {}",
                        size(3),
                        size(4),
                        size(5)
                    ),
                    12.5,
                    t.text_secondary,
                ));
            });
        }
    }

    fn preview_cleanup(&mut self) {
        self.cleanjob = Some(thread::spawn(|| {
            cleaner::preview()
                .map(|v| {
                    let msg = format!(
                        "Found {} cleanable locations. Safe items are auto-selected.",
                        v.len()
                    );
                    (v, msg)
                })
                .map_err(|e| e.to_string())
        }));
    }

    fn cleanup_page(&mut self, u: &mut Ui) {
        let t = theme::tokens();
        u.horizontal_wrapped(|u| {
            if subtab_button(u, "Smart Cleanup", self.tab == 0) {
                self.tab = 0;
                self.query.clear();
            }
            if subtab_button(u, "Rule Catalog (289)", self.tab == 1) {
                self.tab = 1;
                self.query.clear();
            }
        });
        u.add_space(8.0);

        if self.tab == 1 {
            search_input(u, &mut self.query, "Search cleanup rules...");
            let q = self.query.to_lowercase();
            for (key, rule) in self.catalog.as_object().unwrap() {
                let title = format!("{} | {}", strv(&rule["name"]), strv(&rule["title"]));
                if !format!("{key} {title}").to_lowercase().contains(&q) {
                    continue;
                }
                let n = self.preview.iter().filter(|r| r.key == *key).count();
                u.horizontal_wrapped(|u| {
                    u.label(text_semi(&title, 13.0, t.text_primary));
                    if n > 0 {
                        pill(u, &format!("{n} items"), t.success, t.success_soft);
                    } else if cleaner::permitted(key) {
                        pill(u, "Supported", t.info, t.info_soft);
                    } else {
                        pill(u, "Reference", t.text_muted, t.bg_elevated);
                    }
                });
                u.label(text_reg(strv(&rule["description"]), 12.0, t.text_secondary));
                u.separator();
            }
            return;
        }

        card(u, |u| {
            u.label(text_semi("System & Browser Cleanup", 15.0, t.text_primary));
            u.label(text_reg(
                "Safe caches (GPU/shader caches, Windows Temp, thumbnails, crash dumps, package caches) are selected by default. Running apps are protected automatically.",
                12.5,
                t.text_secondary,
            ));
            u.add_space(6.0);
            if self.cleanjob.is_some() {
                u.spinner();
                return;
            }
            u.horizontal_wrapped(|u| {
                if button(u, "Scan & Preview", BtnKind::Primary) {
                    self.preview_cleanup();
                }
                if button(u, "Select Safe Only", BtnKind::Secondary) {
                    for x in &mut self.preview {
                        x.select = x.safe;
                    }
                }
                if button(u, "Clear All", BtnKind::Secondary) {
                    for x in &mut self.preview {
                        x.select = false;
                    }
                }
                u.checkbox(
                    &mut self.permanent_clean,
                    "Permanent delete (bypass Recycle Bin)",
                );
            });
        });

        let count = self.preview.iter().filter(|x| x.select).count();
        let bytes: u64 = self
            .preview
            .iter()
            .filter(|x| x.select)
            .map(|x| x.bytes)
            .sum();
        split_row(
            u,
            520.0,
            |u| {
                u.label(text_semi(
                    format!("{count} selected | {} reclaimable", fmtbytes(bytes)),
                    13.5,
                    t.accent,
                ));
            },
            |u| {
                if count > 0 && self.cleanjob.is_none() {
                    let lbl = if self.permanent_clean {
                        "Permanently Clean Selected"
                    } else {
                        "Recycle Selected"
                    };
                    if button(u, lbl, BtnKind::Danger) {
                        let perm = self.permanent_clean;
                        self.modal = Some(ConfirmModal {
                            title: "Confirm Cleanup".into(),
                            body: format!(
                                "{} {count} selected locations ({})? Close affected apps first.",
                                if perm {
                                    "Permanently delete"
                                } else {
                                    "Send to Recycle Bin:"
                                },
                                fmtbytes(bytes)
                            ),
                            confirm_label: if perm { "Delete" } else { "Recycle" }.into(),
                            danger: perm,
                            action: ModalAction::RecycleCleanup { permanent: perm },
                        });
                    }
                }
            },
        );
        u.add_space(6.0);
        search_input(u, &mut self.query, "Filter cleanable locations...");
        let q = self.query.to_lowercase();
        for x in &mut self.preview {
            let p = x.p.to_string_lossy();
            if !format!("{} {} {p}", x.key, x.label)
                .to_lowercase()
                .contains(&q)
            {
                continue;
            }
            u.horizontal_wrapped(|u| {
                u.add_enabled(
                    !x.blocked,
                    e::Checkbox::new(&mut x.select, text_semi(&x.label, 13.0, t.text_primary)),
                );
                let (fg, bg) = match x.tier {
                    cleaner::SafetyTier::Safe => (t.success, t.success_soft),
                    cleaner::SafetyTier::Moderate => (t.warning, t.warning_soft),
                    cleaner::SafetyTier::Sensitive => (t.danger, t.danger_soft),
                };
                pill(u, x.tier.label(), fg, bg);
                u.label(text_mono(
                    format!("{} | {} files", fmtbytes(x.bytes), x.count),
                    11.5,
                    t.text_muted,
                ));
                if x.blocked {
                    pill(u, "App Running", t.warning, t.warning_soft);
                }
            });
            u.label(text_mono(p, 11.0, t.text_muted));
            u.separator();
        }
    }

    fn activity_page(&mut self, u: &mut Ui) {
        let t = theme::tokens();
        u.horizontal_wrapped(|u| {
            for m in ["quick", "registry", "full", "folder"] {
                if subtab_button(u, &m.to_uppercase(), self.mode == m) {
                    self.load(m);
                    self.query.clear();
                }
            }
        });
        if self.report.is_null() {
            u.add_space(8.0);
            u.label(text_reg(
                "No saved report for this scan mode.",
                13.0,
                t.text_secondary,
            ));
            return;
        }
        u.add_space(6.0);
        let rd = strv(&self.report["rule_digest"]);
        let digest_short = if rd.len() > 20 { &rd[..20] } else { rd };
        u.label(text_mono(
            format!(
                "{}{}",
                strv(&self.report["when"]),
                if digest_short.is_empty() {
                    String::new()
                } else {
                    format!(" | Rules {digest_short}...")
                }
            ),
            11.5,
            t.accent,
        ));
        search_input(
            u,
            &mut self.query,
            "Filter findings by task, service, file, or rule...",
        );
        let q = self.query.to_lowercase();
        let rows: Vec<&Value> = self.report["findings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|row| {
                q.is_empty()
                    || row.as_array().is_some_and(|fields| {
                        fields.iter().any(|v| strv(v).to_lowercase().contains(&q))
                    })
            })
            .collect();
        let page_sz = table_page_limit(self.app_settings.navigation.table_page_size);
        let pages = rows.len().div_ceil(page_sz).max(1);
        self.activity_page = self.activity_page.min(pages - 1);
        let cur_p = self.activity_page;
        let mut next_p = cur_p;
        split_row(
            u,
            460.0,
            |u| {
                u.label(text_mono(
                    format!("{} rows | Page {} / {}", rows.len(), cur_p + 1, pages),
                    12.0,
                    t.text_muted,
                ));
            },
            |u| {
                if cur_p + 1 < pages && compact_button(u, "Next", BtnKind::Secondary) {
                    next_p = cur_p + 1;
                }
                if cur_p > 0 && compact_button(u, "Previous", BtnKind::Secondary) {
                    next_p = cur_p - 1;
                }
            },
        );
        self.activity_page = next_p;
        u.add_space(6.0);
        for row in rows
            .into_iter()
            .skip(page_sz * self.activity_page)
            .take(page_sz)
        {
            u.horizontal_wrapped(|u| {
                pill(u, strv(&row[1]), t.info, t.info_soft);
                if self.app_settings.navigation.show_advanced_columns && !strv(&row[0]).is_empty() {
                    pill(u, strv(&row[0]), t.text_muted, t.bg_elevated);
                }
                u.label(text_mono(strv(&row[2]), 12.0, t.text_primary));
            });
            u.label(text_reg(strv(&row[3]), 12.0, t.text_secondary));
            u.separator();
        }
    }

    fn settings_page(&mut self, u: &mut Ui) {
        let t = theme::tokens();
        let pending = self.pending_plan_count();
        u.horizontal_wrapped(|u| {
            if subtab_button(u, "General & Rules", self.settings_tab == 0) {
                self.settings_tab = 0;
            }
            let agent_lbl = if pending > 0 {
                format!("Agent Access ({pending} pending)")
            } else {
                "Agent Access".to_string()
            };
            if subtab_button(u, &agent_lbl, self.settings_tab == 1) {
                self.settings_tab = 1;
                self.refresh_agent_state();
            }
        });
        u.add_space(8.0);

        if self.settings_tab == 1 {
            self.settings_agent_access(u);
            return;
        }

        card(u, |u| {
            u.label(text_semi(
                "Signature Databases & Clean Cache",
                15.0,
                t.text_primary,
            ));
            let short_dig = if self.rule_digest.len() > 22 {
                &self.rule_digest[..22]
            } else {
                &self.rule_digest
            };
            u.label(text_reg(
                format!(
                    "{} active hash indicators + PE Heuristics + pattern rules | {} cached clean files.",
                    self.rules, self.cache_entries
                ),
                12.5,
                t.text_secondary,
            ));
            u.label(text_mono(
                format!("Active rule digest: {short_dig}... (cache automatically invalidates when rules change)"),
                11.5,
                t.text_muted,
            ));
            u.add_space(6.0);
            u.horizontal_wrapped(|u| {
                if button(u, "Import Hash List", BtnKind::Primary) {
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter("Signatures", &["hsb", "hdb", "ndb", "txt"])
                        .pick_file()
                    {
                        self.message = match bounded(&path, 32 * MB)
                            .and_then(|b| String::from_utf8(b).ok())
                        {
                            None => "Unreadable, oversized (>32 MiB), or invalid UTF-8 list.".into(),
                            Some(raw) => match scan::parse_list(&raw) {
                                Err(err) => err,
                                Ok(entries) => match put("fingerprints.json", &json!(raw)) {
                                    Ok(_) => {
                                        let (r, d) = load_rule_summary();
                                        self.rules = r;
                                        self.rule_digest = d;
                                        format!(
                                            "Imported {} signatures. Rule digest updated; no manual cache reset needed.",
                                            entries.len()
                                        )
                                    }
                                    Err(err) => err.to_string(),
                                },
                            },
                        };
                    }
                }
                if button(u, "Clear Import", BtnKind::Secondary) {
                    self.modal = Some(ConfirmModal {
                        title: "Clear Imported Signatures".into(),
                        body: "Remove your custom imported hash list? Built-in rules stay active."
                            .into(),
                        confirm_label: "Clear".into(),
                        danger: true,
                        action: ModalAction::ClearImport,
                    });
                }
                if button(u, "Clear Scan Cache", BtnKind::Secondary) {
                    self.modal = Some(ConfirmModal {
                        title: "Clear Clean-File Cache".into(),
                        body: "Reset the clean-file verdict cache? Your next scan will re-hash all files."
                            .into(),
                        confirm_label: "Reset Cache".into(),
                        danger: false,
                        action: ModalAction::ClearCleanCache,
                    });
                }
            });
        });

        card(u, |u| {
            u.label(text_semi(
                "Background Guard, Watched Folders & Startup Allowlist",
                15.0,
                t.text_primary,
            ));
            if install::installed() {
                if u.checkbox(
                    &mut self.autostart,
                    "Start real-time guard automatically at Windows sign-in",
                )
                .changed()
                {
                    if let Err(e) = install::set_startup(self.autostart) {
                        self.autostart = install::enabled();
                        self.message = e.to_string();
                    }
                }
            } else {
                u.label(text_reg(
                    "Running in portable mode. Run RustyScan-Setup.exe to register sign-in startup.",
                    12.5,
                    t.warning,
                ));
            }
            u.add_space(6.0);

            u.label(text_semi("Extra Monitored Folders", 13.0, t.text_primary));
            let mut remove_idx = None;
            for (i, folder) in self.extra.iter().enumerate() {
                split_row(
                    u,
                    480.0,
                    |u| {
                        u.label(text_mono(folder, 11.5, t.text_secondary));
                    },
                    |u| {
                        if compact_button(u, "Remove", BtnKind::Secondary) {
                            remove_idx = Some(i);
                        }
                    },
                );
            }
            if let Some(i) = remove_idx {
                self.extra.remove(i);
                // Fixed v3.1.0 bug: persisted to "watch.json" instead of "folders.json"
                let _ = put("folders.json", &json!(self.extra));
                self.message = "Removed extra watched folder.".into();
            }
            u.horizontal_wrapped(|u| {
                if compact_button(u, "Add Watched Folder", BtnKind::Secondary) {
                    if let Some(p) = rfd::FileDialog::new().pick_folder() {
                        let s = p.to_string_lossy().to_string();
                        if !self.extra.contains(&s) && self.extra.len() < 12 {
                            self.extra.push(s);
                            let _ = put("folders.json", &json!(self.extra));
                            self.message = "Added extra watched folder.".into();
                        }
                    }
                }
                if compact_button(u, "Open Local Data Folder", BtnKind::Secondary) {
                    let _ = fs::create_dir_all(data());
                    report::open(&data());
                }
            });

            u.add_space(8.0);
            u.separator();
            u.add_space(6.0);
            u.label(text_semi(
                "Protected Startup Allowlist",
                13.0,
                t.text_primary,
            ));
            u.label(text_reg(
                "Entries matching these names are locked against accidental disabling in Startup Manager.",
                11.5,
                t.text_muted,
            ));
            let mut rm_allow = None;
            u.horizontal_wrapped(|u| {
                for (i, entry) in self.startup_allowlist.iter().enumerate() {
                    pill(u, entry, t.info, t.info_soft);
                    if u.small_button("x").on_hover_text("Remove").clicked() {
                        rm_allow = Some(i);
                    }
                }
            });
            if let Some(i) = rm_allow {
                self.startup_allowlist.remove(i);
                let _ = startup::save_allowlist(&self.startup_allowlist);
                self.startup_items = startup::list_entries();
            }
            u.horizontal(|u| {
                u.add(
                    e::TextEdit::singleline(&mut self.new_allow_entry)
                        .hint_text("Add startup name (e.g. AudioService)")
                        .desired_width(240.0),
                );
                if compact_button(u, "Add", BtnKind::Secondary) {
                    let v = self.new_allow_entry.trim().to_string();
                    if !v.is_empty() && !self.startup_allowlist.contains(&v) {
                        self.startup_allowlist.push(v);
                        let _ = startup::save_allowlist(&self.startup_allowlist);
                        self.startup_items = startup::list_entries();
                        self.new_allow_entry.clear();
                    }
                }
            });
        });
    }

    fn settings_agent_access(&mut self, u: &mut Ui) {
        let t = theme::tokens();
        let dir = data();

        card(u, |u| {
            split_row(
                u,
                520.0,
                |u| {
                    u.label(text_semi(
                        "Local Agent Access (rustyscanctl / MCP stdio)",
                        15.0,
                        t.text_primary,
                    ));
                },
                |u| {
                    pill(
                        u,
                        if self.agent_policy.enabled {
                            "Enabled"
                        } else {
                            "Disabled (Default)"
                        },
                        if self.agent_policy.enabled {
                            t.success
                        } else {
                            t.text_muted
                        },
                        if self.agent_policy.enabled {
                            t.success_soft
                        } else {
                            t.bg_elevated
                        },
                    );
                },
            );
            u.label(text_reg(
                "Allows local AI coding agents (Codex, OpenCode, Claude Code) to inspect RustyScan over local CLI or MCP stdio. Strictly local current-user-only (no HTTP listener). Consequential mutations require your independent approval below.",
                12.5,
                t.text_secondary,
            ));
            u.add_space(6.0);

            let mut dirty = false;
            if u.checkbox(&mut self.agent_policy.enabled, "Enable local agent access")
                .changed()
            {
                dirty = true;
            }
            u.add_enabled_ui(self.agent_policy.enabled, |u| {
                if u.checkbox(
                    &mut self.agent_policy.allow_read,
                    "Allow read-only inspection (health, memory, scans, reports, alerts, startup, network)",
                )
                .changed()
                {
                    dirty = true;
                }
                if u.checkbox(
                    &mut self.agent_policy.allow_scoped_write,
                    "Allow scoped actions & human-approved plans (scans, exports, alert dismiss, plan creation)",
                )
                .changed()
                {
                    dirty = true;
                }
                u.horizontal(|u| {
                    u.label(text_reg(
                        "Approval plan timeout (seconds):",
                        12.0,
                        t.text_secondary,
                    ));
                    if u.add(
                        e::DragValue::new(&mut self.agent_policy.approval_ttl_secs)
                            .range(60..=3600)
                            .speed(30),
                    )
                    .changed()
                    {
                        dirty = true;
                    }
                });
            });

            if dirty {
                let _ = self.agent_policy.save(&dir);
                self.message = if self.agent_policy.enabled {
                    "Updated local agent access policy.".into()
                } else {
                    "Local agent access disabled.".into()
                };
            }
        });

        // Pending Action Plans (Human-only approval gate)
        card(u, |u| {
            split_row(
                u,
                480.0,
                |u| {
                    u.label(text_semi("Pending Approval Plans", 14.5, t.text_primary));
                },
                |u| {
                    if compact_button(u, "Refresh", BtnKind::Secondary) {
                        self.refresh_agent_state();
                    }
                },
            );
            let pending: Vec<ActionPlan> = self
                .agent_plans
                .iter()
                .filter(|p| p.status == PlanStatus::Pending)
                .cloned()
                .collect();
            if pending.is_empty() {
                u.label(text_reg(
                    "No pending plans waiting for approval.",
                    12.5,
                    t.text_muted,
                ));
            } else {
                for plan in pending {
                    u.separator();
                    split_row(
                        u,
                        600.0,
                        |u| {
                            pill(u, &plan.action, t.warning, t.warning_soft);
                            u.label(text_semi(&plan.summary, 13.0, t.text_primary));
                        },
                        |u| {
                            u.label(text_mono(&plan.plan_id, 11.0, t.text_muted));
                        },
                    );
                    if !plan.targets.is_empty() {
                        u.label(text_mono(
                            format!("Targets: {}", plan.targets.join(", ")),
                            11.5,
                            t.text_secondary,
                        ));
                    }
                    u.horizontal_wrapped(|u| {
                        if compact_button(u, "Approve & Execute", BtnKind::Primary) {
                            match human_approve_and_execute_plan(&dir, &plan.plan_id) {
                                Ok(done) => {
                                    self.message = format!(
                                        "Approved plan {}: {}",
                                        done.plan_id,
                                        done.decision_note.unwrap_or_default()
                                    );
                                    let (r, d) = load_rule_summary();
                                    self.rules = r;
                                    self.rule_digest = d;
                                    self.vault_items = vault::list();
                                    self.refresh_agent_state();
                                }
                                Err(e) => self.message = format!("Plan approval failed: {e}"),
                            }
                        }
                        if compact_button(u, "Reject", BtnKind::Danger) {
                            match human_reject_plan(
                                &dir,
                                &plan.plan_id,
                                "Rejected by user in Settings",
                            ) {
                                Ok(_) => {
                                    self.message = format!("Rejected plan {}.", plan.plan_id);
                                    self.refresh_agent_state();
                                }
                                Err(e) => self.message = format!("Reject failed: {e}"),
                            }
                        }
                    });
                }
            }
        });

        // Sessions & Revocation
        card(u, |u| {
            u.label(text_semi("Agent Sessions", 14.5, t.text_primary));
            if self.agent_policy.sessions.is_empty() {
                u.label(text_reg(
                    "No local agent sessions recorded yet.",
                    12.5,
                    t.text_muted,
                ));
            } else {
                let mut revoke_id: Option<String> = None;
                for s in self.agent_policy.sessions.iter().rev().take(12) {
                    split_row(
                        u,
                        600.0,
                        |u| {
                            u.label(text_semi(&s.client_name, 12.5, t.text_primary));
                            pill(u, &s.transport, t.info, t.info_soft);
                            u.label(text_mono(&s.session_id, 11.0, t.text_muted));
                            if s.revoked {
                                pill(u, "Revoked", t.danger, t.danger_soft);
                            }
                        },
                        |u| {
                            if !s.revoked && compact_button(u, "Revoke", BtnKind::Danger) {
                                revoke_id = Some(s.session_id.clone());
                            }
                            u.label(text_mono(&s.last_seen_at, 11.0, t.text_muted));
                        },
                    );
                }
                if let Some(sid) = revoke_id {
                    if let Some(s) = self
                        .agent_policy
                        .sessions
                        .iter_mut()
                        .find(|x| x.session_id == sid)
                    {
                        s.revoked = true;
                        let _ = self.agent_policy.save(&dir);
                        self.message = format!("Revoked agent session {sid}.");
                    }
                }
            }
        });

        // Redacted Audit Log
        card(u, |u| {
            u.label(text_semi(
                "Recent Redacted Agent Audit Log",
                14.5,
                t.text_primary,
            ));
            if self.agent_audit.is_empty() {
                u.label(text_reg(
                    "No agent commands logged yet.",
                    12.5,
                    t.text_muted,
                ));
            } else {
                for e in self.agent_audit.iter().rev().take(15) {
                    let (fg, bg) = match e.decision.as_str() {
                        "allowed" | "human_approved" => (t.success, t.success_soft),
                        "plan_created" => (t.warning, t.warning_soft),
                        _ => (t.danger, t.danger_soft),
                    };
                    u.horizontal_wrapped(|u| {
                        pill(u, &e.decision, fg, bg);
                        u.label(text_mono(&e.command, 11.5, t.text_primary));
                        u.label(text_mono(&e.timestamp, 11.0, t.text_muted));
                    });
                    if !e.detail.is_empty() {
                        u.label(text_reg(&e.detail, 11.5, t.text_secondary));
                    }
                    u.separator();
                }
            }
        });
    }
}

impl Drop for Desk {
    fn drop(&mut self) {
        let _ = fs::remove_file(data().join(DESKTOP_HEARTBEAT_FILE));
        let canonical = route_by_index(self.page).canonical_id.to_string();
        let subtab = self.active_subtab_slug();
        let st = UiStateSync {
            desktop_running: false,
            saved_route: canonical,
            saved_subtab: subtab,
            active_page: None,
            active_subtab: None,
            theme: if theme::is_light() { "light" } else { "dark" }.into(),
            open_alerts: self.open_alert_count(),
            pending_plans: self.pending_plan_count(),
            monitor_active: self.active,
            updated_at: now_iso_utc(),
        };
        let _ = put_typed(UI_STATE_FILE, &st);
    }
}

impl eframe::App for Desk {
    fn update(&mut self, ctx: &e::Context, _: &mut eframe::Frame) {
        self.frame += 1;
        let t = theme::tokens();

        if let Some(ref cfg) = self.ui_test {
            if let Some(scale) = cfg.scale {
                ctx.set_pixels_per_point(scale);
            }
        } else {
            let mut live_appearance = self.app_settings.clone();
            live_appearance.appearance.theme =
                if theme::is_light() { "light" } else { "dark" }.into();
            apply_app_appearance_to_egui(ctx, &live_appearance);
        }

        let mem_visible = self.page == PAGE_MEMORY;
        self.memory_ui.set_visible(mem_visible);
        if self.memory_ui.poll_updates() {
            ctx.request_repaint();
        }
        if mem_visible && self.ui_test.is_none() {
            ctx.request_repaint_after(Duration::from_millis(1000));
        }

        // Deterministic, populated-state-aware --ui-test screenshot capture
        if self.ui_test.is_some() {
            let ready = self.is_ui_test_ready();
            let mut timed_out = false;
            let mut should_request = false;
            if let Some(ref mut cfg) = self.ui_test {
                if ready {
                    cfg.ready_frames += 1;
                }
                timed_out = cfg.started_at.elapsed().as_secs() >= cfg.timeout_secs;
                if !cfg.requested_shot && (cfg.ready_frames >= 4 || timed_out) {
                    cfg.requested_shot = true;
                    should_request = true;
                }
            }
            if should_request {
                ctx.send_viewport_cmd(e::ViewportCommand::Screenshot(Default::default()));
            }
            ctx.request_repaint_after(Duration::from_millis(60));

            // Extract screenshot image BEFORE releasing `ctx.input` lock so calling
            // `ctx.pixels_per_point()` can NEVER re-enter the egui context RwLock and deadlock.
            let mut captured_image: Option<std::sync::Arc<e::ColorImage>> = None;
            ctx.input(|i| {
                for v in &i.events {
                    if let e::Event::Screenshot { image, .. } = v {
                        captured_image = Some(image.clone());
                    }
                }
            });

            if let Some(image) = captured_image {
                let scale = ctx.pixels_per_point();
                if let Some(ref cfg) = self.ui_test {
                    let path = cfg.out_path.clone().unwrap_or_else(|| {
                        exe().with_file_name(format!(
                            "ui-{}-{}.png",
                            if theme::is_light() { "light" } else { "dark" },
                            cfg.page
                        ))
                    });
                    if let Some(parent) = path.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    if let Ok(f) = fs::File::create(&path) {
                        let mut enc = png::Encoder::new(f, image.width() as _, image.height() as _);
                        enc.set_color(png::ColorType::Rgba);
                        enc.set_depth(png::BitDepth::Eight);
                        let bytes = image
                            .pixels
                            .iter()
                            .flat_map(|p| p.to_array())
                            .collect::<Vec<_>>();
                        if let Ok(mut w) = enc.write_header() {
                            let _ = w.write_image_data(&bytes);
                        }
                    }
                    let meta_path = path.with_extension("meta.json");
                    let meta = json!({
                        "app_version": APP_VERSION,
                        "page": cfg.page,
                        "page_slug": route_by_index(cfg.page).canonical_id,
                        "subtab": cfg.subtab,
                        "ready": ready,
                        "captured": true,
                        "timed_out": timed_out,
                        "fixture": cfg.fixture,
                        "theme": if theme::is_light() { "light" } else { "dark" },
                        "width_px": image.width(),
                        "height_px": image.height(),
                        "scale": scale,
                        "elapsed_ms": cfg.started_at.elapsed().as_millis() as u64,
                    });
                    let _ = fs::write(
                        meta_path,
                        serde_json::to_vec_pretty(&meta).unwrap_or_default(),
                    );
                }
                ctx.send_viewport_cmd(e::ViewportCommand::Close);
            } else if timed_out && self.frame > 100 {
                if let Some(ref cfg) = self.ui_test {
                    let path = cfg.out_path.clone().unwrap_or_else(|| {
                        exe().with_file_name(format!(
                            "ui-{}-{}.png",
                            if theme::is_light() { "light" } else { "dark" },
                            cfg.page
                        ))
                    });
                    let meta_path = path.with_extension("meta.json");
                    let meta = json!({
                        "app_version": APP_VERSION,
                        "page": cfg.page,
                        "page_slug": route_by_index(cfg.page).canonical_id,
                        "subtab": cfg.subtab,
                        "ready": ready,
                        "captured": false,
                        "timed_out": true,
                        "error": "screenshot_timeout",
                        "elapsed_ms": cfg.started_at.elapsed().as_millis() as u64,
                    });
                    let _ = fs::write(
                        meta_path,
                        serde_json::to_vec_pretty(&meta).unwrap_or_default(),
                    );
                }
                std::process::exit(2);
            }
        }

        if self.setup {
            e::CentralPanel::default()
                .frame(e::Frame::new().fill(t.bg_canvas).inner_margin(24))
                .show(ctx, |u| {
                    u.horizontal(|u| {
                        shield_emblem(u, 48.0, true);
                        u.add_space(10.0);
                        u.vertical(|u| {
                            u.label(text_semi("WINDOWS SETUP", 11.0, t.accent));
                            u.label(text_bold(setup_window_title(), 22.0, t.text_primary));
                        });
                    });
                    u.add_space(16.0);
                    card(u, |u| {
                        u.checkbox(
                            &mut self.autostart,
                            "Start real-time guard now and at Windows sign-in",
                        );
                        u.label(text_reg(
                            "Installs per-user to %LocalAppData%\\Programs\\RustyScan. Updates preserve existing data and sign-in preferences, with automatic rollback on failure. Windows protection settings are never altered.",
                            12.5,
                            t.text_secondary,
                        ));
                    });
                    u.horizontal(|u| {
                        if button(u, &install_button_label(), BtnKind::Primary) {
                            match install::setup(Some(self.autostart)) {
                                Ok(_) => ctx.send_viewport_cmd(e::ViewportCommand::Close),
                                Err(e) => self.message = e.to_string(),
                            }
                        }
                        if button(u, "Cancel", BtnKind::Secondary) {
                            ctx.send_viewport_cmd(e::ViewportCommand::Close);
                        }
                    });
                    if !self.message.is_empty() {
                        u.add_space(8.0);
                        u.label(text_reg(&self.message, 12.5, t.warning));
                    }
                });
            return;
        }

        self.handle_shortcuts(ctx);
        self.tick(ctx);
        let open_alerts = self.open_alert_count();

        e::SidePanel::left("navigation")
            .resizable(false)
            .exact_width(196.0)
            .frame(
                e::Frame::new()
                    .fill(t.bg_sidebar)
                    .inner_margin(12)
                    .stroke(Stroke::new(1.0_f32, t.border_subtle)),
            )
            .show(ctx, |u| self.sidebar(u, open_alerts));

        e::CentralPanel::default()
            .frame(e::Frame::new().fill(t.bg_canvas).inner_margin(18))
            .show(ctx, |u| {
                // Single clean title + action header row (no marketing badges or clutter)
                split_row(
                    u,
                    480.0,
                    |u| {
                        u.label(text_bold(NAVS[self.page], 20.0, t.text_primary));
                    },
                    |u| {
                        if compact_button(
                            u,
                            if theme::is_light() {
                                "Dark Theme"
                            } else {
                                "Light Theme"
                            },
                            BtnKind::Secondary,
                        ) {
                            let next = !theme::is_light();
                            theme::apply(u.ctx(), next);
                            let _ = put("light.json", &json!(next));
                            self.sync_ui_state();
                        }
                    },
                );
                u.add_space(8.0);

                if let Some(j) = &mut self.task {
                    let mut cancel = false;
                    card(u, |u| {
                        let done = self.progress["done"].as_u64().unwrap_or(0);
                        let total = self.progress["total"].as_u64().unwrap_or(0);
                        let fps = self.progress["files_per_sec"].as_u64().unwrap_or(0);
                        let hits = self.progress["cache_hits"].as_u64().unwrap_or(0);
                        let cur = strv(&self.progress["current"]);
                        split_row(
                            u,
                            560.0,
                            |u| {
                                u.spinner();
                                u.label(text_semi(
                                    format!(
                                        "Running {} scan | {}s | {done}/{total} files | {fps} files/s | {hits} cached",
                                        j.mode,
                                        j.start.elapsed().as_secs()
                                    ),
                                    12.5,
                                    t.accent,
                                ));
                            },
                            |u| {
                                cancel = compact_button(u, "Cancel", BtnKind::Danger);
                            },
                        );
                        if total > 0 {
                            let frac = (done as f32 / total as f32).clamp(0.0, 1.0);
                            u.add_space(4.0);
                            u.add(
                                e::ProgressBar::new(frac)
                                    .desired_height(5.0)
                                    .corner_radius(2.5),
                            );
                        }
                        if !cur.is_empty() {
                            u.label(text_mono(cur, 11.0, t.text_muted));
                        }
                    });
                    if cancel {
                        if let Some(mut job) = self.task.take() {
                            let _ = job.child.kill();
                            let _ = job.child.wait();
                            self.message = "Scan cancelled. Previous report retained.".into();
                        }
                    }
                }

                if !self.message.is_empty() {
                    let msg = self.message.clone();
                    let mut clear = false;
                    e::Frame::new()
                        .fill(t.info_soft)
                        .corner_radius(6)
                        .inner_margin(e::Margin::symmetric(10, 6))
                        .stroke(Stroke::new(1.0_f32, t.info.gamma_multiply(0.35)))
                        .show(u, |u| {
                            u.set_width(u.available_width());
                            split_row(
                                u,
                                460.0,
                                |u| {
                                    u.label(text_semi(&msg, 12.5, t.text_primary));
                                },
                                |u| {
                                    if u.small_button("Dismiss").clicked() {
                                        clear = true;
                                    }
                                },
                            );
                        });
                    if clear {
                        self.message.clear();
                    }
                    u.add_space(8.0);
                }

                e::ScrollArea::vertical()
                    .id_salt((self.page, self.tab, self.settings_tab))
                    .auto_shrink([false, false])
                    .show(u, |u| match self.page {
                        0 => self.overview(u, open_alerts),
                        1 => self.scans(u),
                        2 => self.alerts_page(u),
                        3 => self.honeypot_page(u),
                        4 => self.vault_page(u),
                        5 => self.startup_page(u),
                        6 => self.network_page(u),
                        7 => self.browsers_page(u),
                        8 => self.cleanup_page(u),
                        9 => self.activity_page(u),
                        PAGE_MEMORY => self.memory_ui.render(u),
                        _ => self.settings_page(u),
                    });
            });

        if let Some(modal) = self.modal.take() {
            let mut keep = true;
            let mut confirmed = false;
            e::Window::new(&modal.title)
                .collapsible(false)
                .resizable(false)
                .anchor(e::Align2::CENTER_CENTER, vec2(0.0, 0.0))
                .fixed_size(vec2(440.0, 165.0))
                .frame(
                    e::Frame::new()
                        .fill(t.bg_surface)
                        .corner_radius(10)
                        .inner_margin(18)
                        .stroke(Stroke::new(1.2_f32, t.border_strong)),
                )
                .show(ctx, |u| {
                    u.label(text_reg(&modal.body, 13.0, t.text_secondary));
                    u.add_space(14.0);
                    u.horizontal(|u| {
                        right_align(u, |u| {
                            if button(
                                u,
                                &modal.confirm_label,
                                if modal.danger {
                                    BtnKind::Danger
                                } else {
                                    BtnKind::Primary
                                },
                            ) {
                                confirmed = true;
                                keep = false;
                            }
                            if button(u, "Cancel", BtnKind::Secondary) {
                                keep = false;
                            }
                        });
                    });
                });
            if confirmed {
                self.execute_modal(modal.action);
            } else if keep {
                self.modal = Some(modal);
            }
        }
    }
}

pub fn show(setup: bool) -> io::Result<()> {
    let ui_test = UiTestConfig::from_args();
    let icon = e::IconData {
        rgba: include_bytes!(concat!(env!("OUT_DIR"), "/icon.bin")).to_vec(),
        width: 64,
        height: 64,
    };
    let (w, h) = if setup {
        (560.0, 440.0)
    } else if let Some(ref cfg) = ui_test {
        (cfg.width, cfg.height)
    } else {
        (1180.0, 780.0)
    };
    let viewport = e::ViewportBuilder::default()
        .with_icon(icon)
        .with_inner_size([w, h])
        .with_min_inner_size(if setup {
            [520.0, 420.0]
        } else {
            [960.0, 640.0]
        });
    let opts = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    let title = if setup {
        setup_window_title()
    } else {
        "RustyScan".to_string()
    };
    eframe::run_native(
        &title,
        opts,
        Box::new(move |cc| {
            fonts::configure(&cc.egui_ctx);
            let light = env::args().any(|a| a == "--test-light")
                || (!env::args().any(|a| a == "--test-dark") && get("light.json") == true);
            theme::apply(&cc.egui_ctx, light);
            Ok(Box::new(Desk::new(setup, ui_test)))
        }),
    )
    .map_err(|x| io::Error::other(x.to_string()))
}
