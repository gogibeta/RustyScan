use super::*;
use crate::desktop::*;
use eframe::egui::{self as e, vec2, Align, Color32 as C, Layout, RichText as R, Stroke, Ui, Vec2};
use std::{collections::BTreeMap, process::Child, thread, time::Duration};

thread_local! {static DAY:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};}
fn day() -> bool {
    DAY.with(|v| v.get())
}
fn ink(i: usize) -> C {
    let n: u32 = if day() {
        [
            0xf1f4fa, 0xffffff, 0xffffff, 0xe5ebfa, 0xd3daeb, 0x18233d, 0x52627e, 0x4249bf,
            0x945008, 0xb42f4e, 0x006b77,
        ]
    } else {
        [
            0x10111b, 0x161826, 0x1c2032, 0x292f4b, 0x353c54, 0xf3f4ff, 0xb0bad4, 0xb2b6ff,
            0xffc174, 0xff94ab, 0x61dfce,
        ]
    }[i];
    C::from_rgb((n >> 16) as _, (n >> 8) as _, n as _)
}
const NAVS: [&str; 7] = [
    "Overview", "Scan", "Alerts", "Browsers", "Cleanup", "Activity", "Settings",
];
fn t(s: impl ToString, n: f32, c: C) -> R {
    R::new(s.to_string()).size(n).color(c)
}
fn strv(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}
fn panel(ui: &mut Ui, f: impl FnOnce(&mut Ui)) {
    e::Frame::new()
        .fill(ink(2))
        .corner_radius(12)
        .inner_margin(17)
        .stroke(Stroke::new(1.0_f32, ink(4)))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            f(ui);
        });
    ui.add_space(9.);
}
fn btn(ui: &mut Ui, s: &str, main: bool) -> bool {
    ui.add(
        e::Button::new(t(s, 14., if main { ink(0) } else { ink(5) }).strong())
            .fill(if main { ink(7) } else { ink(3) })
            .min_size(vec2(85., 34.))
            .corner_radius(7.),
    )
    .on_hover_cursor(e::CursorIcon::PointingHand)
    .clicked()
}
fn small(ui: &mut Ui, s: &str, c: C) {
    ui.label(t(s, 12., c).strong());
}
fn right(ui: &mut Ui, f: impl FnOnce(&mut Ui)) {
    ui.with_layout(Layout::right_to_left(Align::Center), f);
}
fn shield(ui: &mut Ui, size: f32, on: bool) {
    let (r, _) = ui.allocate_exact_size(Vec2::splat(size), e::Sense::hover());
    let p = ui.painter();
    let center = r.center();
    let accent = if on { ink(7) } else { ink(10) };
    let at = |x: f32, y: f32| center + vec2(x, y) * size;
    if size > 48. {
        for n in [0.37, 0.44, 0.495] {
            p.circle_stroke(
                center,
                n * size,
                Stroke::new(1.0_f32, accent.gamma_multiply(0.28)),
            );
        }
        for i in 0..30 {
            let a = i as f32 * std::f32::consts::TAU / 30.;
            p.circle_filled(
                center + Vec2::angled(a) * size * 0.44,
                if i % 5 == 0 { 2.8 } else { 1. },
                accent,
            );
        }
    }
    let f = if size > 48. { 0.72 } else { 1. };
    let pts = [
        (0., -0.47),
        (0.38, -0.32),
        (0.36, 0.09),
        (0.25, 0.29),
        (0., 0.47),
        (-0.25, 0.29),
        (-0.36, 0.09),
        (-0.38, -0.32),
    ]
    .map(|(x, y)| at(x * f, y * f));
    p.add(e::Shape::convex_polygon(
        pts.to_vec(),
        accent.gamma_multiply(0.13),
        Stroke::new(2.0_f32, accent),
    ));
    let w = Stroke::new((size * 0.044).max(2.), accent);
    p.line_segment([at(-0.135, 0.), at(-0.03, 0.095)], w);
    p.line_segment([at(-0.03, 0.095), at(0.15, -0.11)], w);
}
fn ico(ui: &mut Ui, k: usize, c: C) {
    let (r, _) = ui.allocate_exact_size(Vec2::splat(22.), e::Sense::hover());
    let p = ui.painter();
    let w = Stroke::new(1.55_f32, c);
    let a = |x: f32, y: f32| r.min + vec2(x, y);
    let l = |x, y, xx, yy| {
        p.line_segment([a(x, y), a(xx, yy)], w);
    };
    let ring = |x, y, s| {
        p.circle_stroke(a(x, y), s, w);
    };
    match k {
        0 => {
            for (x, y) in [(3., 3.), (12., 3.), (3., 12.), (12., 12.)] {
                p.rect_stroke(
                    e::Rect::from_min_size(a(x, y), vec2(6., 6.)),
                    1.,
                    w,
                    e::StrokeKind::Middle,
                );
            }
        }
        1 => {
            ring(9., 9., 6.);
            l(13., 13., 19., 19.);
        }
        2 => {
            l(11., 2., 20., 18.);
            l(20., 18., 2., 18.);
            l(2., 18., 11., 2.);
            l(11., 8., 11., 12.);
            ring(11., 15., 0.6)
        }
        3 => {
            ring(11., 11., 8.);
            l(3., 11., 19., 11.);
            p.add(e::epaint::EllipseShape::stroke(
                a(11., 11.),
                vec2(3., 8.),
                w,
            ));
        }
        4 => {
            l(3., 7., 19., 7.);
            l(5., 7., 7., 19.);
            l(17., 7., 15., 19.);
            l(7., 19., 15., 19.);
            l(8., 4., 14., 4.);
            l(11., 10., 11., 16.)
        }
        5 => {
            l(1., 11., 6., 11.);
            l(6., 11., 9., 4.);
            l(9., 4., 13., 18.);
            l(13., 18., 16., 11.);
            l(16., 11., 21., 11.)
        }
        _ => {
            ring(11., 11., 6.);
            ring(11., 11., 2.);
            for i in 0..8 {
                let v = Vec2::angled(i as f32 * 0.7854);
                p.line_segment([r.center() + v * 6., r.center() + v * 9.], w);
            }
        }
    }
}
fn textfield(ui: &mut Ui, s: &mut String, hint: &str) {
    ui.add(
        e::TextEdit::singleline(s)
            .hint_text(hint)
            .desired_width(f32::INFINITY)
            .margin(vec2(10., 8.)),
    );
    ui.add_space(8.);
}
fn rules() -> usize {
    let mut a = Audit {
        dir: data().join("Reports"),
        ..Default::default()
    };
    a.load_db();
    a.db.len() + a.extra.len()
}
struct Task {
    child: Child,
    mode: String,
    start: Instant,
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
    message: String,
    query: String,
    hide: BTreeMap<String, String>,
    muted: bool,
    evt: Value,
    active: bool,
    status: Value,
    timer: Instant,
    preview: Vec<cleaner::Item>,
    cleanjob: Option<CleanJob>,
    catalog: Value,
    tab: usize,
    extra: Vec<String>,
    rules: usize,
    fast: bool,
    shot: Option<usize>,
    frame: u32,
    activity_page: usize,
}
impl Desk {
    fn new(setup: bool) -> Self {
        let mode = ["quick", "full", "registry", "folder"]
            .into_iter()
            .max_by_key(|m| {
                fs::metadata(data().join(format!("Reports/{m}.json")))
                    .and_then(|v| v.modified())
                    .ok()
            })
            .unwrap_or("quick");
        let shot = env::args()
            .find_map(|s| s.strip_prefix("--ui-test=")?.parse::<usize>().ok())
            .filter(|p| *p < 7);
        let mut this = Self {
            setup,
            autostart: setup || install::enabled(),
            page: shot.unwrap_or(0),
            report: Value::Null,
            browsers: Value::Null,
            mode: mode.into(),
            task: None,
            message: String::new(),
            query: String::new(),
            hide: serde_json::from_value(get("dismissed.json")).unwrap_or_default(),
            muted: false,
            evt: get("events.json"),
            active: live(),
            status: get("status.json"),
            timer: Instant::now(),
            preview: vec![],
            cleanjob: None,
            catalog: cleaner::catalog(),
            tab: 0,
            extra: serde_json::from_value(get("folders.json")).unwrap_or_default(),
            rules: rules(),
            fast: false,
            shot,
            frame: 0,
            activity_page: 0,
        };
        this.load(mode);
        if shot == Some(4) {
            this.preview = cleaner::preview().unwrap_or_default()
        }
        this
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
                self.message.clear()
            }
            Err(e) => self.message = e.to_string(),
        }
    }
    fn tick(&mut self, ctx: &e::Context) {
        if self.timer.elapsed().as_secs() >= 2 {
            self.active = live();
            self.status = get("status.json");
            self.evt = get("events.json");
            self.timer = Instant::now()
        }
        if let Some(job) = &mut self.task {
            if let Ok(Some(exit)) = job.child.try_wait() {
                let m = job.mode.clone();
                self.task = None;
                if matches!(exit.code(), Some(0 | 1 | 3)) {
                    self.load(&m);
                    self.message = format!("{} scan finished. Open Alerts for details.", m);
                    self.page = 0;
                } else {
                    self.message = if exit.code() == Some(4) {
                        "Another scan is running.".into()
                    } else {
                        format!("The scan stopped ({exit}). Previous report kept.")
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
                2200
            },
        ));
    }
    fn alerts(&self) -> Vec<(String, Value, String)> {
        let mut out = vec![];
        for v in self.evt.as_array().into_iter().flatten().rev() {
            let key = strv(&v["key"]).to_string();
            out.push((key, v["row"].clone(), strv(&v["time"]).into()));
        }
        for v in self.report["findings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|v| v[0] != "Info")
        {
            out.push((id(v), v.clone(), strv(&self.report["when"]).into()));
        }
        let mut seen = std::collections::HashSet::new();
        out.retain(|(key, _, _)| seen.insert(key.clone()));
        out.sort_by_key(|(_, v, _)| match strv(&v[0]) {
            "Match" => 0,
            "Review" => 1,
            _ => 2,
        });
        out
    }
    fn control(&mut self) {
        let state = !self.active;
        self.message = match monitor(state) {
            Ok(_) => {
                if state {
                    "Starting monitor…".into()
                } else {
                    "Stopping monitor. Sign-in preference stays unchanged.".into()
                }
            }
            Err(e) => e.to_string(),
        };
    }
    fn sidebar(&mut self, ui: &mut Ui, total: usize) {
        ui.add_space(12.);
        ui.horizontal(|u| {
            shield(u, 31., true);
            u.label(t("RustyScan", 21., ink(5)).strong());
        });
        ui.add_space(30.);
        for (i, name) in NAVS.iter().enumerate() {
            if i == 0 || i == 4 {
                small(
                    ui,
                    if i == 0 {
                        "   SECURITY"
                    } else {
                        "   MANAGEMENT"
                    },
                    ink(6),
                );
                ui.add_space(6.);
            }
            let selected = self.page == i;
            let (r, res) =
                ui.allocate_exact_size(vec2(ui.available_width(), 43.), e::Sense::click());
            if res.clicked() {
                self.page = i;
                self.message.clear();
                self.query.clear();
            }
            let c = if selected { ink(7) } else { ink(5) };
            if selected || res.hovered() {
                ui.painter()
                    .rect_filled(r, 8., if selected { ink(3) } else { ink(3) });
            }
            ui.scope_builder(
                e::UiBuilder::new().max_rect(e::Rect::from_min_size(
                    r.min + vec2(12., 10.),
                    vec2(22., 22.),
                )),
                |u| ico(u, i, if selected { ink(7) } else { ink(6) }),
            );
            ui.painter().text(
                r.left_center() + vec2(47., 0.),
                e::Align2::LEFT_CENTER,
                *name,
                e::FontId::proportional(15.),
                c,
            );
            if i == 2 && total > 0 {
                ui.painter().text(
                    r.right_center() - vec2(14., 0.),
                    e::Align2::RIGHT_CENTER,
                    total.to_string(),
                    e::FontId::monospace(14.),
                    ink(8),
                );
            }
            res.on_hover_cursor(e::CursorIcon::PointingHand);
            if i == 3 {
                ui.add_space(14.)
            }
        }
        ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
            ui.add_space(14.);
            small(ui, "RustyScan   /   2.0.0", ink(6));
            small(
                ui,
                if self.active {
                    "●  Monitor running"
                } else {
                    "○  Monitor stopped"
                },
                if self.active { ink(7) } else { ink(6) },
            );
        });
    }
    fn hero(&mut self, ui: &mut Ui, count: usize) {
        e::Frame::new()
            .fill(ink(3))
            .stroke(Stroke::new(1.0_f32, ink(4)))
            .corner_radius(16)
            .inner_margin(21)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|u| {
                    let (r, _) = u.allocate_exact_size(vec2(132., 132.), e::Sense::hover());
                    let p = u.painter();
                    let o = r.center();
                    let accent = if self.active { ink(10) } else { ink(7) };
                    for i in 1..=4 {
                        p.circle_stroke(
                            o,
                            i as f32 * 15.,
                            Stroke::new(1.2_f32, accent.gamma_multiply(0.4)),
                        );
                    }
                    for i in 0..48 {
                        let v = vec2((i as f32 * 0.1309).cos(), (i as f32 * 0.1309).sin());
                        p.line_segment(
                            [o + v * 60., o + v * if i % 4 == 0 { 66. } else { 62. }],
                            Stroke::new(1_f32, accent),
                        );
                    }
                    for v in [vec2(-30., 0.), vec2(27., 36.), vec2(0., -45.)] {
                        p.circle_filled(o + v, 3.8, accent);
                    }
                    p.line_segment([o, o + vec2(48., -36.)], Stroke::new(2_f32, accent));
                    p.circle_filled(o, 6., accent);
                    u.add_space(15.);
                    u.vertical(|u| {
                        small(u, "REAL-TIME ACTIVITY", ink(7));
                        u.label(
                            t(
                                if self.active {
                                    "Monitoring file changes"
                                } else {
                                    "Monitor paused"
                                },
                                25.,
                                ink(5),
                            )
                            .strong(),
                        );
                        u.label(t(
                            if self.active {
                                format!(
                                    "Watching {} folders   /   {} files checked this run",
                                    self.status["watched"], self.status["processed"]
                                )
                            } else {
                                "Watch downloads and browser extensions in the background.".into()
                            },
                            14.,
                            ink(6),
                        ));
                        u.add_space(7.);
                        u.horizontal(|u| {
                            if btn(
                                u,
                                if self.active {
                                    "Stop monitor"
                                } else {
                                    "Start monitor"
                                },
                                !self.active,
                            ) {
                                self.control()
                            }
                            if self.task.is_none() && btn(u, "Quick scan", self.active) {
                                self.start("quick", None)
                            }
                        });
                    });
                });
            });
        ui.add_space(15.);
        let stats = &self.report["stats"];
        let n = |i: usize| {
            stats[i][1]
                .as_u64()
                .map(|v| v.to_string())
                .unwrap_or("—".into())
        };
        ui.columns(4, |cols| {
            for (i, (k, v, c)) in [
                (
                    "Hash matches",
                    n(0),
                    if n(0) == "0" { ink(7) } else { ink(5) },
                ),
                ("Open alerts", count.to_string(), ink(8)),
                ("Files checked", n(3), ink(5)),
                (
                    "Profiles",
                    self.browsers
                        .as_array()
                        .map(|v| v.len().to_string())
                        .unwrap_or("—".into()),
                    ink(10),
                ),
            ]
            .into_iter()
            .enumerate()
            {
                panel(&mut cols[i], |u| {
                    small(u, k, ink(6));
                    u.label(t(v, 27., c).strong());
                });
            }
        });
        panel(ui, |u| {
            u.horizontal(|u| {
                u.label(t("Last scan", 17., ink(5)).strong());
                right(u, |u| {
                    if btn(u, "Details", false) {
                        self.page = 5
                    }
                })
            });
            if self.report.is_null() {
                u.label(t(
                    "Run your first quick scan to create a comparison baseline.",
                    15.,
                    ink(6),
                ));
            } else {
                u.label(t(
                    format!(
                        "{}   /   {}",
                        self.mode.to_uppercase(),
                        strv(&self.report["when"])
                    ),
                    15.,
                    ink(5),
                ));
                u.label(t(
                    self.report["metrics"]
                        .as_array()
                        .unwrap_or(&vec![])
                        .iter()
                        .map(strv)
                        .collect::<Vec<_>>()
                        .join("    •    "),
                    14.,
                    ink(6),
                ));
                small(
                    u,
                    &format!(
                        "{} access gaps   •   {} read errors   •   {} incomplete items",
                        self.report["counts"]["denied"],
                        self.report["counts"]["errors"],
                        self.report["counts"]["partial"]
                    ),
                    ink(6),
                );
            }
        });
        panel(ui, |u| {
            u.horizontal(|u| {
                u.label(t("Review queue", 17., ink(5)).strong());
                right(u, |u| {
                    if btn(u, "All alerts", false) {
                        self.page = 2
                    }
                })
            });
            let rows = self.alerts();
            for (_, v, _) in rows
                .iter()
                .filter(|r| !self.hide.contains_key(&r.0))
                .take(3)
            {
                u.label(t(
                    format!("{}   /   {}", strv(&v[1]), strv(&v[2])),
                    14.,
                    ink(8),
                ));
            }
            if count == 0 {
                u.label(t(
                    "No open alerts in the current report or monitor log.",
                    14.,
                    ink(6),
                ));
            }
        });
    }

    fn scans(&mut self, u: &mut Ui) {
        for (m,title,desc) in [("quick","Daily scan","Startup, services, processes, extensions, recent files and a sample of browser caches."),("folder","File or folder","Check a download or directory, including supported ZIP and gzip content."),("registry","Registry inventory","Count accessible keys and values. Compare selected settings and task definitions."),("full","Full drive scan","All local fixed drives, browser inventory and registry checks. This can take hours.")]{
 panel(u,|u|{u.label(t(title,19.,ink(5)).strong());u.label(t(desc,14.,ink(6)));u.add_space(6.);
 u.horizontal(|u|{u.add_enabled_ui(self.task.is_none(),|u|{
 if m=="folder"{if btn(u,"Choose file",true){if let Some(p)=rfd::FileDialog::new().pick_file(){self.start(m,Some(p))}}
 if btn(u,"Choose folder",false){if let Some(p)=rfd::FileDialog::new().pick_folder(){self.start(m,Some(p))}}}
 else if btn(u,"Start scan",true){self.start(m,None)}
 });if data().join(format!("Reports/{m}.json")).exists()&&btn(u,"Last result",false){self.load(m);self.page=5;self.query.clear();}});
 });}
        u.checkbox(&mut self.fast, "Faster scan • remove pauses between reads");
        u.label(t("Local fingerprints can miss new or changed threats. Private stores, links, offline placeholders and some locked files are skipped.",14.,ink(6)));
    }
    fn queue(&mut self, u: &mut Ui) {
        u.horizontal(|u| {
            if btn(u,"Restore held file",false){
if let Some(path)=rfd::FileDialog::new().set_directory(hold::roots()[0].clone()).add_filter("RustyScan hold",&["lshold"]).pick_file(){
self.message="Select an unchanged held file directly in Downloads or Desktop.".into();
if let Some((name,key))=file(&path).strip_suffix(".lshold").and_then(|s|s.rsplit_once('.')){
if !name.is_empty()&&!matches!(name,"."|".."){
let original=path.with_file_name(name);
if hold::eligible(&original)&&note("Restore held file",&format!("Restore {}? Only proceed after verifying safety. The file will not be launched.",original.display())){
self.message=match hold::change(&original,key,true){Ok(_)=>"Restored. Rescan before opening.".into(),Err(e)=>e.to_string()}
}}}
}}
u.selectable_value(&mut self.muted, false, "Open alerts");
            u.selectable_value(
                &mut self.muted,
                true,
                format!("Dismissed ({})", self.hide.len()),
            );
        });
        u.add_space(10.);
        textfield(u, &mut self.query, "Search alert text or profile name");
        let mut shown = 0;
        let q = self.query.to_lowercase();
        if self.muted {
            for (key, label) in self.hide.clone() {
                if !label.to_lowercase().contains(&q) {
                    continue;
                }
                shown += 1;
                panel(u, |u| {
                    u.label(t(label, 15., ink(5)));
                    if btn(u, "Restore alert", false) {
                        self.hide.remove(&key);
                        self.save_hide();
                    }
                });
            }
        } else {
            for (k, v, date) in self.alerts() {
                if self.hide.contains_key(&k) || !v.to_string().to_lowercase().contains(&q) {
                    continue;
                }
                shown += 1;
                panel(u, |u| {
                    let level = strv(&v[0]);
                    small(
                        u,
                        &format!("{}  /  {}   •   {date}", level.to_uppercase(), strv(&v[1])),
                        if level == "Match" { ink(9) } else { ink(8) },
                    );
                    u.label(t(strv(&v[2]), 16., ink(5)).strong());
                    u.label(t(strv(&v[3]), 14., ink(6)));
                    u.label(t(if level=="Match"{"Leave the file closed. Verify with an independent scanner."}else if strv(&v[1]).to_lowercase().contains("extension"){"Review the publisher and permissions in this profile. Disable unfamiliar extensions."}else{"Check the publisher and confirm you expected this change."},14.,ink(10)));
                    u.add_space(6.);
                    u.horizontal_wrapped(|u| {
                        if btn(u, "Dismiss this alert", false) {
                            self.hide.insert(
                                k,
                                format!("{}  •  {}  •  {}", strv(&v[1]), strv(&v[2]), strv(&v[3])),
                            );
                            self.save_hide();
                        }
                        let p = Path::new(strv(&v[2]));
if level=="Match" && hold::eligible(p)&& p.is_file() && btn(u,"Hold file",false){
if let Some((_,key))=strv(&v[3]).rsplit_once("SHA-256 "){
if note("Hold download",&format!("Rename {} with a .lshold suffix to discourage opening? This does not block execution. Restore from Alerts.",p.display())){
self.message=match hold::change(p,key,false){Ok(_)=>"File held. The original alert remains in your history.".into(),Err(e)=>e.to_string()}
}
}else{self.message="Rescan to verify the file fingerprint".into()}
}
                        if p.is_absolute() && p.is_file() && btn(u, "Rescan", false) {
                            self.start("folder", Some(p.to_owned()))
                        }
                    });
                });
            }
        }
        if shown == 0 {
            u.label(t("No matching alerts.", 15., ink(6)));
        }
        u.label(t(
            "Dismissal hides a matching alert. Files are still scanned. Restore it at any time.",
            13.,
            ink(6),
        ));
    }
    fn save_hide(&mut self) {
        if let Err(e) = put("dismissed.json", &json!(self.hide)) {
            self.message = e.to_string()
        }
    }
    fn profiles(&mut self, u: &mut Ui) {
        textfield(u, &mut self.query, "Search by browser or profile name");
        let q = self.query.to_lowercase();
        u.label(t(
            "Selected cache and website storage sizes on disk. Age uses file modification time.",
            14.,
            ink(6),
        ));
        u.add_space(8.);
        if !self.browsers.is_array() {
            if btn(u, "Scan browsers", true) {
                self.start("quick", None)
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
            panel(u, |u| {
                u.horizontal(|u| {
                    u.label(t(strv(&r[1]), 16., ink(5)).strong());
                    small(u, strv(&r[0]), ink(10));
                    right(u, |u| {
                        small(u, &format!("{} extensions", strv(&r[2])), ink(6))
                    })
                });
                u.label(t(
                    format!(
                        "Cache {}     •     Over 30 days {}     •     Site & database files {}",
                        size(3),
                        size(4),
                        size(5)
                    ),
                    14.,
                    ink(6),
                ));
            });
        }
    }
    fn preview(&mut self) {
        self.cleanjob = Some(thread::spawn(|| {
            cleaner::preview()
                .map(|v| {
                    let msg = format!(
                        "{} candidate locations. Check the selection before recycling.",
                        v.len()
                    );
                    (v, msg)
                })
                .map_err(|e| e.to_string())
        }))
    }
    fn cleanup(&mut self, u: &mut Ui) {
        u.horizontal(|u| {
            if u.selectable_value(&mut self.tab, 0, "Cleanup preview")
                .clicked()
            {
                self.query.clear()
            }
            if u.selectable_value(&mut self.tab, 1, "Rule catalog")
                .clicked()
            {
                self.query.clear()
            }
        });
        u.add_space(11.);
        if self.tab == 1 {
            textfield(
                u,
                &mut self.query,
                "Search applications and cleanup options",
            );
            u.label(t("289 entries. Only eligible local paths are actionable. Protected and unsupported entries are listed for reference.",14.,ink(6)));
            let q = self.query.to_lowercase();
            for (key, rule) in self.catalog.as_object().unwrap() {
                let title = format!("{}   /   {}", strv(&rule["name"]), strv(&rule["title"]));
                if !format!("{key} {title}").to_lowercase().contains(&q) {
                    continue;
                }
                let n = self.preview.iter().filter(|r| r.key == *key).count();
                let msg = if n > 0 {
                    format!("{n} preview items")
                } else if cleaner::permitted(key)
                    && (rule["paths"].as_array().is_some_and(|p| !p.is_empty())
                        || key == "system.tmp")
                {
                    "No preview items".into()
                } else {
                    "Reference only".into()
                };
                u.add_space(6.);
                u.horizontal_wrapped(|u| {
                    u.label(t(title, 15., ink(5)).strong());
                    small(u, &msg, if n > 0 { ink(7) } else { ink(6) });
                });
                u.label(t(strv(&rule["description"]), 13., ink(6)));
                if rule["paths"].as_array().is_some_and(|v| !v.is_empty()) {
                    e::CollapsingHeader::new("Inspect local paths")
                        .id_salt(key)
                        .show(u, |u| {
                            let paths = cleaner::footprints(rule);
                            if paths.is_empty() {
                                small(u, "No matching paths found.", ink(6))
                            }
                            for path in paths {
                                u.label(t(path.to_string_lossy(), 13., ink(6)));
                            }
                            if n > 0 && btn(u, "View eligible items", false) {
                                self.query = key.to_string();
                                self.tab = 0;
                            }
                        });
                }
                u.separator();
            }
            return;
        }
        panel(u, |u| {
            u.label(t("Rebuildable caches", 19., ink(5)).strong());
            u.label(t("Only generated code and GPU caches from closed applications are preselected. Rebuilding them can slow the next launch. No automatic deletion.",14.,ink(6)));
            u.add_space(8.);
            if self.cleanjob.is_some() {
                u.spinner();
                return;
            }
            u.horizontal_wrapped(|u| {
                if btn(u, "Preview files", true) {
                    self.preview()
                }
                if btn(u, "Recommended", false) {
                    for x in &mut self.preview {
                        x.select = x.safe
                    }
                }
                if btn(u, "Clear selection", false) {
                    for x in &mut self.preview {
                        x.select = false
                    }
                }
            });
        });
        let count = self.preview.iter().filter(|x| x.select).count();
        let bytes = self
            .preview
            .iter()
            .filter(|x| x.select)
            .map(|x| x.bytes)
            .sum();
        u.horizontal_wrapped(|u|{u.label(t(format!("{count} selected   •   {}",fmtbytes(bytes)),16.,ink(7)).strong());
 if count>0&&self.cleanjob.is_none()&&btn(u,"Review and recycle",false)&&note("Confirm cleanup",&format!("Send {count} selected locations ({}) to the Windows Recycle Bin? This includes every checked row, even those outside the current filter. Close affected applications first. Check the Recycle Bin before emptying it.",fmtbytes(bytes))){
 let rows=std::mem::take(&mut self.preview);self.cleanjob=Some(thread::spawn(move||cleaner::apply(rows).map(|msg|(vec![],msg))));
 }});
        u.add_space(9.);
        textfield(u, &mut self.query, "Filter locations or apps");
        for x in &mut self.preview {
            let p = x.p.to_string_lossy();
            if !format!("{} {} {p}", x.key, x.label)
                .to_lowercase()
                .contains(&self.query.to_lowercase())
            {
                continue;
            }
            u.horizontal_wrapped(|u| {
                u.add_enabled(
                    !x.blocked,
                    e::Checkbox::new(&mut x.select, t(&x.label, 15., ink(5))),
                );
                small(
                    u,
                    &format!("{}  •  {} files", fmtbytes(x.bytes), x.count),
                    ink(6),
                );
                if x.blocked {
                    small(u, "Close app and preview again", ink(8))
                } else if x.safe {
                    small(u, "Recommended", ink(7))
                }
            });
            u.label(t(p, 13., ink(6)));
            u.separator();
        }
    }
    fn activity(&mut self, u: &mut Ui) {
        u.horizontal_wrapped(|u| {
            for m in ["quick", "registry", "full", "folder"] {
                if u.selectable_label(self.mode == m, m.to_uppercase())
                    .clicked()
                {
                    self.load(m);
                    self.query.clear()
                }
            }
        });
        if self.report.is_null() {
            u.label(t("No saved report for this scan.", 16., ink(6)));
            return;
        }
        u.add_space(9.);
        small(u, strv(&self.report["when"]), ink(7));
        u.collapsing("Coverage and skipped items", |u| {
            for c in self.report["coverage"].as_array().into_iter().flatten() {
                u.horizontal(|u| {
                    u.label(t(strv(&c[0]), 14., ink(6)));
                    right(u, |u| {
                        u.label(t(c[1].to_string().trim_matches('"'), 14., ink(5)));
                    })
                });
            }
        });
        u.add_space(8.);
        textfield(
            u,
            &mut self.query,
            "Filter by task, service, extension or setting",
        );
        let q = self.query.to_lowercase();
        let rows = self.report["findings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|row| {
                q.is_empty()
                    || row.as_array().is_some_and(|fields| {
                        fields.iter().any(|v| strv(v).to_lowercase().contains(&q))
                    })
            })
            .collect::<Vec<_>>();
        let pages = rows.len().div_ceil(30).max(1);
        self.activity_page = self.activity_page.min(pages - 1);
        u.horizontal(|u| {
            if self.activity_page > 0 && btn(u, "Previous", false) {
                self.activity_page -= 1;
            }
            small(
                u,
                &format!(
                    "{} results   /   Page {} of {}",
                    rows.len(),
                    self.activity_page + 1,
                    pages
                ),
                ink(6),
            );
            if self.activity_page + 1 < pages && btn(u, "Next", false) {
                self.activity_page += 1;
            }
        });
        for row in rows.into_iter().skip(30 * self.activity_page).take(30) {
            u.horizontal_wrapped(|u| {
                small(u, strv(&row[1]), ink(10));
                u.label(t(strv(&row[2]), 15., ink(5)));
            });
            u.label(t(strv(&row[3]), 13., ink(6)));
            u.separator();
        }
    }
    fn settings(&mut self, u: &mut Ui) {
        panel(u, |u| {
            u.label(t("Local detection lists", 18., ink(5)).strong());
            u.label(t("Import trusted SHA-256 or simple ClamAV hash records. Maximum 4 MiB and 20,000 entries. Replaces your previous import.",14.,ink(6)));
            u.horizontal_wrapped(|u|{
if btn(u,"Import list",true){
if let Some(path)=rfd::FileDialog::new().add_filter("Fingerprints",&["hsb","hdb","txt"]).pick_file(){
self.message=match bounded(&path,4*MB).and_then(|b|String::from_utf8(b).ok()){
None=>"Unreadable, oversized or invalid UTF-8 list".into(),
Some(raw)=>match scan::parse_list(&raw){
Err(err)=>err,
Ok(entries)=>match put("fingerprints.json",&json!(raw)){
Ok(_)=>{self.rules=rules();format!("Loaded {} records. Applies to new scans and within 45 seconds in the monitor.",entries.len())},
Err(err)=>err.to_string()
}}};}}
if btn(u,"Clear import",false)&&note("Clear imported list","Remove imported rules? Built-in fingerprints stay active."){
match put("fingerprints.json",&Value::Null){Ok(_)=>{self.rules=rules();self.message="Import cleared".into()},Err(err)=>self.message=err.to_string()}
}
});
        });
        panel(u, |u| {
            u.label(t("Background monitor", 18., ink(5)).strong());
            u.label(t("An active monitor stays in the tray. Windows startup and task changes are checked every 45 seconds. Alerts follow file writes. They cannot block an installation or prevent execution.",14.,ink(6)));
            if install::installed() {
                if u.checkbox(&mut self.autostart, "Run monitor when I sign in")
                    .changed()
                {
                    if let Err(e) = install::startup(self.autostart) {
                        self.autostart = install::enabled();
                        self.message = e.to_string()
                    }
                }
            } else {
                u.label(t(
                    "Portable mode. Install for sign-in monitoring.",
                    14.,
                    ink(8),
                ));
            }
            if btn(
                u,
                if self.active {
                    "Stop monitor"
                } else {
                    "Start monitor"
                },
                false,
            ) {
                self.control()
            }
            if self.active {
                u.label(t(
                    format!(
                        "{} / {} watched roots   •   {} events missed   •   {} pending",
                        self.status["watched"],
                        self.status["requested"],
                        self.status["lost"],
                        self.status["pending"]
                    ),
                    14.,
                    ink(6),
                ));
            }
        });
        panel(u, |u| {
            u.label(t("Additional folders", 18., ink(5)).strong());
            u.label(t("Downloads, Desktop, user Programs, Startup and supported extension folders are included. Changes apply within 45 seconds.",14.,ink(6)));
            for (i, s) in self.extra.clone().iter().enumerate() {
                u.horizontal_wrapped(|u| {
                    if btn(u, "Remove", false) {
                        self.extra.retain(|v| v != s);
                        let _ = put("folders.json", &json!(self.extra));
                    }
                    u.label(t(format!("{}  {s}", i + 1), 14., ink(5)));
                });
            }
            if self.extra.len() < 12 && btn(u, "Add folder", false) {
                if let Some(d) = rfd::FileDialog::new().pick_folder() {
                    if d.parent().is_some()
                        && !d.starts_with(data())
                        && !self.extra.contains(&d.display().to_string())
                    {
                        self.extra.push(d.display().to_string());
                        let _ = put("folders.json", &json!(self.extra));
                    }
                }
            }
        });
        panel(u, |u| {
            u.label(t("Local detection data", 18., ink(5)).strong());
            u.label(t(format!("{} fingerprints • snapshot 15 Dec 2026. No online lookups. Up to 300 monitor events and one report per mode remain on this PC.",self.rules),14.,ink(6)));
            u.label(t("Indicators © Neo23x0 signature-base contributors, DRL 1.1. Native cleaner definitions adapted from BleachBit, © Andrew Ziem, GPL-3.0-or-later.",13.,ink(6)));
            if btn(u, "Open local data", false) {
                let _ = fs::create_dir_all(data());
                report::open(&data())
            }
            u.label(t(
                "Uninstall through Windows Settings → Apps. Reports are retained.",
                13.,
                ink(6),
            ));
        });
    }
}
impl eframe::App for Desk {
    fn update(&mut self, ctx: &e::Context, _: &mut eframe::Frame) {
        self.frame += 1;
        if self.shot.is_some() {
            if self.frame == 5 {
                ctx.send_viewport_cmd(e::ViewportCommand::Screenshot(Default::default()))
            }
            ctx.request_repaint_after(Duration::from_millis(100));
            let mut close_test = false;
            ctx.input(|i| {
                for v in &i.events {
                    if let e::Event::Screenshot { image, .. } = v {
                        let path = exe().with_file_name(format!(
                            "ui-{}-{}.png",
                            if day() { "light" } else { "dark" },
                            self.shot.unwrap()
                        ));
                        if !path.exists() {
                            if let Ok(f) = fs::File::create_new(path) {
                                let mut enc =
                                    png::Encoder::new(f, image.width() as _, image.height() as _);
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
                        }
                        close_test = true
                    }
                }
            });
            if close_test || self.frame > 75 {
                ctx.send_viewport_cmd(e::ViewportCommand::Close)
            }
        }
        if self.setup {
            e::CentralPanel::default().frame(e::Frame::new().fill(ink(0)).inner_margin(30)).show(ctx,|u|{
 u.horizontal(|u|{shield(u,62.,true);u.vertical(|u|{small(u,"WINDOWS    /    SETUP",ink(7));u.label(t("RustyScan",27.,ink(5)).strong());});});u.add_space(20.);
 u.label(t("Install for your Windows account",21.,ink(5)).strong());
 u.label(t("Scan files, review extensions and preview cache cleanup in one app.",15.,ink(6)));u.add_space(16.);
 panel(u,|u|{u.checkbox(&mut self.autostart,"Start monitoring now and when I sign in");u.label(t("A tray icon stays active after you close the dashboard. Change this anytime in Settings.",14.,ink(6)));});
 u.label(t("Location   •   %LocalAppData%\\Programs\\RustyScan",13.,ink(6)));
 u.label(t("Works alongside your antivirus. No automatic cleanup.",14.,ink(5)));u.add_space(15.);
 u.horizontal(|u|{if btn(u,"Install RustyScan",true){match install::setup(self.autostart){Ok(())=>ctx.send_viewport_cmd(e::ViewportCommand::Close),Err(e)=>self.message=e.to_string()}}
 if btn(u,"Cancel",false){ctx.send_viewport_cmd(e::ViewportCommand::Close)}});
 if !self.message.is_empty(){u.label(t(&self.message,14.,ink(8)));}
 });
            return;
        }
        self.tick(ctx);
        let total = self
            .alerts()
            .iter()
            .filter(|r| !self.hide.contains_key(&r.0))
            .count();
        e::SidePanel::left("navigation")
            .resizable(false)
            .exact_width(190.)
            .frame(e::Frame::new().fill(ink(1)).inner_margin(14))
            .show(ctx, |u| self.sidebar(u, total));
        e::CentralPanel::default()
            .frame(e::Frame::new().fill(ink(0)).inner_margin(26))
            .show(ctx, |u| {
                u.horizontal(|u| {
                    u.label(t(NAVS[self.page], 28., ink(5)).strong());
                    right(u, |u| {
                        if btn(u, if day() { "Dark theme" } else { "Light theme" }, false) {
                            let on = !day();
                            palette(u.ctx(), on);
                            if put("light.json", &json!(on)).is_err() {
                                self.message = "Theme could not be saved".into()
                            }
                        }
                        small(u, "ON DEVICE", ink(10));
                    })
                });
                u.add_space(14.);
                if let Some(j) = &mut self.task {
                    let mut cancel = false;
                    u.horizontal(|u| {
                        u.spinner();
                        u.label(t(
                            format!(
                                "{} scan running   •   {}s",
                                j.mode,
                                j.start.elapsed().as_secs()
                            ),
                            15.,
                            ink(7),
                        ));
                        cancel = btn(u, "Cancel scan", false)
                    });
                    if cancel {
                        if let Some(mut job) = self.task.take() {
                            let _ = job.child.kill();
                            let _ = job.child.wait();
                            self.message = "Scan cancelled. Previous result retained.".into();
                        }
                    }
                    u.add_space(9.);
                }
                if !self.message.is_empty() {
                    u.horizontal_wrapped(|u| {
                        if u.small_button("×").clicked() {
                            self.message.clear()
                        }
                        u.label(t(&self.message, 14., ink(8)));
                    });
                    u.add_space(9.)
                }
                e::ScrollArea::vertical()
                    .id_salt((self.page, self.tab))
                    .auto_shrink([false, false])
                    .show(u, |u| match self.page {
                        0 => self.hero(u, total),
                        1 => self.scans(u),
                        2 => self.queue(u),
                        3 => self.profiles(u),
                        4 => self.cleanup(u),
                        5 => self.activity(u),
                        _ => self.settings(u),
                    });
            });
    }
}
pub fn show(setup: bool) -> io::Result<()> {
    let icon = e::IconData {
        rgba: include_bytes!(concat!(env!("OUT_DIR"), "/icon.bin")).to_vec(),
        width: 64,
        height: 64,
    };
    let viewport = e::ViewportBuilder::default()
        .with_icon(icon)
        .with_inner_size(if setup { [583., 488.] } else { [1100., 765.] })
        .with_min_inner_size(if setup { [550., 475.] } else { [905., 615.] });
    let opts = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        if setup {
            "Install RustyScan"
        } else {
            "RustyScan"
        },
        opts,
        Box::new(move |cc| {
            let mut fonts = e::FontDefinitions::default();
            if let Ok(b) = fs::read(home("SystemRoot").join("Fonts/segoeui.ttf")) {
                fonts
                    .font_data
                    .insert("segoe".into(), e::FontData::from_owned(b).into());
                fonts
                    .families
                    .get_mut(&e::FontFamily::Proportional)
                    .unwrap()
                    .insert(0, "segoe".into());
            }
            cc.egui_ctx.set_fonts(fonts);
            palette(
                &cc.egui_ctx,
                env::args().any(|a| a == "--test-light")
                    || (!env::args().any(|a| a == "--test-dark") && get("light.json") == true),
            );
            Ok(Box::new(Desk::new(setup)))
        }),
    )
    .map_err(|x| io::Error::other(x.to_string()))
}

fn palette(ctx: &e::Context, on: bool) {
    DAY.with(|v| v.set(on));
    ctx.set_theme(if day() {
        e::ThemePreference::Light
    } else {
        e::ThemePreference::Dark
    });

    let mut style = (*ctx.style()).clone();
    style.visuals = if day() {
        e::Visuals::light()
    } else {
        e::Visuals::dark()
    };
    style.visuals.override_text_color = Some(ink(5));
    style.visuals.selection.bg_fill = ink(3);
    style.visuals.widgets.inactive.bg_fill = ink(3);
    style.visuals.widgets.hovered.bg_fill = ink(4);
    style.visuals.extreme_bg_color = ink(1);
    style.visuals.hyperlink_color = ink(7);
    style.spacing.item_spacing = vec2(10., 7.);
    style.spacing.button_padding = vec2(13., 6.);
    style
        .text_styles
        .insert(e::TextStyle::Body, e::FontId::proportional(15.));
    style
        .text_styles
        .insert(e::TextStyle::Button, e::FontId::proportional(14.));
    ctx.set_style(style);
}
