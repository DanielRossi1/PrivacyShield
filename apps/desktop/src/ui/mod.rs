//! Desktop UI (driving adapter): a normal application window, plus a tiny
//! always-on-top widget shown while the main window is in the background.

mod mini;
mod pages;
mod theme;
mod worker;
#[cfg(target_os = "linux")]
mod x11;

use crate::config::{AppConfig, Paths};
use crate::engine::{FRONTEND_CAPTURE_ON, FRONTEND_DNS_ON, FRONTEND_TAMPER_ON};
use eframe::egui::{self, vec2, Align2, Color32, CornerRadius, Margin, RichText, Sense, Stroke, ViewportCommand};
use privacyshield_core::domain::{BlockLevel, Policy};
use privacyshield_core::{Command, Status};
use std::collections::VecDeque;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use theme::*;
use worker::{lock, Job, Mode, SharedRef};

const HISTORY: usize = 60;
/// Success toasts disappear after this. Errors stay until dismissed.
const TOAST_SUCCESS: Duration = Duration::from_secs(4);
const TOAST_FADE: Duration = Duration::from_millis(600);
/// Frontend labels that are not part of `engine` constants.
const FRONTEND_DNS_OFF: &str = "DNS filter OFF";
const FRONTEND_CAPTURE_OFF: &str = "DNS capture OFF";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Overview,
    Telemetry,
    Categories,
    Lists,
    Rules,
    Activity,
    Settings,
}

impl Page {
    const ALL: [Page; 7] =
        [Page::Overview, Page::Telemetry, Page::Categories, Page::Lists, Page::Rules, Page::Activity, Page::Settings];

    fn title(self) -> &'static str {
        match self {
            Page::Overview => "Overview",
            Page::Telemetry => "Telemetry",
            Page::Categories => "Categories",
            Page::Lists => "Lists",
            Page::Rules => "Rules",
            Page::Activity => "Activity",
            Page::Settings => "Settings",
        }
    }

    fn subtitle(self) -> &'static str {
        match self {
            Page::Overview => "Protection status, worst blocks and live requests",
            Page::Telemetry => "Live blocked requests, the worst and the most-blocked destinations",
            Page::Categories => "Switch whole families of destinations on or off, regardless of the level",
            Page::Lists => "Always-allowed and always-blocked domains, and one-off checks",
            Page::Rules => "The built-in rules, with the reason and source of each",
            Page::Activity => "The latest DNS requests seen by the filter",
            Page::Settings => "Widget, autostart, system service and network",
        }
    }
}

fn frontend_on(frontends: &[String], prefix: &str) -> bool {
    frontends.iter().any(|f| f.starts_with(prefix))
}

/// The explanation after a frontend label, e.g. "DNS capture OFF: <reason>".
fn frontend_reason(frontends: &[String], prefix: &str) -> Option<String> {
    let rest = frontends.iter().find_map(|f| f.strip_prefix(prefix))?;
    let why = rest.trim_start_matches([' ', ':']).trim();
    (!why.is_empty()).then(|| why.to_string())
}

/// Hero sentence for a partial protection (service running, filter not fully routed).
/// Partial protection, as one sentence plus the technical reason for a tooltip.
/// Automatic capture only fails where it is attempted, so "failed" is said only
/// when the engine reported a capture failure. Otherwise DNS is set by hand.
fn limited_hero(frontends: &[String]) -> (String, Option<String>) {
    if !frontend_on(frontends, FRONTEND_DNS_ON) {
        let text = "The DNS filter did not start, so only the hosts file applies.";
        return (text.into(), frontend_reason(frontends, FRONTEND_DNS_OFF));
    }
    if frontend_on(frontends, FRONTEND_CAPTURE_OFF) {
        let text = "The filter runs, but automatic DNS routing failed. \
                    Run `privacyshield dns-setup` for the manual steps.";
        return (text.into(), frontend_reason(frontends, FRONTEND_CAPTURE_OFF));
    }
    let text = "The filter runs, but system DNS must be pointed at it. \
                Run `privacyshield dns-setup` for the steps.";
    (text.into(), None)
}

/// What the user should understand about their protection right now.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Protection {
    Starting,
    Active,
    /// Service running and enabled, but the DNS filter could not start.
    Limited,
    Paused,
    /// No service: nothing is enforced system-wide.
    Inactive,
}

impl Protection {
    fn of(mode: Mode, st: Option<&Status>) -> Protection {
        let Some(st) = st else { return Protection::Starting };
        let dns = frontend_on(&st.frontends, FRONTEND_DNS_ON);
        let capture = frontend_on(&st.frontends, FRONTEND_CAPTURE_ON);
        Self::classify(mode, st.policy.enabled, dns, capture)
    }

    /// Never reports more protection than is in place: the system service must
    /// run, the filter must be on, and system DNS must be routed through it.
    fn classify(mode: Mode, enabled: bool, dns: bool, capture: bool) -> Protection {
        match mode {
            Mode::Starting => Protection::Starting,
            Mode::Local => Protection::Inactive,
            Mode::Service if !enabled => Protection::Paused,
            Mode::Service if dns && capture => Protection::Active,
            Mode::Service => Protection::Limited,
        }
    }

    pub fn color(self) -> Color32 {
        match self {
            Protection::Starting => FAINT,
            Protection::Active => ACCENT,
            Protection::Limited | Protection::Paused => WARN,
            Protection::Inactive => DANGER,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Protection::Starting => "Connecting…",
            Protection::Active => "Protected",
            Protection::Limited => "Partial protection",
            Protection::Paused => "Paused",
            Protection::Inactive => "Not protected",
        }
    }
}

pub struct App {
    jobs: Sender<Job>,
    shared: SharedRef,
    cfg: AppConfig,
    paths: Paths,
    page: Page,
    /// Settings page: the system configuration, re-read at most every few seconds.
    system_cfg: Option<(Instant, AppConfig)>,
    confirm_reset: bool,
    /// Blocked queries per status tick (≈ per second).
    history: VecDeque<u32>,
    last_seq: u64,
    last_blocked: Option<u64>,
    allow_input: String,
    block_input: String,
    check_input: String,
    paste_input: String,
    rule_query: String,
    rule_level: Option<BlockLevel>,
    rules_loaded: bool,
    rules_policy: Option<Policy>,
    only_blocked: bool,
    mini_hidden: bool,
    /// Set when the user asked for the widget explicitly (works even where
    /// the window manager does not report minimisation).
    mini_forced: Option<Instant>,
    /// Whether the widget viewport existed on the previous frame.
    mini_shown: bool,
    /// Active window to give focus back to if mapping the widget stole it.
    #[cfg(target_os = "linux")]
    x11_prev_active: Option<(u32, Instant)>,
    /// Whether the widget currently has focus because the user clicked it.
    #[cfg(target_os = "linux")]
    x11_widget_focus_owned: bool,
    #[cfg(target_os = "linux")]
    x11_widget_interact: Option<Instant>,
    first_frame: bool,
    started_at: Instant,
    /// Once the main window has been focused, losing focus means it went behind.
    ever_focused: bool,
    autostart: bool,
    confirm_uninstall: bool,
    cfg_dirty: Option<Instant>,
    /// X11 id of the main window (to restore it reliably from the widget).
    #[cfg(target_os = "linux")]
    x11_window: Option<u32>,
    /// X11 id of the mini widget once its rounded shape has been applied.
    #[cfg(target_os = "linux")]
    x11_mini: Option<u32>,
    #[cfg(target_os = "linux")]
    x11_shape_checked: Option<Instant>,
    #[cfg(target_os = "linux")]
    x11_shape_warned: bool,
    /// Last time the perf-minute history was sampled.
    last_history_at: Option<Instant>,
}

pub fn run(cfg: AppConfig, paths: Paths) -> Result<(), String> {
    // Wayland does not let apps keep a window above the others or detect
    // minimisation, which the mini widget needs: use X11 (XWayland) instead.
    #[cfg(target_os = "linux")]
    if std::env::var_os("PRIVACYSHIELD_WAYLAND").is_none() && std::env::var_os("DISPLAY").is_some() {
        std::env::remove_var("WAYLAND_DISPLAY");
    }
    let vp = egui::ViewportBuilder::default()
        .with_title("PrivacyShield")
        .with_app_id("privacyshield")
        .with_inner_size([1060.0, 720.0])
        .with_min_inner_size([880.0, 600.0])
        .with_icon(Arc::new(app_icon()));
    let options = eframe::NativeOptions { viewport: vp, ..Default::default() };
    eframe::run_native(
        "PrivacyShield",
        options,
        Box::new(move |cc| {
            install_fonts(&cc.egui_ctx);
            apply_style(&cc.egui_ctx);
            let shared: SharedRef = Arc::new(Mutex::new(worker::Shared::default()));
            let jobs = worker::spawn(cfg.clone(), paths.clone(), shared.clone(), cc.egui_ctx.clone());
            Ok(Box::new(App {
                jobs,
                shared,
                page: Page::Overview,
                history: VecDeque::from(vec![0; HISTORY]),
                last_seq: 0,
                last_blocked: None,
                allow_input: String::new(),
                block_input: String::new(),
                check_input: String::new(),
                paste_input: String::new(),
                rule_query: String::new(),
                rule_level: None,
                rules_loaded: false,
                rules_policy: None,
                only_blocked: true,
                mini_hidden: false,
                mini_forced: None,
                mini_shown: false,
                #[cfg(target_os = "linux")]
                x11_prev_active: None,
                #[cfg(target_os = "linux")]
                x11_widget_focus_owned: false,
                #[cfg(target_os = "linux")]
                x11_widget_interact: None,
                first_frame: true,
                started_at: Instant::now(),
                ever_focused: false,
                autostart: crate::service::is_autostart_installed(),
                system_cfg: None,
                confirm_reset: false,
                confirm_uninstall: false,
                cfg_dirty: None,
                #[cfg(target_os = "linux")]
                x11_window: None,
                #[cfg(target_os = "linux")]
                x11_mini: None,
                #[cfg(target_os = "linux")]
                x11_shape_checked: None,
                #[cfg(target_os = "linux")]
                x11_shape_warned: false,
                last_history_at: None,
                cfg,
                paths,
            }))
        }),
    )
    .map_err(|e| e.to_string())
}

#[derive(Clone, Copy)]
struct WindowState {
    minimized: bool,
    focused: Option<bool>,
    occluded: bool,
}

pub struct View {
    pub status: Option<Arc<Status>>,
    pub mode: Mode,
    pub protection: Protection,
    pub unauthorised: bool,
    pub busy: Option<String>,
    pub service_installed: bool,
    /// This user can become root without a password (agents could too).
    pub passwordless_sudo: bool,
}

impl View {
    pub fn can_edit(&self) -> bool {
        self.status.is_some() && !self.unauthorised && self.busy.is_none()
    }

    pub fn tamper_protected(&self) -> bool {
        self.status.as_ref().is_some_and(|s| s.frontends.iter().any(|f| f.starts_with(FRONTEND_TAMPER_ON)))
    }

    pub fn dns_captured(&self) -> bool {
        self.status.as_ref().is_some_and(|s| frontend_on(&s.frontends, FRONTEND_CAPTURE_ON))
    }

    /// Second line under the protection label in the sidebar.
    fn sidebar_detail(&self) -> String {
        let st = self.status.as_deref();
        match self.protection {
            Protection::Starting => "Starting…".into(),
            Protection::Active => "System service running".into(),
            Protection::Limited => match st {
                Some(st) if !frontend_on(&st.frontends, FRONTEND_DNS_ON) => "DNS filter did not start".into(),
                _ => "DNS not routed to the filter".into(),
            },
            Protection::Paused => "Filter switched off".into(),
            Protection::Inactive if self.service_installed => "Service not responding".into(),
            Protection::Inactive => "System service not installed".into(),
        }
    }
}

impl App {
    fn send(&self, c: Command) {
        let _ = self.jobs.send(Job::Cmd(c));
    }

    fn refresh_rules(&mut self) {
        self.rules_loaded = true;
        let _ = self.jobs.send(Job::Rules { level: self.rule_level, query: self.rule_query.clone() });
    }

    fn mark_cfg_dirty(&mut self) {
        self.cfg_dirty = Some(Instant::now());
    }

    fn snapshot(&mut self) -> View {
        let s = lock(&self.shared);
        if s.seq != self.last_seq {
            self.last_seq = s.seq;
            if self.last_history_at.is_none_or(|t| t.elapsed() >= Duration::from_millis(800)) {
                if let Some(st) = &s.status {
                    let now = st.stats.blocked;
                    let delta = self.last_blocked.map(|b| now.saturating_sub(b)).unwrap_or(0);
                    self.last_blocked = Some(now);
                    self.history.push_back(delta as u32);
                    while self.history.len() > HISTORY {
                        self.history.pop_front();
                    }
                }
                self.last_history_at = Some(Instant::now());
            }
        }
        View {
            protection: Protection::of(s.mode, s.status.as_deref()),
            status: s.status.clone(),
            mode: s.mode,
            unauthorised: s.unauthorised,
            busy: s.busy.clone(),
            service_installed: s.service_installed,
            passwordless_sudo: s.passwordless_sudo,
        }
    }

    fn restore_main(&mut self, ctx: &egui::Context) {
        self.mini_forced = None;
        // Keep the widget hidden until the main window is really in front.
        self.mini_hidden = true;
        self.mini_shown = false;
        #[cfg(target_os = "linux")]
        {
            self.x11_mini = None;
            self.x11_shape_checked = None;
            self.x11_prev_active = None;
            self.x11_widget_focus_owned = false;
            self.x11_widget_interact = None;
        }
        ctx.send_viewport_cmd_to(egui::ViewportId::ROOT, ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd_to(egui::ViewportId::ROOT, ViewportCommand::Focus);
        #[cfg(target_os = "linux")]
        if let Some(w) = self.x11_window {
            if let Err(e) = x11::activate(w) {
                log::warn!("cannot restore window: {e}");
            }
        }
    }

    fn window_state(ctx: &egui::Context) -> WindowState {
        ctx.input(|i| {
            let v = i.viewport();
            WindowState {
                minimized: v.minimized.unwrap_or(false),
                focused: v.focused,
                occluded: v.occluded.unwrap_or(false),
            }
        })
    }

    fn observe_focus(&mut self, w: WindowState) {
        if w.focused == Some(true) {
            self.ever_focused = true;
        }
    }

    /// The main window is out of the way: minimised, fully covered, or simply
    /// behind another application (unfocused). A short startup grace period
    /// avoids flashing the widget before the window manager reports focus.
    fn in_background(&self, w: WindowState) -> bool {
        if w.minimized || w.occluded {
            return true;
        }
        match w.focused {
            Some(false) => self.ever_focused || self.started_at.elapsed() >= Duration::from_millis(1200),
            _ => false,
        }
    }

    fn mini_should_show(&self, w: WindowState) -> bool {
        if self.mini_hidden {
            return false;
        }
        let forced = self.mini_forced.is_some();
        if !forced && !self.cfg.ui.mini_on_minimize {
            return false;
        }
        forced || self.in_background(w)
    }

    /// On X11, mapping the widget can briefly take focus away from the app
    /// the user just switched to. Give focus back if that happened.
    #[cfg(target_os = "linux")]
    fn guard_focus(&mut self, ctx: &egui::Context) {
        let Some((prev, since)) = self.x11_prev_active else { return };
        // A click inside the widget is the user's choice: do not steal focus back.
        if ctx.input(|i| i.pointer.any_pressed()) || since.elapsed() > Duration::from_millis(1200) {
            self.x11_prev_active = None;
            return;
        }
        // Keep checking briefly: the window manager may process the widget's
        // map request after our restore request. Retry in that case.
        ctx.request_repaint_after(Duration::from_millis(60));
        let Some(active) = x11::active_window() else { return };
        if active == prev {
            return;
        }
        let Some(widget) = x11::widget_window() else {
            // The new window may not have its title yet. Check again next frame.
            return;
        };
        if active == widget {
            if let Err(e) = x11::activate(prev) {
                log::warn!("cannot give focus back: {e}");
            }
        } else {
            // Focus moved to another window on its own: stop guarding.
            self.x11_prev_active = None;
        }
    }

    /// If the window manager hands focus to the widget on its own (for
    /// example when the app covering us is closed), give it back to the main
    /// window while that one is still visible.
    #[cfg(target_os = "linux")]
    fn widget_focus_fallback(&mut self, w: WindowState) {
        let Some(widget) = x11::widget_window() else { return };
        let Some(active) = x11::active_window() else { return };
        if active != widget {
            if self.x11_widget_focus_owned
                && self.x11_widget_interact.is_none_or(|t| t.elapsed() > Duration::from_millis(300))
            {
                self.x11_widget_focus_owned = false;
                self.x11_widget_interact = None;
            }
            return;
        }
        if self.x11_widget_focus_owned {
            return;
        }
        if !w.minimized {
            if let Some(main) = self.x11_window {
                if let Err(e) = x11::activate(main) {
                    log::warn!("cannot return focus to the main window: {e}");
                }
            }
        }
        // Avoid retrying every frame if the window manager refuses.
        self.x11_widget_focus_owned = true;
    }

    fn sidebar(&mut self, ui: &mut egui::Ui, v: &View) {
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(vec2(30.0, 30.0), Sense::hover());
            paint_shield(ui.painter(), r, ACCENT, true);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                ui.label(RichText::new("PrivacyShield").family(bold()).size(16.0));
                ui.label(RichText::new(format!("v{}", privacyshield_core::VERSION)).size(11.0).color(FAINT));
            });
        });
        ui.add_space(22.0);
        for p in Page::ALL {
            if nav_item(ui, p, self.page == p).clicked() {
                self.page = p;
                if p == Page::Rules {
                    self.rules_loaded = false;
                    self.rules_policy = None;
                }
            }
        }
        ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
            ui.add_space(4.0);
            let b = egui::Button::new(RichText::new("Shrink to widget").color(TEXT))
                .fill(CARD_HI)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(8))
                .min_size(vec2(ui.available_width(), 34.0));
            if ui
                .add(b)
                .on_hover_text("Minimises the window and keeps the always-visible mini widget on screen")
                .clicked()
            {
                self.mini_forced = Some(Instant::now());
                self.mini_hidden = false;
                ui.ctx().send_viewport_cmd(ViewportCommand::Minimized(true));
            }
            ui.add_space(6.0);
            ui.allocate_ui_with_layout(
                vec2(ui.available_width(), 58.0),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    egui::Frame::new()
                        .fill(v.protection.color().gamma_multiply(0.10))
                        .stroke(Stroke::new(1.0, v.protection.color().gamma_multiply(0.45)))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.spacing_mut().item_spacing.y = 2.0;
                            ui.horizontal(|ui| {
                                dot(ui, v.protection.color());
                                ui.label(
                                    RichText::new(v.protection.label()).family(bold()).color(v.protection.color()),
                                );
                            });
                            ui.label(RichText::new(v.sidebar_detail()).size(11.5).color(MUTED));
                        });
                },
            );
        });
    }

    fn header(&mut self, ui: &mut egui::Ui, v: &View) {
        egui::Sides::new().shrink_left().show(
            ui,
            |ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.heading(self.page.title());
                    ui.label(muted(self.page.subtitle()));
                });
            },
            |ui| {
                if let Some(st) = &v.status {
                    let col = level_color(st.policy.level);
                    pill(ui, &format!("Level: {}", level_name(st.policy.level)), col);
                }
            },
        );
        ui.add_space(14.0);
    }

    fn toasts(&mut self, ctx: &egui::Context) {
        let t = {
            let mut s = lock(&self.shared);
            if s.toast.as_ref().is_some_and(|t| !t.error && t.at.elapsed() > TOAST_SUCCESS) {
                s.toast = None;
            }
            s.toast.as_ref().map(|t| (t.text.clone(), t.error, t.at.elapsed()))
        };
        let Some((text, error, age)) = t else { return };
        // Errors stay until dismissed. Successes fade out at the end.
        let alpha = if error {
            1.0
        } else {
            (TOAST_SUCCESS.saturating_sub(age).as_secs_f32() / TOAST_FADE.as_secs_f32()).clamp(0.0, 1.0)
        };
        egui::Area::new(egui::Id::unique("privacyshield-toast")).anchor(Align2::RIGHT_BOTTOM, vec2(-20.0, -20.0)).show(
            ctx,
            |ui| {
                ui.multiply_opacity(alpha);
                let col = if error { DANGER } else { ACCENT };
                egui::Frame::new()
                    .fill(CARD_HI)
                    .stroke(Stroke::new(1.0, col.gamma_multiply(0.6)))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::symmetric(14, 10))
                    .show(ui, |ui| {
                        ui.set_max_width(420.0);
                        ui.horizontal(|ui| {
                            dot(ui, col);
                            ui.label(RichText::new(text).color(TEXT));
                            if ui.add(egui::Button::new(muted("×")).frame(false)).clicked() {
                                lock(&self.shared).toast = None;
                            }
                        });
                    });
            },
        );
        ctx.request_repaint_after(Duration::from_millis(if error { 500 } else { 100 }));
    }

    fn save_cfg_if_due(&mut self) {
        if self.cfg_dirty.is_some_and(|t| t.elapsed() > Duration::from_millis(800)) {
            self.cfg_dirty = None;
            if let Err(e) = self.cfg.save(&self.paths.config_file) {
                worker::toast(&self.shared, format!("Could not save settings: {e}"), true);
            }
        }
    }

    fn flush_cfg(&mut self) {
        if self.cfg_dirty.take().is_some() {
            if let Err(e) = self.cfg.save(&self.paths.config_file) {
                log::warn!("could not save settings on exit: {e}");
            }
        }
    }
}

fn nav_item(ui: &mut egui::Ui, page: Page, selected: bool) -> egui::Response {
    // Click sense makes the item keyboard-focusable. Enter and Space click it.
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 38.0), Sense::click());
    let p = ui.painter();
    if selected {
        p.rect_filled(rect, CornerRadius::same(8), CARD_HI);
        let bar = egui::Rect::from_min_size(rect.left_top() + vec2(0.0, 9.0), vec2(3.0, rect.height() - 18.0));
        p.rect_filled(bar, CornerRadius::same(2), ACCENT);
    } else if resp.hovered() {
        p.rect_filled(rect, CornerRadius::same(8), Color32::from_rgb(26, 32, 41));
    }
    if resp.has_focus() {
        p.rect_stroke(rect.shrink(1.0), CornerRadius::same(8), Stroke::new(2.0, INFO), egui::StrokeKind::Inside);
    }
    let col = if selected { TEXT } else { MUTED };
    let icon = egui::Rect::from_center_size(rect.left_center() + vec2(24.0, 0.0), vec2(16.0, 16.0));
    nav_icon(p, icon, page, if selected { ACCENT } else { MUTED });
    p.text(
        rect.left_center() + vec2(44.0, 0.0),
        Align2::LEFT_CENTER,
        page.title(),
        egui::FontId::new(14.0, if selected { bold() } else { egui::FontFamily::Proportional }),
        col,
    );
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Minimal line icons, painted so they never depend on font glyphs.
fn nav_icon(p: &egui::Painter, r: egui::Rect, page: Page, c: Color32) {
    let s = Stroke::new(1.6, c);
    let at = |x: f32, y: f32| egui::pos2(r.left() + x * r.width(), r.top() + y * r.height());
    match page {
        Page::Overview => {
            for (x, y) in [(0.0, 0.0), (0.56, 0.0), (0.0, 0.56), (0.56, 0.56)] {
                let q = egui::Rect::from_min_size(at(x, y), r.size() * 0.44);
                p.rect_stroke(q, CornerRadius::same(2), s, egui::StrokeKind::Inside);
            }
        }
        Page::Telemetry => {
            for (i, h) in [0.32f32, 0.62, 0.92].iter().enumerate() {
                let x = 0.08 + i as f32 * 0.32;
                let q = egui::Rect::from_min_max(at(x, 1.0 - h), at(x + 0.20, 1.0));
                p.rect_filled(q, CornerRadius::same(1), c);
            }
            p.circle_stroke(at(0.83, 0.16), r.width() * 0.11, Stroke::new(1.2, c));
        }
        Page::Categories => {
            for y in [0.15, 0.5, 0.85] {
                p.circle_filled(at(0.08, y), 1.6, c);
                p.line_segment([at(0.3, y), at(1.0, y)], s);
            }
        }
        Page::Lists => {
            p.add(egui::Shape::line(vec![at(0.0, 0.3), at(0.15, 0.45), at(0.38, 0.15)], s));
            p.line_segment([at(0.52, 0.3), at(1.0, 0.3)], s);
            p.add(egui::Shape::line(vec![at(0.0, 0.8), at(0.15, 0.95), at(0.38, 0.65)], s));
            p.line_segment([at(0.52, 0.8), at(1.0, 0.8)], s);
        }
        Page::Rules => {
            let q = egui::Rect::from_min_max(at(0.12, 0.0), at(0.88, 1.0));
            p.rect_stroke(q, CornerRadius::same(2), s, egui::StrokeKind::Inside);
            for y in [0.32, 0.52, 0.72] {
                p.line_segment([at(0.3, y), at(0.7, y)], Stroke::new(1.2, c));
            }
        }
        Page::Activity => {
            let pts = vec![at(0.0, 0.55), at(0.25, 0.55), at(0.4, 0.15), at(0.6, 0.9), at(0.75, 0.55), at(1.0, 0.55)];
            p.add(egui::Shape::line(pts, s));
        }
        Page::Settings => {
            p.circle_stroke(r.center(), r.width() * 0.22, s);
            for i in 0..8 {
                let a = i as f32 * std::f32::consts::TAU / 8.0;
                let d = vec2(a.cos(), a.sin());
                p.line_segment([r.center() + d * r.width() * 0.32, r.center() + d * r.width() * 0.48], s);
            }
        }
    }
}

impl eframe::App for App {
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.flush_cfg();
    }

    /// While the main window is hidden (minimised or occluded) eframe only calls
    /// this. Ask for a real pass so the immediate mini widget keeps being drawn.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let w = Self::window_state(ctx);
        self.observe_focus(w);
        let show = self.mini_should_show(w);
        // When the main window is hidden and the widget does not exist yet, ask
        // for one real pass so the immediate viewport can be created. Once the
        // widget window is visible it keeps the root viewport painting on demand.
        if show && !self.mini_shown {
            ctx.send_viewport_cmd_to(egui::ViewportId::ROOT, ViewportCommand::RequestPaintWhileHidden);
        }
        #[cfg(target_os = "linux")]
        if show && self.mini_shown {
            self.widget_focus_fallback(w);
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        #[cfg(not(target_os = "linux"))]
        let _ = frame;
        #[cfg(target_os = "linux")]
        if self.x11_window.is_none() {
            use raw_window_handle::{HasWindowHandle, RawWindowHandle};
            self.x11_window = match frame.window_handle().map(|h| h.as_raw()) {
                Ok(RawWindowHandle::Xlib(h)) => Some(h.window as u32),
                Ok(RawWindowHandle::Xcb(h)) => Some(h.window.get()),
                _ => Some(0),
            }
            .filter(|w| *w != 0);
        }
        let v = self.snapshot();
        let mut w = Self::window_state(&ctx);
        self.observe_focus(w);
        if self.first_frame {
            self.first_frame = false;
            if self.cfg.ui.start_minimized {
                self.mini_forced = Some(Instant::now());
                ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
            }
        }
        // Back in the main window: drop the explicit widget request and make
        // the widget available again next time the app goes behind.
        let foreground = !w.minimized && !w.occluded && w.focused == Some(true);
        if foreground {
            if self.mini_forced.is_some_and(|t| t.elapsed() > Duration::from_millis(1500)) {
                self.mini_forced = None;
            }
            self.mini_hidden = false;
        }

        egui::Panel::left("nav")
            .exact_size(224.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(egui::Frame::new().fill(SIDEBAR).inner_margin(Margin { left: 14, right: 14, top: 20, bottom: 16 }))
            .show(ui, |ui| self.sidebar(ui, &v));

        egui::CentralPanel::no_frame()
            .frame(egui::Frame::new().fill(BG).inner_margin(Margin { left: 30, right: 26, top: 20, bottom: 14 }))
            .show(ui, |ui| {
                self.header(ui, &v);
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded)
                    .id_salt(self.page as u8)
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        match self.page {
                            Page::Overview => self.overview(ui, &v),
                            Page::Telemetry => self.telemetry(ui, &v),
                            Page::Categories => self.categories(ui, &v),
                            Page::Lists => self.lists(ui, &v),
                            Page::Rules => self.rules(ui, &v),
                            Page::Activity => self.activity(ui, &v),
                            Page::Settings => self.settings(ui, &v),
                        }
                        ui.add_space(16.0);
                    });
            });

        self.toasts(&ctx);
        // The sidebar can just have requested the widget. Refresh the state.
        w = Self::window_state(&ctx);
        if self.mini_should_show(w) {
            if !self.mini_shown {
                self.mini_shown = true;
                self.place_widget(&ctx);
                #[cfg(target_os = "linux")]
                if self.mini_forced.is_none() {
                    let active = x11::active_window();
                    self.x11_prev_active = active.filter(|a| Some(*a) != self.x11_window).map(|a| (a, Instant::now()));
                }
            }
            self.mini(&ctx, &v);
            #[cfg(target_os = "linux")]
            self.guard_focus(&ctx);
        } else {
            self.mini_shown = false;
            #[cfg(target_os = "linux")]
            {
                self.x11_mini = None;
                self.x11_shape_checked = None;
                self.x11_prev_active = None;
                self.x11_widget_focus_owned = false;
                self.x11_widget_interact = None;
            }
        }
        self.save_cfg_if_due();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every combination of (enabled, dns filter on, DNS captured) for a mode.
    fn combos(mode: Mode) -> Vec<(bool, Protection)> {
        let mut out = Vec::new();
        for enabled in [false, true] {
            for dns in [false, true] {
                for capture in [false, true] {
                    out.push((capture, Protection::classify(mode, enabled, dns, capture)));
                }
            }
        }
        out
    }

    #[test]
    fn local_mode_is_always_inactive() {
        for (_, p) in combos(Mode::Local) {
            assert_eq!(p, Protection::Inactive);
        }
    }

    #[test]
    fn active_needs_service_enabled_filter_and_capture() {
        assert_eq!(Protection::classify(Mode::Service, true, true, true), Protection::Active);
        assert_eq!(Protection::classify(Mode::Service, true, true, false), Protection::Limited);
        assert_eq!(Protection::classify(Mode::Service, true, false, true), Protection::Limited);
        assert_eq!(Protection::classify(Mode::Service, true, false, false), Protection::Limited);
    }

    #[test]
    fn disabled_service_is_paused_never_active() {
        for dns in [false, true] {
            for capture in [false, true] {
                assert_eq!(Protection::classify(Mode::Service, false, dns, capture), Protection::Paused);
            }
        }
    }

    #[test]
    fn starting_mode_stays_starting() {
        for (_, p) in combos(Mode::Starting) {
            assert_eq!(p, Protection::Starting);
        }
    }

    #[test]
    fn no_status_is_starting() {
        assert!(Protection::of(Mode::Service, None) == Protection::Starting);
        assert!(Protection::of(Mode::Local, None) == Protection::Starting);
    }

    #[test]
    fn partial_hero_names_the_real_cause() {
        let failed = vec!["DNS capture OFF: nft failed".to_string(), "DNS filter on 127.0.0.1:53".to_string()];
        let (text, tip) = limited_hero(&failed);
        assert!(text.contains("automatic DNS routing failed"), "{text}");
        assert_eq!(tip.as_deref(), Some("nft failed"));
        // No capture attempt (other platforms, or capture disabled): never "failed".
        let manual = vec!["DNS filter on 127.0.0.1:53".to_string()];
        let (text, tip) = limited_hero(&manual);
        assert!(!text.contains("failed") && text.contains("pointed at it"), "{text}");
        assert_eq!(tip, None);
        let no_dns = vec!["DNS filter OFF: bind failed".to_string()];
        let (text, tip) = limited_hero(&no_dns);
        assert!(text.contains("did not start"), "{text}");
        assert_eq!(tip.as_deref(), Some("bind failed"));
    }

    #[test]
    fn frontend_reason_strips_label() {
        let fr: Vec<String> = vec!["DNS capture OFF: nft missing".into(), "DNS filter on 127.0.0.1:53".into()];
        assert_eq!(frontend_reason(&fr, FRONTEND_CAPTURE_OFF).as_deref(), Some("nft missing"));
        assert_eq!(frontend_reason(&fr, FRONTEND_DNS_OFF), None);
        assert!(frontend_on(&fr, FRONTEND_DNS_ON));
        assert!(!frontend_on(&fr, FRONTEND_CAPTURE_ON));
    }
}
