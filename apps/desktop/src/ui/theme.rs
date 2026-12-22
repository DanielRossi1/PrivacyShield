//! Visual language: palette, fonts, style and a few custom-painted widgets.

use eframe::egui::{
    self, pos2, vec2, Align2, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Pos2, Rect,
    Response, RichText, Sense, Shape, Stroke, StrokeKind, TextStyle, Ui, Vec2,
};
use privacyshield_core::domain::{BlockLevel, Category};
use std::sync::Arc;

pub const BG: Color32 = Color32::from_rgb(13, 16, 21);
pub const SIDEBAR: Color32 = Color32::from_rgb(18, 22, 29);
pub const CARD: Color32 = Color32::from_rgb(24, 29, 38);
pub const CARD_HI: Color32 = Color32::from_rgb(32, 39, 50);
pub const BORDER: Color32 = Color32::from_rgb(40, 48, 61);
pub const TEXT: Color32 = Color32::from_rgb(230, 234, 240);
pub const MUTED: Color32 = Color32::from_rgb(138, 148, 166);
/// Secondary text. 4.79:1 on CARD (WCAG AA for normal text).
pub const FAINT: Color32 = Color32::from_rgb(128, 137, 153);
/// The Off level: deliberately dimmer than FAINT so it never reads as plain text.
pub const OFF: Color32 = Color32::from_rgb(84, 93, 110);
pub const ACCENT: Color32 = Color32::from_rgb(34, 197, 94);
pub const DANGER: Color32 = Color32::from_rgb(239, 68, 68);
pub const WARN: Color32 = Color32::from_rgb(245, 158, 11);
pub const INFO: Color32 = Color32::from_rgb(59, 130, 246);
pub const TRACK: Color32 = Color32::from_rgb(34, 41, 52);

pub const RADIUS: u8 = 12;

pub fn bold() -> FontFamily {
    FontFamily::Name("bold".into())
}

pub fn level_color(l: BlockLevel) -> Color32 {
    match l {
        BlockLevel::Off => OFF,
        BlockLevel::Essential => INFO,
        BlockLevel::Balanced => ACCENT,
        BlockLevel::Strict => WARN,
        BlockLevel::Paranoid => DANGER,
    }
}

pub fn level_name(l: BlockLevel) -> &'static str {
    match l {
        BlockLevel::Off => "Off",
        BlockLevel::Essential => "Essential",
        BlockLevel::Balanced => "Balanced",
        BlockLevel::Strict => "Strict",
        BlockLevel::Paranoid => "Paranoid",
    }
}

pub fn level_desc(l: BlockLevel) -> &'static str {
    match l {
        BlockLevel::Off => "No built-in rules: only your own block list applies.",
        BlockLevel::Essential => "Hosts from documented incidents and AI tool telemetry. No impact on normal use.",
        BlockLevel::Balanced => {
            "Essential + AI vendor clouds, services that store prompts, metadata endpoints. Recommended."
        }
        BlockLevel::Strict => "Balanced + all of Alibaba Cloud, update checks, exfiltration sites and tunnels.",
        BlockLevel::Paranoid => "Strict + all cloud AI APIs, model hubs and public storage. May break model downloads.",
    }
}

pub fn risk_color(c: Category) -> Color32 {
    match c.risk_label() {
        "Critical" => DANGER,
        "High" => WARN,
        "Medium" => INFO,
        _ => FAINT,
    }
}

pub fn category_name(c: Category) -> &'static str {
    match c {
        Category::Telemetry => "Telemetry",
        Category::Analytics => "Analytics",
        Category::CrashReporting => "Crash reporting",
        Category::DocumentedIncident => "Documented incidents",
        Category::VendorCloud => "AI vendor clouds",
        Category::AiApi => "Cloud AI APIs",
        Category::ModelHub => "Model hubs",
        Category::UpdateCheck => "Update checks",
        Category::Observability => "LLM tracing",
        Category::ExfilSink => "Exfiltration sinks",
        Category::Tunnel => "Tunnel",
        Category::CloudStorage => "Cloud storage",
        Category::CloudMetadata => "Cloud metadata",
        Category::DnsBypass => "DNS bypass",
        Category::AiCompany => "AI companies",
        Category::Custom => "Your lists",
    }
}

pub fn category_desc(c: Category) -> &'static str {
    match c {
        Category::Telemetry => "Usage statistics sent by AI apps, CLIs and runtimes.",
        Category::Analytics => "Tracking SDKs inside AI front-ends (PostHog, Segment…).",
        Category::CrashReporting => "Error reports that may contain prompts and file paths.",
        Category::DocumentedIncident => "Hosts contacted by models in published incidents (e.g. Qwen 3.8).",
        Category::VendorCloud => "Model vendor infrastructure: cloud regions, logging, internal domains.",
        Category::AiApi => "Hosted inference APIs: a local setup should not need them.",
        Category::ModelHub => "Weight downloads and metadata pings to model hubs.",
        Category::UpdateCheck => "Version checks and catalogue refreshes.",
        Category::Observability => "Tracing SaaS that stores full prompts and outputs.",
        Category::ExfilSink => "Request catchers, paste sites, anonymous file drops, DNS-log services.",
        Category::Tunnel => "Reverse tunnels that expose local services or carry data out.",
        Category::CloudStorage => "Generic object storage endpoints (S3, OSS, COS, Blob…).",
        Category::CloudMetadata => "Cloud instance metadata endpoints (credential theft).",
        Category::DnsBypass => "Encrypted DNS resolvers (DoH/DoT) software could use to bypass the filter.",
        Category::AiCompany => {
            "Every domain of AI companies (NVIDIA, Google, Meta, Alibaba, OpenAI…), not just their AI endpoints. \
             Breaks their websites and services."
        }
        Category::Custom => "Entries you imported or added to your lists.",
    }
}

// ----------------------------------------------------------------- setup

/// Prefer a good system UI font (fallback: egui's bundled fonts).
pub fn install_fonts(ctx: &egui::Context) {
    const PAIRS: &[(&str, &str)] = &[
        ("/usr/share/fonts/TTF/Inter-Regular.ttf", "/usr/share/fonts/TTF/Inter-SemiBold.ttf"),
        ("/usr/share/fonts/inter/Inter-Regular.otf", "/usr/share/fonts/inter/Inter-SemiBold.otf"),
        ("/usr/share/fonts/noto/NotoSans-Regular.ttf", "/usr/share/fonts/noto/NotoSans-SemiBold.ttf"),
        ("/usr/share/fonts/noto/NotoSans-Regular.ttf", "/usr/share/fonts/noto/NotoSans-Bold.ttf"),
        ("/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf", "/usr/share/fonts/truetype/noto/NotoSans-SemiBold.ttf"),
        ("/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf", "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf"),
        ("/usr/share/fonts/google-noto/NotoSans-Regular.ttf", "/usr/share/fonts/google-noto/NotoSans-Bold.ttf"),
        (r"C:\Windows\Fonts\segoeui.ttf", r"C:\Windows\Fonts\seguisb.ttf"),
        ("/System/Library/Fonts/Supplemental/Arial.ttf", "/System/Library/Fonts/Supplemental/Arial Bold.ttf"),
        ("/Library/Fonts/Arial.ttf", "/Library/Fonts/Arial Bold.ttf"),
        ("/usr/share/fonts/TTF/DejaVuSans.ttf", "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf"),
        ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
    ];
    let mut defs = FontDefinitions::default();
    let fallback = defs.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    let mut bold_stack = fallback.clone();
    for (regular, strong) in PAIRS {
        let (Ok(r), Ok(b)) = (std::fs::read(regular), std::fs::read(strong)) else { continue };
        defs.font_data.insert("ui".into(), Arc::new(FontData::from_owned(r)));
        defs.font_data.insert("ui-bold".into(), Arc::new(FontData::from_owned(b)));
        if let Some(p) = defs.families.get_mut(&FontFamily::Proportional) {
            p.insert(0, "ui".into());
        }
        bold_stack.insert(0, "ui-bold".into());
        break;
    }
    defs.families.insert(bold(), bold_stack);
    ctx.set_fonts(defs);
}

pub fn apply_style(ctx: &egui::Context) {
    ctx.set_theme(egui::Theme::Dark);
    ctx.style_mut_of(egui::Theme::Dark, |s| {
        s.text_styles = [
            (TextStyle::Heading, FontId::new(22.0, bold())),
            (TextStyle::Body, FontId::proportional(14.0)),
            (TextStyle::Button, FontId::proportional(14.0)),
            (TextStyle::Small, FontId::proportional(12.0)),
            (TextStyle::Monospace, FontId::monospace(13.0)),
        ]
        .into();
        s.spacing.item_spacing = vec2(8.0, 8.0);
        s.spacing.button_padding = vec2(12.0, 6.0);
        s.spacing.interact_size.y = 30.0;
        s.spacing.scroll.bar_width = 8.0;
        s.spacing.scroll.floating = false;
        let v = &mut s.visuals;
        v.dark_mode = true;
        v.override_text_color = Some(TEXT);
        v.panel_fill = BG;
        v.window_fill = CARD;
        v.extreme_bg_color = Color32::from_rgb(16, 20, 26);
        v.faint_bg_color = CARD_HI;
        v.window_stroke = Stroke::new(1.0, BORDER);
        v.window_corner_radius = CornerRadius::same(RADIUS);
        v.menu_corner_radius = CornerRadius::same(10);
        v.selection.bg_fill = ACCENT.gamma_multiply(0.35);
        v.selection.stroke = Stroke::new(1.0, ACCENT);
        v.hyperlink_color = INFO;
        v.warn_fg_color = WARN;
        v.error_fg_color = DANGER;
        let r = CornerRadius::same(8);
        let w = &mut v.widgets;
        w.noninteractive.bg_fill = CARD;
        w.noninteractive.weak_bg_fill = CARD;
        w.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
        w.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
        w.noninteractive.corner_radius = r;
        for (st, fill) in [
            (&mut w.inactive, CARD_HI),
            (&mut w.hovered, Color32::from_rgb(42, 51, 65)),
            (&mut w.active, Color32::from_rgb(50, 60, 76)),
            (&mut w.open, CARD_HI),
        ] {
            st.bg_fill = fill;
            st.weak_bg_fill = fill;
            st.bg_stroke = Stroke::new(1.0, BORDER);
            st.fg_stroke = Stroke::new(1.0, if fill == CARD_HI { MUTED } else { TEXT });
            st.corner_radius = r;
            st.expansion = 0.0;
        }
        w.hovered.bg_stroke = Stroke::new(1.0, Color32::from_rgb(64, 76, 94));
    });
}

/// 128×128 window icon, rasterised from the same artwork as the packaged
/// SVG/ICO/ICNS icons (rounded dark tile, green shield, check mark).
pub fn app_icon() -> egui::IconData {
    const N: usize = 128;
    const SS: usize = 4;
    let rounded = |x: f32, y: f32| -> bool {
        const S: f32 = 256.0;
        const R: f32 = 56.0;
        if !(0.0..=S).contains(&x) || !(0.0..=S).contains(&y) {
            return false;
        }
        let cx = x.clamp(R, S - R);
        let cy = y.clamp(R, S - R);
        (x - cx) * (x - cx) + (y - cy) * (y - cy) <= R * R
    };
    // Shield outline from the SVG path (256×256 canvas), curves sampled.
    let mut shield = vec![pos2(128.0, 32.0), pos2(56.0, 64.0), pos2(56.0, 118.0)];
    let cubic = |p0: Pos2, c1: Pos2, c2: Pos2, p1: Pos2, n: usize| -> Vec<Pos2> {
        (1..=n)
            .map(|i| {
                let t = i as f32 / n as f32;
                let u = 1.0 - t;
                pos2(
                    u * u * u * p0.x + 3.0 * u * u * t * c1.x + 3.0 * u * t * t * c2.x + t * t * t * p1.x,
                    u * u * u * p0.y + 3.0 * u * u * t * c1.y + 3.0 * u * t * t * c2.y + t * t * t * p1.y,
                )
            })
            .collect()
    };
    shield.extend(cubic(pos2(56.0, 118.0), pos2(56.0, 164.0), pos2(87.0, 207.0), pos2(128.0, 218.0), 16));
    shield.extend(cubic(pos2(128.0, 218.0), pos2(169.0, 207.0), pos2(200.0, 164.0), pos2(200.0, 118.0), 16));
    shield.push(pos2(200.0, 64.0));
    let check = [
        pos2(112.0, 156.0),
        pos2(86.0, 130.0),
        pos2(74.0, 142.0),
        pos2(112.0, 180.0),
        pos2(182.0, 110.0),
        pos2(170.0, 98.0),
    ];
    let colors = [(27u8, 30u8, 36u8), (46, 204, 113), (27, 30, 36)];
    let mut rgba = vec![0u8; N * N * 4];
    for y in 0..N {
        for x in 0..N {
            let mut cover = [0u32; 3];
            for sy in 0..SS {
                for sx in 0..SS {
                    let p = pos2(
                        (x as f32 + (sx as f32 + 0.5) / SS as f32) * 256.0 / N as f32,
                        (y as f32 + (sy as f32 + 0.5) / SS as f32) * 256.0 / N as f32,
                    );
                    if !rounded(p.x, p.y) {
                        continue;
                    }
                    cover[0] += 1;
                    let in_shield = inside(&shield, p);
                    if in_shield {
                        cover[1] += 1;
                    }
                    if in_shield && inside(&check, p) {
                        cover[2] += 1;
                    }
                }
            }
            let total = cover[0];
            if total > 0 {
                let (bg, green) = (colors[0], colors[1]);
                let mix = |base: u8, mid: u8| -> u8 {
                    let b = base as u32;
                    let g = mid as u32;
                    let a = cover[0];
                    let green_px = cover[1] - cover[2];
                    let bg_px = cover[0] - cover[1] + cover[2];
                    ((b * bg_px + g * green_px) / a).min(255) as u8
                };
                let i = (y * N + x) * 4;
                rgba[i..i + 4].copy_from_slice(&[
                    mix(bg.0, green.0),
                    mix(bg.1, green.1),
                    mix(bg.2, green.2),
                    (total * 255 / (SS * SS) as u32) as u8,
                ]);
            }
        }
    }
    egui::IconData { rgba, width: N as u32, height: N as u32 }
}

fn inside(poly: &[Pos2], p: Pos2) -> bool {
    let mut c = false;
    let mut j = poly.len() - 1;
    for i in 0..poly.len() {
        let (a, b) = (poly[i], poly[j]);
        if (a.y > p.y) != (b.y > p.y) && p.x < (b.x - a.x) * (p.y - a.y) / (b.y - a.y) + a.x {
            c = !c;
        }
        j = i;
    }
    c
}

// ----------------------------------------------------------------- painting

/// Convex shield outline inside `r`.
pub fn shield_points(r: Rect) -> Vec<Pos2> {
    let at = |x: f32, y: f32| pos2(r.left() + x * r.width(), r.top() + y * r.height());
    let mut pts = vec![at(0.5, 0.04), at(0.88, 0.17), at(0.88, 0.48)];
    // Right flank curving into the bottom tip (quadratic Bézier), then mirrored.
    let (p0, c, p1) = (vec2(0.88, 0.48), vec2(0.84, 0.78), vec2(0.5, 0.97));
    let curve: Vec<Vec2> = (1..=10)
        .map(|i| {
            let t = i as f32 / 10.0;
            p0 * (1.0 - t) * (1.0 - t) + c * 2.0 * t * (1.0 - t) + p1 * t * t
        })
        .collect();
    pts.extend(curve.iter().map(|v| at(v.x, v.y)));
    pts.extend(curve.iter().rev().skip(1).map(|v| at(1.0 - v.x, v.y)));
    pts.extend([at(0.12, 0.48), at(0.12, 0.17)]);
    pts
}

pub fn paint_shield(painter: &egui::Painter, r: Rect, fill: Color32, active: bool) {
    painter.add(Shape::convex_polygon(shield_points(r), fill, Stroke::NONE));
    let s = r.width();
    let stroke = Stroke::new((s * 0.09).max(1.5), BG);
    if active {
        let pts = [
            pos2(r.left() + s * 0.31, r.top() + s * 0.50),
            pos2(r.left() + s * 0.45, r.top() + s * 0.64),
            pos2(r.left() + s * 0.70, r.top() + s * 0.36),
        ];
        painter.add(Shape::line(pts.to_vec(), stroke));
    } else {
        let c = r.center() + vec2(0.0, -s * 0.02);
        painter.line_segment([c + vec2(-s * 0.13, 0.0), c + vec2(s * 0.13, 0.0)], stroke);
    }
}

/// iOS-style switch. Returns the response. `on` is flipped on click.
pub fn toggle(ui: &mut Ui, on: &mut bool, enabled: bool) -> Response {
    toggle_sized(ui, on, enabled, 1.0)
}

pub fn toggle_sized(ui: &mut Ui, on: &mut bool, enabled: bool, scale: f32) -> Response {
    let size = vec2(40.0, 22.0) * scale;
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, mut resp) = ui.allocate_exact_size(size, sense);
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    if ui.is_rect_visible(rect) {
        let t = ui.ctx().animate_bool_with_time(resp.id, *on, 0.12);
        let off_col = Color32::from_rgb(55, 65, 81);
        let mut bg = lerp_color(off_col, ACCENT, t);
        if !enabled {
            bg = bg.gamma_multiply(0.5);
        }
        let radius = rect.height() / 2.0;
        ui.painter().rect_filled(rect, radius, bg);
        let x = egui::lerp((rect.left() + radius)..=(rect.right() - radius), t);
        ui.painter().circle_filled(pos2(x, rect.center().y), radius - 3.0 * scale, Color32::WHITE);
    }
    if enabled {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    }
}

pub fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let l = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(l(a.r(), b.r()), l(a.g(), b.g()), l(a.b(), b.b()))
}

pub fn card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(RADIUS))
        .inner_margin(egui::Margin::same(16))
}

/// A titled card that fills the available width.
pub fn card<R>(ui: &mut Ui, title: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    card_frame()
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            if !title.is_empty() {
                ui.label(RichText::new(title).family(bold()).size(15.0));
                ui.add_space(4.0);
            }
            add(ui)
        })
        .inner
}

/// A denser card for the overview: less padding and vertical spacing.
pub fn compact_card<R>(ui: &mut Ui, title: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    card_frame()
        .inner_margin(egui::Margin::symmetric(14, 12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 4.0;
            if !title.is_empty() {
                ui.label(RichText::new(title).family(bold()).size(15.0));
                ui.add_space(2.0);
            }
            add(ui)
        })
        .inner
}

/// Horizontal slider with a visible track and a round knob.
pub fn slider(ui: &mut Ui, value: &mut f32, range: std::ops::RangeInclusive<f32>, width: f32) -> Response {
    let (rect, mut resp) = ui.allocate_exact_size(vec2(width, 22.0), Sense::click_and_drag());
    let (lo, hi) = (*range.start(), *range.end());
    let t = ((*value - lo) / (hi - lo)).clamp(0.0, 1.0);
    let track = Rect::from_center_size(rect.center(), vec2(rect.width() - 14.0, 4.0));
    let p = ui.painter();
    p.rect_filled(track, 2.0, TRACK);
    p.rect_filled(Rect::from_min_size(track.min, vec2((track.width() * t).max(4.0), track.height())), 2.0, ACCENT);
    let knob = pos2(track.left() + track.width() * t, rect.center().y);
    p.circle_filled(knob, 7.0, Color32::WHITE);
    p.circle_stroke(knob, 7.0, Stroke::new(1.5, ACCENT));
    if resp.clicked() || resp.dragged() {
        if let Some(pos) = ui.input(|i| i.pointer.interact_pos()) {
            let nt = ((pos.x - track.left()) / track.width()).clamp(0.0, 1.0);
            let nv = lo + nt * (hi - lo);
            if (*value - nv).abs() > 1e-4 {
                *value = nv;
                resp.mark_changed();
            }
        }
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Small rounded tag.
pub fn pill(ui: &mut Ui, text: &str, color: Color32) -> Response {
    let galley = ui.painter().layout_no_wrap(text.to_string(), FontId::new(11.5, bold()), color);
    let size = galley.size() + vec2(14.0, 6.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    ui.painter().rect_filled(rect, CornerRadius::same(255), color.gamma_multiply(0.16));
    ui.painter().galley(rect.center() - galley.size() / 2.0, galley, color);
    resp
}

/// Filled call-to-action button.
pub fn primary_button(ui: &mut Ui, text: &str, color: Color32) -> Response {
    let b = egui::Button::new(RichText::new(text).family(bold()).color(Color32::from_rgb(10, 14, 12)))
        .fill(color)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(8))
        .min_size(vec2(0.0, 34.0));
    ui.add(b).on_hover_cursor(egui::CursorIcon::PointingHand)
}

pub fn ghost_button(ui: &mut Ui, text: &str) -> Response {
    let b = egui::Button::new(RichText::new(text).color(TEXT))
        .fill(Color32::TRANSPARENT)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(8))
        .min_size(vec2(0.0, 32.0));
    ui.add(b).on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Segmented control over the five block levels. Returns the clicked level.
pub fn level_selector(ui: &mut Ui, current: BlockLevel, enabled: bool) -> Option<BlockLevel> {
    let n = BlockLevel::ALL.len() as f32;
    let h = 40.0;
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), h), Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(10), Color32::from_rgb(16, 20, 26));
    p.rect_stroke(rect, CornerRadius::same(10), Stroke::new(1.0, BORDER), StrokeKind::Inside);
    let w = rect.width() / n;
    let mut clicked = None;
    for (i, l) in BlockLevel::ALL.iter().enumerate() {
        let seg = Rect::from_min_size(pos2(rect.left() + i as f32 * w, rect.top()), vec2(w, h)).shrink(3.0);
        let id = ui.scope_id().with(("lvl", i));
        let resp = ui.interact(seg, id, if enabled { Sense::click() } else { Sense::hover() });
        let col = level_color(*l);
        let selected = *l == current;
        if selected {
            ui.painter().rect_filled(seg, CornerRadius::same(8), col.gamma_multiply(0.22));
            ui.painter().rect_stroke(seg, CornerRadius::same(8), Stroke::new(1.0, col), StrokeKind::Inside);
        } else if resp.hovered() {
            ui.painter().rect_filled(seg, CornerRadius::same(8), CARD_HI);
        }
        let txt = if selected { col } else { MUTED };
        ui.painter().text(
            seg.center(),
            Align2::CENTER_CENTER,
            level_name(*l),
            FontId::new(13.0, if selected { bold() } else { FontFamily::Proportional }),
            txt,
        );
        let resp = resp.on_hover_text(level_desc(*l));
        if resp.clicked() {
            clicked = Some(*l);
        }
    }
    clicked
}

/// Area sparkline of the last samples.
pub fn sparkline(ui: &mut Ui, size: Vec2, data: &[u32], color: Color32) {
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    if data.len() < 2 {
        return;
    }
    let p = ui.painter();
    let inner = rect.shrink2(vec2(1.0, 2.0));
    let peak = data.iter().copied().max().unwrap_or(0);
    if peak == 0 {
        let y = inner.bottom();
        p.line_segment([pos2(inner.left(), y), pos2(inner.right(), y)], Stroke::new(1.0, color.gamma_multiply(0.30)));
        return;
    }
    let max = peak as f32;
    let step = inner.width() / (data.len() - 1) as f32;
    let pts: Vec<Pos2> = data
        .iter()
        .enumerate()
        .map(|(i, v)| pos2(inner.left() + i as f32 * step, inner.bottom() - (*v as f32 / max) * inner.height()))
        .collect();
    // Fill as vertical slices (each slice is convex).
    for w in pts.windows(2) {
        let quad = vec![w[0], w[1], pos2(w[1].x, inner.bottom()), pos2(w[0].x, inner.bottom())];
        p.add(Shape::convex_polygon(quad, color.gamma_multiply(0.15), Stroke::NONE));
    }
    p.add(Shape::line(pts, Stroke::new(1.5, color)));
}

/// Horizontal proportion bar.
pub fn bar(ui: &mut Ui, frac: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 4.0), Sense::hover());
    ui.painter().rect_filled(rect, 2.0, TRACK);
    let mut f = rect;
    f.set_width((rect.width() * frac.clamp(0.0, 1.0)).max(2.0));
    ui.painter().rect_filled(f, 2.0, color);
}

/// Proportion bar vertically centred in a `height`-tall slot, so cards stay aligned.
pub fn bar_tall(ui: &mut Ui, frac: f32, color: Color32, height: f32) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
    let bar = Rect::from_center_size(rect.center(), vec2(rect.width(), 4.0));
    ui.painter().rect_filled(bar, 2.0, TRACK);
    let mut f = bar;
    f.set_width((bar.width() * frac.clamp(0.0, 1.0)).max(2.0));
    ui.painter().rect_filled(f, 2.0, color);
}

/// Small status dot.
pub fn dot(ui: &mut Ui, color: Color32) {
    let (r, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
    ui.painter().circle_filled(r.center(), 4.0, color);
}

pub fn muted(text: impl Into<String>) -> RichText {
    RichText::new(text.into()).color(MUTED)
}

pub fn fmt_count(n: u64) -> String {
    match n {
        0..=9_999 => n.to_string(),
        10_000..=999_999 => format!("{:.1}k", n as f64 / 1000.0),
        _ => format!("{:.1}M", n as f64 / 1_000_000.0),
    }
}

pub fn fmt_ago(now_ms: u64, at_ms: u64) -> String {
    let s = now_ms.saturating_sub(at_ms) / 1000;
    match s {
        0..=4 => "now".into(),
        5..=59 => format!("{s}s ago"),
        60..=3599 => format!("{} min ago", s / 60),
        _ => format!("{} h ago", s / 3600),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn luminance(c: Color32) -> f64 {
        let lin = |v: u8| {
            let v = f64::from(v) / 255.0;
            if v <= 0.03928 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * lin(c.r()) + 0.7152 * lin(c.g()) + 0.0722 * lin(c.b())
    }

    pub fn contrast(a: Color32, b: Color32) -> f64 {
        let (hi, lo) = {
            let (la, lb) = (luminance(a), luminance(b));
            if la > lb {
                (la, lb)
            } else {
                (lb, la)
            }
        };
        (hi + 0.05) / (lo + 0.05)
    }

    #[test]
    fn secondary_text_meets_aa_on_cards() {
        assert!(contrast(FAINT, CARD) >= 4.5, "FAINT on CARD is {:.2}:1", contrast(FAINT, CARD));
        assert!(contrast(MUTED, CARD) >= 4.5);
    }

    #[test]
    fn off_stays_distinct_from_faint() {
        assert_ne!(OFF, FAINT);
        assert_ne!(level_color(BlockLevel::Off), FAINT);
    }
}
