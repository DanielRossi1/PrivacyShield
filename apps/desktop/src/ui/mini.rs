//! The mini widget: a small always-on-top window shown while the main
//! window is minimised or behind another app. Drag it anywhere; double-click
//! to reopen the app.

use super::theme::*;
use super::{App, Protection, View};
use eframe::egui::{self, pos2, vec2, Color32, CornerRadius, RichText, Sense, Stroke, ViewportCommand, ViewportId};
use privacyshield_core::Command;

const SIZE: egui::Vec2 = egui::Vec2::new(300.0, 112.0);

impl App {
    pub(super) fn mini(&mut self, ctx: &egui::Context, v: &View) {
        let id = ViewportId::from_hash_of("privacyshield-mini");
        let pos = self.cfg.ui.mini_pos.map(|p| pos2(p[0], p[1])).unwrap_or_else(|| {
            let mon = ctx.input(|i| i.viewport().monitor_size).unwrap_or(vec2(1920.0, 1080.0));
            pos2(mon.x - SIZE.x - 28.0, 56.0)
        });
        let level = if self.cfg.ui.always_on_top { egui::WindowLevel::AlwaysOnTop } else { egui::WindowLevel::Normal };
        let builder = egui::ViewportBuilder::default()
            .with_title("PrivacyShield widget")
            .with_app_id("privacyshield")
            .with_inner_size(SIZE)
            .with_resizable(false)
            .with_decorations(false)
            .with_transparent(true)
            .with_taskbar(false)
            .with_window_type(egui::X11WindowType::Utility)
            .with_active(false)
            .with_window_level(level)
            .with_position(pos);

        let mut restore = false;
        let mut hide = false;
        let mut new_pos = None;
        #[cfg(target_os = "linux")]
        let mut interacted = false;
        ctx.show_viewport_immediate(id, builder, |ui, _class| {
            let ctx = ui.ctx().clone();
            #[cfg(target_os = "linux")]
            if ctx.input(|i| i.pointer.any_pressed()) {
                interacted = true;
            }
            if ctx.input(|i| i.viewport().close_requested()) {
                hide = true;
            }
            let alpha = (self.cfg.ui.opacity.clamp(0.4, 1.0) * 255.0) as u8;
            let col = v.protection.color();
            let fill = lerp_color(BG, CARD, 0.65);
            let fill = Color32::from_rgba_unmultiplied(fill.r(), fill.g(), fill.b(), alpha);
            egui::CentralPanel::no_frame().frame(egui::Frame::new()).show(ui, |ui| {
                let rect = ui.max_rect();
                let p = ui.painter();
                p.rect_filled(rect, CornerRadius::same(14), fill);
                p.rect_stroke(
                    rect.shrink(0.5),
                    CornerRadius::same(14),
                    Stroke::new(1.0, col.gamma_multiply(0.55)),
                    egui::StrokeKind::Inside,
                );
                let inner = egui::Rect::from_min_max(rect.min + vec2(14.0, 10.0), rect.max - vec2(12.0, 10.0));
                ui.scope_builder(egui::UiBuilder::new().max_rect(inner), |ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;

                    // Background: drag to move, double-click to open, right-click menu.
                    let bg = ui.interact(rect, ui.scope_id().with("bg"), Sense::click_and_drag());
                    if bg.drag_started() {
                        ctx.send_viewport_cmd(ViewportCommand::StartDrag);
                    }
                    if bg.double_clicked() {
                        restore = true;
                    }
                    bg.context_menu(|ui| {
                        if ui.button("Open PrivacyShield").clicked() {
                            restore = true;
                        }
                        if ui.button("Hide widget").clicked() {
                            hide = true;
                        }
                        ui.separator();
                        if ui.button("Quit").clicked() {
                            ctx.send_viewport_cmd_to(ViewportId::ROOT, ViewportCommand::Close);
                        }
                    });

                    let width = ui.available_width();

                    // Row 1: identity + state + open button.
                    ui.allocate_ui_with_layout(
                        vec2(width, 22.0),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            let (r, _) = ui.allocate_exact_size(vec2(17.0, 17.0), Sense::hover());
                            paint_shield(
                                ui.painter(),
                                r,
                                col,
                                matches!(v.protection, Protection::Active | Protection::Limited),
                            );
                            ui.add_space(2.0);
                            ui.label(RichText::new(v.protection.label()).family(bold()).size(13.5).color(col));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if open_button(ui).on_hover_text("Open PrivacyShield").clicked() {
                                    restore = true;
                                }
                            });
                        },
                    );

                    // Row 2: counter + sparkline + switch.
                    let st = v.status.as_ref();
                    ui.allocate_ui_with_layout(
                        vec2(width, 34.0),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            let blocked = st.map(|s| s.stats.blocked).unwrap_or(0);
                            ui.label(RichText::new(fmt_count(blocked)).family(bold()).size(26.0).color(TEXT));
                            ui.add_space(1.0);
                            ui.label(RichText::new("blocked").size(12.0).color(MUTED));
                            ui.add_space(4.0);
                            let data: Vec<u32> = self.history.iter().copied().collect();
                            sparkline(ui, vec2(58.0, 18.0), &data, DANGER);
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if let Some(st) = st {
                                    if v.protection != Protection::Inactive {
                                        let mut on = st.policy.enabled;
                                        if toggle_sized(ui, &mut on, v.can_edit(), 0.9)
                                            .on_hover_text("Turn the shield on / off")
                                            .changed()
                                        {
                                            self.send(Command::SetEnabled { enabled: on });
                                        }
                                    }
                                }
                            });
                        },
                    );

                    // Row 3: level (click to cycle) + last blocked host.
                    ui.allocate_ui_with_layout(
                        vec2(width, 22.0),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            if let Some(st) = st {
                                let l = st.policy.level;
                                let r = pill(ui, level_name(l), level_color(l))
                                    .on_hover_text(format!("{}\nClick to change level", level_desc(l)));
                                if r.clicked() && v.can_edit() {
                                    self.send(Command::SetLevel { level: l.next() });
                                }
                                ui.add_space(2.0);
                                let last = st.stats.recent.iter().find(|e| e.blocked).map(|e| e.host.as_str());
                                let text = last.unwrap_or("nothing blocked yet");
                                ui.add(egui::Label::new(RichText::new(text).size(11.5).color(FAINT)).truncate());
                            } else if v.protection == Protection::Inactive {
                                ui.label(RichText::new("Service not installed").size(11.5).color(FAINT));
                            }
                        },
                    );
                });
            });

            // Remember where the user left it.
            if !ctx.input(|i| i.pointer.any_down()) {
                if let Some(r) = ctx.input(|i| i.viewport().outer_rect) {
                    new_pos = Some(r.min);
                }
            }
        });

        // On X11/XWayland the GL surface is opaque: clip the window itself to
        // a rounded rectangle so the square corners do not show.
        #[cfg(target_os = "linux")]
        {
            let interval = if self.x11_mini.is_some() {
                std::time::Duration::from_secs(1)
            } else {
                std::time::Duration::from_millis(400)
            };
            if self.x11_shape_checked.is_none_or(|t| t.elapsed() >= interval) {
                self.x11_shape_checked = Some(std::time::Instant::now());
                let stale = self.x11_mini.is_none_or(|w| !super::x11::alive(w));
                if stale {
                    self.x11_mini = None;
                    match super::x11::shape_widget_window() {
                        Ok(w) => {
                            log::debug!("widget shaped {w}");
                            self.x11_mini = Some(w);
                            self.x11_shape_warned = false;
                        }
                        Err(e) => {
                            if !self.x11_shape_warned {
                                log::warn!("widget shape not applied yet: {e}");
                                self.x11_shape_warned = true;
                            }
                        }
                    }
                }
            }
        }
        // A click on the widget is an explicit user choice: keep focus there.
        #[cfg(target_os = "linux")]
        if interacted {
            self.x11_prev_active = None;
            self.x11_widget_focus_owned = true;
            self.x11_widget_interact = Some(std::time::Instant::now());
        }
        if let Some(p) = new_pos {
            let cur = self.cfg.ui.mini_pos;
            if cur.is_none_or(|c| (c[0] - p.x).abs() > 1.0 || (c[1] - p.y).abs() > 1.0) {
                self.cfg.ui.mini_pos = Some([p.x, p.y]);
                self.mark_cfg_dirty();
            }
        }
        if restore {
            self.mini_forced = None;
            self.restore_main(ctx);
        }
        if hide {
            self.mini_hidden = true;
            ctx.request_repaint();
        }
    }
}

/// Small "open in window" button, painted (no font glyph needed).
fn open_button(ui: &mut egui::Ui) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(26.0, 22.0), Sense::click());
    let p = ui.painter();
    if resp.hovered() {
        p.rect_filled(rect, CornerRadius::same(6), CARD_HI);
    }
    let c = if resp.hovered() { TEXT } else { MUTED };
    let s = Stroke::new(1.4, c);
    let r = egui::Rect::from_center_size(rect.center(), vec2(11.0, 11.0));
    p.rect_stroke(r, CornerRadius::same(2), s, egui::StrokeKind::Inside);
    p.line_segment([r.left_top() + vec2(0.0, 3.0), r.right_top() + vec2(0.0, 3.0)], s);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}
