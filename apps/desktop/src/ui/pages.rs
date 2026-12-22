//! The pages of the main window.

use super::theme::*;
use super::worker::{lock, toast, Job, Mode, SharedRef};
use super::{limited_hero, App, Protection, View};
use eframe::egui::{self, vec2, Color32, CornerRadius, Margin, Rect, RichText, Sense, Stroke, Ui, UiBuilder};
use privacyshield_core::api::RuleView;
use privacyshield_core::domain::{BlockLevel, Category, MatchKind, StatsSnapshot, Verdict};
use privacyshield_core::{Command, Status};
use std::time::{Duration, Instant};

/// Height of one row of the Rules list (rows are virtualised at this height).
const RULE_ROW_H: f32 = 54.0;

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn live_badge(ui: &mut Ui, text: &str) {
    let t = ui.input(|i| i.time) as f32;
    let pulse = (t * 3.0).sin() * 0.5 + 0.5;
    let (rect, _) = ui.allocate_exact_size(vec2(16.0, 16.0), Sense::hover());
    let p = ui.painter();
    let c = rect.center();
    let alpha = (35.0 + 115.0 * (1.0 - pulse)) as u8;
    p.circle_stroke(
        c,
        4.6 + pulse * 2.6,
        Stroke::new(1.0, Color32::from_rgba_unmultiplied(ACCENT.r(), ACCENT.g(), ACCENT.b(), alpha)),
    );
    p.circle_filled(c, 3.3, ACCENT);
    ui.label(RichText::new(text).family(bold()).size(11.5).color(ACCENT));
}

fn ranked_categories(stats: &StatsSnapshot) -> Vec<(Category, u64)> {
    let mut cats: Vec<(Category, u64)> =
        stats.by_category.iter().filter(|(_, n)| **n > 0).map(|(c, n)| (*c, *n)).collect();
    cats.sort_by(|a, b| {
        b.0.risk_score()
            .cmp(&a.0.risk_score())
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| category_name(a.0).cmp(category_name(b.0)))
    });
    cats
}

fn worst_hosts_card(ui: &mut Ui, stats: &StatsSnapshot, limit: usize) {
    compact_card(ui, "Worst blocked destinations", |ui| {
        if stats.worst_blocked.is_empty() {
            empty_state(ui, "Nothing blocked yet.");
            return;
        }
        for h in stats.worst_blocked.iter().take(limit) {
            let cat = h.category.unwrap_or(Category::Custom);
            let col = risk_color(cat);
            egui::Sides::new().shrink_left().show(
                ui,
                |ui| {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        let r = ui.add(egui::Label::new(RichText::new(&h.host).monospace().size(12.5)).truncate());
                        let hover = match &h.detail {
                            Some(d) => format!("{d}\n{}", category_desc(cat)),
                            None => format!("{}\n{}", category_name(cat), category_desc(cat)),
                        };
                        r.on_hover_text(hover);
                        ui.label(RichText::new(category_name(cat)).size(11.0).color(col));
                    });
                },
                |ui| {
                    ui.label(RichText::new(h.count.to_string()).family(bold()).color(col));
                    pill(ui, cat.risk_label(), col).on_hover_text(format!("Risk {}/100", cat.risk_score()));
                },
            );
            bar(ui, cat.risk_score() as f32 / 100.0, col.gamma_multiply(0.75));
        }
    });
}

fn most_hosts_card(ui: &mut Ui, stats: &StatsSnapshot, limit: usize) {
    compact_card(ui, "Most blocked destinations", |ui| {
        if stats.top_blocked.is_empty() {
            empty_state(ui, "Nothing blocked yet.");
            return;
        }
        let max = stats.top_blocked.first().map(|h| h.count).unwrap_or(1).max(1);
        for h in stats.top_blocked.iter().take(limit) {
            let cat = h.category.unwrap_or(Category::Custom);
            let col = risk_color(cat);
            egui::Sides::new().height(18.0).shrink_left().show(
                ui,
                |ui| {
                    let r = ui.add(egui::Label::new(RichText::new(&h.host).monospace().size(12.5)).truncate());
                    let hover = match &h.detail {
                        Some(d) => format!("{d}\n{} blocked", h.count),
                        None => format!("{} · {} blocked", category_name(cat), h.count),
                    };
                    r.on_hover_text(hover);
                },
                |ui| {
                    ui.label(RichText::new(h.count.to_string()).family(bold()).color(DANGER));
                },
            );
            bar(ui, h.count as f32 / max as f32, col.gamma_multiply(0.8));
        }
    });
}

fn worst_categories_card(ui: &mut Ui, stats: &StatsSnapshot, limit: usize) {
    compact_card(ui, "Highest-risk categories", |ui| {
        let cats = ranked_categories(stats);
        if cats.is_empty() {
            empty_state(ui, "Nothing blocked yet.");
            return;
        }
        let max = cats.first().map(|(_, n)| *n).unwrap_or(1).max(1);
        for (c, n) in cats.into_iter().take(limit) {
            let col = risk_color(c);
            egui::Sides::new().height(18.0).shrink_left().show(
                ui,
                |ui| {
                    ui.label(RichText::new(category_name(c)).color(TEXT)).on_hover_text(format!(
                        "{}\nRisk {}/100",
                        category_desc(c),
                        c.risk_score()
                    ));
                },
                |ui| {
                    ui.label(RichText::new(format!("{} blocked", fmt_count(n))).size(12.0).color(MUTED));
                    pill(ui, c.risk_label(), col);
                },
            );
            bar(ui, n as f32 / max as f32, col.gamma_multiply(0.75));
        }
    });
}

fn live_blocks_card(ui: &mut Ui, stats: &StatsSnapshot, limit: usize) {
    let now = now_ms();
    let blocked: Vec<_> = stats.recent.iter().filter(|e| e.blocked).collect();
    card(ui, "", |ui| {
        ui.horizontal(|ui| {
            live_badge(ui, "Live blocked requests");
            ui.label(
                RichText::new(format!("· newest first · {} in the log · refresh every second", blocked.len()))
                    .size(12.0)
                    .color(MUTED),
            );
        });
        ui.add_space(4.0);
        if blocked.is_empty() {
            empty_state(ui, "Nothing blocked yet.");
            return;
        }
        for e in blocked.into_iter().take(limit) {
            let cat = e.category.unwrap_or(Category::Custom);
            let col = risk_color(cat);
            egui::Sides::new().shrink_left().show(
                ui,
                |ui| {
                    pill(ui, cat.risk_label(), col);
                    let r = ui.add(egui::Label::new(RichText::new(&e.host).monospace().size(12.5)).truncate());
                    if let Some(d) = &e.detail {
                        r.on_hover_text(d);
                    }
                    ui.label(RichText::new(category_name(cat)).size(11.5).color(col));
                },
                |ui| {
                    let fresh = now.saturating_sub(e.at_ms) < 5_000;
                    ui.label(RichText::new(fmt_ago(now, e.at_ms)).size(11.5).color(if fresh { ACCENT } else { FAINT }));
                },
            );
        }
    });
}

/// A settings row: title + description on the left, a control on the right.
fn setting_row(ui: &mut Ui, title: &str, desc: &str, control: impl FnOnce(&mut Ui)) {
    egui::Sides::new().shrink_left().show(
        ui,
        |ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.label(RichText::new(title).color(TEXT));
                if !desc.is_empty() {
                    ui.label(RichText::new(desc).size(12.5).color(MUTED));
                }
            });
        },
        control,
    );
}

fn input(ui: &mut Ui, text: &mut String, hint: &str, width: f32) -> egui::Response {
    ui.add(
        egui::TextEdit::singleline(text)
            .hint_text(RichText::new(hint).color(FAINT))
            .desired_width(width)
            .margin(Margin::symmetric(10, 7)),
    )
}

fn entered(r: &egui::Response, ui: &Ui) -> bool {
    r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
}

fn empty_state(ui: &mut Ui, text: &str) {
    ui.add_space(6.0);
    ui.label(RichText::new(text).color(FAINT).italics());
    ui.add_space(6.0);
}

impl App {
    // ------------------------------------------------------------ overview

    pub(super) fn overview(&mut self, ui: &mut Ui, v: &View) {
        self.hero(ui, v);
        ui.add_space(4.0);
        let Some(st) = v.status.as_ref() else { return };
        ui.horizontal(|ui| {
            live_badge(ui, "Live");
            ui.label(
                RichText::new("Blocked requests and telemetry update automatically every second.")
                    .size(12.0)
                    .color(MUTED),
            );
        });
        ui.add_space(2.0);

        let last_minute: u32 = self.history.iter().sum();
        ui.columns(3, |cols| {
            let blocked = st.stats.blocked;
            compact_card(&mut cols[0], "", |ui| {
                ui.label(RichText::new("Blocked requests").size(12.5).color(MUTED));
                ui.label(RichText::new(fmt_count(blocked)).family(bold()).size(26.0).color(DANGER));
                let data: Vec<u32> = self.history.iter().copied().collect();
                sparkline(ui, vec2(ui.available_width(), 26.0), &data, DANGER);
                ui.label(RichText::new(format!("{last_minute} in the last minute")).size(11.0).color(FAINT));
            });
            compact_card(&mut cols[1], "", |ui| {
                ui.label(RichText::new("DNS requests inspected").size(12.5).color(MUTED));
                ui.label(RichText::new(fmt_count(st.stats.total_queries)).family(bold()).size(26.0));
                let pct =
                    if st.stats.total_queries == 0 { 0.0 } else { blocked as f32 / st.stats.total_queries as f32 };
                bar_tall(ui, pct, DANGER, 26.0);
                ui.label(RichText::new(format!("{:.1}% blocked", pct * 100.0)).size(11.0).color(FAINT));
            });
            compact_card(&mut cols[2], "", |ui| {
                ui.label(RichText::new("Active rules").size(12.5).color(MUTED));
                ui.label(RichText::new(st.active_rule_count.to_string()).family(bold()).size(26.0).color(ACCENT));
                bar_tall(ui, st.active_rule_count as f32 / st.rule_count.max(1) as f32, ACCENT, 26.0);
                ui.label(
                    RichText::new(format!("of {} built-in · {} IP", st.rule_count, st.ip_rule_count))
                        .size(11.0)
                        .color(FAINT),
                );
            });
        });
        ui.add_space(4.0);

        compact_card(ui, "Block level", |ui| {
            ui.label(
                RichText::new("Levels are cumulative: each one includes everything below it.").size(12.5).color(MUTED),
            );
            ui.add_space(2.0);
            if let Some(l) = level_selector(ui, st.policy.level, v.can_edit()) {
                self.send(Command::SetLevel { level: l });
            }
            ui.label(RichText::new(level_desc(st.policy.level)).color(level_color(st.policy.level)).size(12.5));
        });
        ui.add_space(4.0);

        ui.columns(2, |cols| {
            worst_hosts_card(&mut cols[0], &st.stats, 4);
            worst_categories_card(&mut cols[1], &st.stats, 4);
        });
        ui.add_space(4.0);

        ui.columns(2, |cols| {
            most_hosts_card(&mut cols[0], &st.stats, 5);
            compact_card(&mut cols[1], "Latest blocks", |ui| {
                let now = now_ms();
                let recent: Vec<_> = st.stats.recent.iter().filter(|e| e.blocked).take(5).collect();
                if recent.is_empty() {
                    empty_state(ui, "Nothing blocked yet.");
                }
                for e in recent {
                    egui::Sides::new().height(22.0).shrink_left().show(
                        ui,
                        |ui| {
                            let r = ui.add(egui::Label::new(RichText::new(&e.host).monospace().size(12.5)).truncate());
                            if let Some(d) = &e.detail {
                                r.on_hover_text(d);
                            }
                        },
                        |ui| {
                            let fresh = now.saturating_sub(e.at_ms) < 5_000;
                            ui.label(RichText::new(fmt_ago(now, e.at_ms)).size(11.5).color(if fresh {
                                ACCENT
                            } else {
                                FAINT
                            }));
                            if let Some(c) = e.category {
                                pill(ui, category_name(c), risk_color(c));
                            }
                        },
                    );
                }
            });
        });
    }

    // ------------------------------------------------------------ telemetry

    pub(super) fn telemetry(&mut self, ui: &mut Ui, v: &View) {
        let Some(st) = v.status.as_ref() else { return };
        let sn = &st.stats;
        ui.horizontal(|ui| {
            live_badge(ui, "Live telemetry");
            ui.label(
                RichText::new("Auto-refreshing every second from the DNS filter · newest blocks first")
                    .size(12.5)
                    .color(MUTED),
            );
        });
        ui.add_space(4.0);

        let last_minute: u32 = self.history.iter().sum();
        let worst = ranked_categories(sn).into_iter().next();
        ui.columns(3, |cols| {
            compact_card(&mut cols[0], "", |ui| {
                ui.label(RichText::new("Blocked requests").size(12.5).color(MUTED));
                ui.label(RichText::new(fmt_count(sn.blocked)).family(bold()).size(26.0).color(DANGER));
                let data: Vec<u32> = self.history.iter().copied().collect();
                sparkline(ui, vec2(ui.available_width(), 26.0), &data, DANGER);
                ui.label(RichText::new(format!("{} in the last minute", last_minute)).size(11.0).color(FAINT));
            });
            compact_card(&mut cols[1], "", |ui| {
                ui.label(RichText::new("Worst block so far").size(12.5).color(MUTED));
                if let Some((c, n)) = worst {
                    let col = risk_color(c);
                    ui.label(RichText::new(c.risk_label()).family(bold()).size(26.0).color(col));
                    bar_tall(ui, c.risk_score() as f32 / 100.0, col, 26.0);
                    ui.label(
                        RichText::new(format!("{} · {} blocked", category_name(c), fmt_count(n)))
                            .size(11.0)
                            .color(FAINT),
                    );
                } else {
                    ui.label(RichText::new("—").family(bold()).size(26.0).color(FAINT));
                    bar_tall(ui, 0.0, FAINT, 26.0);
                    ui.label(RichText::new("no blocks yet").size(11.0).color(FAINT));
                }
            });
            compact_card(&mut cols[2], "", |ui| {
                ui.label(RichText::new("DNS requests inspected").size(12.5).color(MUTED));
                ui.label(RichText::new(fmt_count(sn.total_queries)).family(bold()).size(26.0));
                let pct = if sn.total_queries == 0 { 0.0 } else { sn.blocked as f32 / sn.total_queries as f32 };
                bar_tall(ui, pct, DANGER, 26.0);
                ui.label(RichText::new(format!("{:.1}% blocked", pct * 100.0)).size(11.0).color(FAINT));
            });
        });
        ui.add_space(4.0);

        ui.columns(2, |cols| {
            worst_hosts_card(&mut cols[0], sn, 8);
            most_hosts_card(&mut cols[1], sn, 8);
        });
        ui.add_space(4.0);
        worst_categories_card(ui, sn, 8);
        ui.add_space(4.0);
        live_blocks_card(ui, sn, 40);
    }

    /// The configuration the Network card shows. The service's file is parsed
    /// at most every few seconds, not on every frame.
    fn net_config(&mut self, mode: Mode) -> &crate::config::AppConfig {
        if mode == Mode::Service && self.system_cfg.as_ref().is_none_or(|(t, _)| t.elapsed() > Duration::from_secs(10))
        {
            let cfg = crate::config::AppConfig::load(&crate::config::Paths::system().config_file)
                .unwrap_or_else(|_| self.cfg.clone());
            self.system_cfg = Some((Instant::now(), cfg));
        }
        match &self.system_cfg {
            Some((_, c)) if mode == Mode::Service => c,
            _ => &self.cfg,
        }
    }

    fn hero(&mut self, ui: &mut Ui, v: &View) {
        let prot = v.protection;
        let col = prot.color();
        egui::Frame::new()
            .fill(lerp_color(CARD, col, 0.07))
            .stroke(Stroke::new(1.0, col.gamma_multiply(0.35)))
            .corner_radius(CornerRadius::same(RADIUS))
            .inner_margin(Margin::symmetric(18, 14))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                egui::Sides::new().shrink_left().show(
                    ui,
                    |ui| {
                        let (r, _) = ui.allocate_exact_size(vec2(42.0, 42.0), Sense::hover());
                        paint_shield(ui.painter(), r, col, matches!(prot, Protection::Active | Protection::Limited));
                        ui.add_space(6.0);
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 2.0;
                            let title = match prot {
                                Protection::Starting => "Connecting…",
                                Protection::Active => "Protection active",
                                Protection::Limited => "Partial protection",
                                Protection::Paused => "Protection paused",
                                Protection::Inactive => "Protection not active",
                            };
                            ui.label(RichText::new(title).family(bold()).size(19.0).color(TEXT));
                            let mut tip = None;
                            let mut sub = match (prot, v.status.as_deref()) {
                                (Protection::Active, Some(st)) => format!(
                                    "All DNS traffic goes through the filter · level {} · {} active rules{}",
                                    level_name(st.policy.level),
                                    st.active_rule_count,
                                    if v.tamper_protected() { " · tamper-protected" } else { "" }
                                ),
                                (Protection::Limited, Some(st)) => {
                                    let (text, reason) = limited_hero(&st.frontends);
                                    tip = reason;
                                    text
                                }
                                (Protection::Paused, _) => "Nothing is blocked until you turn it back on.".into(),
                                (Protection::Inactive, _) if v.service_installed => {
                                    "Nothing is blocked system-wide: the service is installed but not responding."
                                        .into()
                                }
                                (Protection::Inactive, _) => {
                                    "Nothing is blocked system-wide yet: the system service is not installed.".into()
                                }
                                _ => String::new(),
                            };
                            if v.unauthorised && prot != Protection::Inactive {
                                sub.push_str(" This user cannot change settings. Use “Authorise this user”.");
                            }
                            let line = ui.add(egui::Label::new(RichText::new(sub).color(MUTED).size(13.0)).wrap());
                            if let Some(t) = tip {
                                line.on_hover_text(t);
                            }
                        });
                    },
                    |ui| {
                        if let Some(b) = &v.busy {
                            ui.add(egui::Spinner::new().size(16.0).color(ACCENT));
                            ui.label(RichText::new(b).color(TEXT));
                        } else if prot == Protection::Inactive {
                            let label = if v.service_installed { "Repair service" } else { "Enable system protection" };
                            if primary_button(ui, label, ACCENT).clicked() {
                                let _ = self.jobs.send(Job::InstallService);
                            }
                        } else if v.unauthorised {
                            if primary_button(ui, "Authorise this user", WARN).clicked() {
                                let _ = self.jobs.send(Job::InstallService);
                            }
                        } else if let Some(st) = &v.status {
                            if v.mode == Mode::Service {
                                let mut on = st.policy.enabled;
                                if toggle_sized(ui, &mut on, v.can_edit(), 1.35)
                                    .on_hover_text("Turn the shield on / off")
                                    .changed()
                                {
                                    self.send(Command::SetEnabled { enabled: on });
                                }
                            }
                        }
                    },
                );
            });
    }

    // ------------------------------------------------------------ categories

    pub(super) fn categories(&mut self, ui: &mut Ui, v: &View) {
        let Some(st) = v.status.as_ref() else { return };
        let cats: Vec<Category> = Category::ALL.iter().copied().filter(|c| *c != Category::Custom).collect();
        let half = cats.len().div_ceil(2);
        ui.columns(2, |cols| {
            for (i, c) in cats.iter().enumerate() {
                let ui = &mut cols[usize::from(i >= half)];
                self.category_card(ui, st, *c, v.can_edit());
                ui.add_space(4.0);
            }
        });
    }

    fn category_card(&mut self, ui: &mut Ui, st: &Status, c: Category, editable: bool) {
        let mut on = !st.policy.disabled_categories.contains(&c);
        let n = st.stats.by_category.get(&c).copied().unwrap_or(0);
        card_frame().inner_margin(Margin::symmetric(16, 12)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            egui::Sides::new().shrink_left().show(
                ui,
                |ui| {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 3.0;
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(category_name(c)).family(bold()));
                            if n > 0 {
                                pill(ui, &format!("{n} blocked"), DANGER);
                            }
                        });
                        ui.add(egui::Label::new(RichText::new(category_desc(c)).size(12.5).color(MUTED)).wrap());
                    });
                },
                |ui| {
                    if toggle(ui, &mut on, editable).changed() {
                        self.send(Command::SetCategory { category: c, enabled: on });
                    }
                },
            );
        });
    }

    // ------------------------------------------------------------ lists

    pub(super) fn lists(&mut self, ui: &mut Ui, v: &View) {
        let Some(st) = v.status.as_ref() else { return };
        let editable = v.can_edit();
        // The worker reports a successful import. Only then is the pasted text dropped.
        if std::mem::take(&mut lock(&self.shared).import_done) {
            self.paste_input.clear();
        }

        card(ui, "Check a domain", |ui| {
            ui.label(muted("Find out whether a domain would be blocked, and why."));
            ui.horizontal(|ui| {
                let r = input(ui, &mut self.check_input, "e.g. dashscope.aliyuncs.com", 320.0);
                if (primary_button(ui, "Check", INFO).clicked() || entered(&r, ui))
                    && !self.check_input.trim().is_empty()
                {
                    let _ = self.jobs.send(Job::Check(self.check_input.trim().to_string()));
                }
            });
            let check = lock(&self.shared).check.clone();
            if let Some((host, verdict)) = check {
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    let (txt, col, detail) = match &verdict {
                        Verdict::Allowed => ("ALLOWED", ACCENT, "no active rule blocks it".to_string()),
                        Verdict::AllowedByUser { pattern } => {
                            ("ALLOWED", ACCENT, format!("it is on your allow list ({pattern})"))
                        }
                        Verdict::Blocked(r) => ("BLOCKED", DANGER, r.summary()),
                    };
                    pill(ui, txt, col);
                    ui.label(RichText::new(&host).monospace());
                    ui.label(muted(detail));
                });
                ui.horizontal(|ui| {
                    if ui.add_enabled(editable, egui::Button::new("Always block")).clicked() {
                        self.send(Command::Block { host: host.clone() });
                        let _ = self.jobs.send(Job::Check(host.clone()));
                    }
                    if ui.add_enabled(editable, egui::Button::new("Always allow")).clicked() {
                        self.send(Command::Allow { host: host.clone() });
                        let _ = self.jobs.send(Job::Check(host.clone()));
                    }
                });
            }
        });
        ui.add_space(12.0);

        ui.columns(2, |cols| {
            let jobs = self.jobs.clone();
            host_list(
                &mut cols[0],
                "Always allowed",
                "Never blocked, whatever the level. Subdomains included.",
                &st.policy.allowlist,
                &mut self.allow_input,
                editable,
                ACCENT,
                |h| {
                    let _ = jobs.send(Job::Cmd(Command::Allow { host: h }));
                },
                |h| {
                    let _ = jobs.send(Job::Cmd(Command::RemoveAllow { host: h }));
                },
            );
            let jobs = self.jobs.clone();
            host_list(
                &mut cols[1],
                "Always blocked",
                "Blocked even at level Off. Subdomains included.",
                &st.policy.blocklist,
                &mut self.block_input,
                editable,
                DANGER,
                |h| {
                    let _ = jobs.send(Job::Cmd(Command::Block { host: h }));
                },
                |h| {
                    let _ = jobs.send(Job::Cmd(Command::RemoveBlock { host: h }));
                },
            );
        });
        ui.add_space(12.0);

        card(ui, "Import a list", |ui| {
            ui.label(muted(
                "Paste a hosts file, a domain list (one per line) or AdBlock-style rules: \
                 everything goes into «Always blocked».",
            ));
            ui.add(
                egui::TextEdit::multiline(&mut self.paste_input)
                    .hint_text(
                        RichText::new("0.0.0.0 tracker.example\nanalytics.example.org\n||ads.example^").color(FAINT),
                    )
                    .desired_rows(4)
                    .desired_width(f32::INFINITY)
                    .font(egui::TextStyle::Monospace),
            );
            ui.horizontal(|ui| {
                let hosts = privacyshield_adapters::rules::parse_host_list(&self.paste_input);
                let label = format!("Import {} domains", hosts.len());
                if ui.add_enabled(editable && !hosts.is_empty(), egui::Button::new(label)).clicked() {
                    self.send(Command::ImportBlock { hosts });
                }
            });
            ui.add_space(6.0);
            let dir = if v.mode == Mode::Service {
                crate::config::Paths::system().lists_dir
            } else {
                self.paths.lists_dir.clone()
            };
            ui.label(
                RichText::new(format!(
                    "External lists: drop *.txt / *.hosts / *.toml files into {} and press Reload.",
                    dir.display()
                ))
                .size(12.5)
                .color(MUTED),
            );
            ui.horizontal(|ui| {
                if ghost_button(ui, "Open folder").clicked() {
                    match std::fs::create_dir_all(&dir) {
                        Ok(()) => open_path(&dir, &self.shared),
                        Err(e) => toast(&self.shared, format!("Could not create {}: {e}", dir.display()), true),
                    }
                }
                if ghost_button(ui, "Reload lists").clicked() {
                    self.rules_loaded = false;
                    self.rules_policy = None;
                    self.send(Command::Reload);
                }
            });
        });
    }

    // ------------------------------------------------------------ rules

    pub(super) fn rules(&mut self, ui: &mut Ui, v: &View) {
        let policy = v.status.as_ref().map(|st| &st.policy);
        if !self.rules_loaded || (policy.is_some() && self.rules_policy.as_ref() != policy) {
            self.rules_policy = policy.cloned();
            self.refresh_rules();
        }
        let mut changed = false;
        ui.horizontal_wrapped(|ui| {
            changed |= input(ui, &mut self.rule_query, "Search domain, reason or category", 300.0).changed();
            ui.add_space(8.0);
            let mut sel = |ui: &mut Ui, l: Option<BlockLevel>, name: &str, col: Color32| {
                let selected = self.rule_level == l;
                let r = egui::Button::new(RichText::new(name).color(if selected { col } else { MUTED }).size(13.0))
                    .fill(if selected { col.gamma_multiply(0.18) } else { Color32::TRANSPARENT })
                    .stroke(Stroke::new(1.0, if selected { col } else { BORDER }))
                    .corner_radius(CornerRadius::same(255));
                if ui.add(r).clicked() {
                    self.rule_level = l;
                    changed = true;
                }
            };
            sel(ui, None, "All", TEXT);
            for l in &BlockLevel::ALL[1..] {
                sel(ui, Some(*l), level_name(*l), level_color(*l));
            }
        });
        if changed {
            self.refresh_rules();
        }
        let rules = lock(&self.shared).rules.clone();
        let active = rules.iter().filter(|r| r.active).count();
        ui.label(
            RichText::new(format!("{} rules · {} active with the current settings", rules.len(), active)).color(FAINT),
        );
        ui.add_space(4.0);
        let editable = v.can_edit();
        let mut allow = None;
        card_frame().inner_margin(Margin::symmetric(6, 6)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            let width = ui.available_width();
            let (area, _) = ui.allocate_exact_size(vec2(width, rules.len() as f32 * RULE_ROW_H), Sense::hover());
            // Build only the rows that are on screen: the list can hold thousands.
            let clip = ui.clip_rect();
            let first = ((clip.top() - area.top()) / RULE_ROW_H).floor().max(0.0) as usize;
            let end = (((clip.bottom() - area.top()) / RULE_ROW_H).ceil().max(0.0) as usize).min(rules.len());
            for (i, r) in rules.iter().enumerate().take(end).skip(first) {
                let row = Rect::from_min_size(area.min + vec2(0.0, i as f32 * RULE_ROW_H), vec2(width, RULE_ROW_H));
                let fill = if i % 2 == 0 { Color32::TRANSPARENT } else { Color32::from_rgb(28, 34, 44) };
                ui.painter().rect_filled(row, CornerRadius::same(8), fill);
                let hover = ui.interact(row, ui.scope_id().with(("rule", i)), Sense::hover());
                // Labels truncate (egui shows their own tooltip then), so the full pattern,
                // reason and source are set on the labels as well as on the row.
                let mut tip = format!("{}\n{}", r.pattern, r.reason);
                if let Some(rf) = &r.reference {
                    tip.push_str(&format!("\nSource: {rf}"));
                }
                hover.on_hover_text(tip.clone());
                let content = row.shrink2(vec2(10.0, 8.0));
                let picked =
                    ui.scope_builder(UiBuilder::new().max_rect(content), |ui| rule_row(ui, r, editable, &tip)).inner;
                if picked.is_some() {
                    allow = picked;
                }
            }
        });
        if let Some(host) = allow {
            self.send(Command::Allow { host });
        }
    }

    // ------------------------------------------------------------ activity

    pub(super) fn activity(&mut self, ui: &mut Ui, v: &View) {
        let Some(st) = v.status.as_ref() else { return };
        let editable = v.can_edit();
        card(ui, "", |ui| {
            setting_row(ui, "Show blocked requests only", "", |ui| {
                toggle(ui, &mut self.only_blocked, true);
            });
            ui.separator();
            setting_row(ui, "Also log allowed requests", "Useful to see what a model contacts, but noisier.", |ui| {
                let mut on = st.policy.log_allowed;
                if toggle(ui, &mut on, editable).changed() {
                    self.send(Command::SetLogAllowed { enabled: on });
                }
            });
            ui.separator();
            setting_row(ui, "Reset statistics", "Counters, ranking and log.", |ui| {
                if self.confirm_reset {
                    ui.label(RichText::new("Sure? Counters and log are erased.").color(WARN));
                    if ui.add_enabled(editable, egui::Button::new(RichText::new("Reset").color(DANGER))).clicked() {
                        self.confirm_reset = false;
                        self.send(Command::ResetStats);
                        self.history.iter_mut().for_each(|h| *h = 0);
                    }
                    if ui.button("Cancel").clicked() {
                        self.confirm_reset = false;
                    }
                } else if ui.add_enabled(editable, egui::Button::new("Reset")).clicked() {
                    self.confirm_reset = true;
                }
            });
        });
        ui.add_space(12.0);
        let now = now_ms();
        let events: Vec<_> = st.stats.recent.iter().filter(|e| e.blocked || !self.only_blocked).collect();
        card(ui, &format!("Log ({})", events.len()), |ui| {
            if events.is_empty() {
                empty_state(ui, "No requests logged yet.");
            }
            for e in events {
                egui::Sides::new().shrink_left().show(
                    ui,
                    |ui| {
                        let (txt, col) = if e.blocked { ("BLOCKED", DANGER) } else { ("allowed", ACCENT) };
                        pill(ui, txt, col);
                        let r = ui.add(egui::Label::new(RichText::new(&e.host).monospace()).truncate());
                        if let Some(d) = &e.detail {
                            r.on_hover_text(d);
                        }
                    },
                    |ui| {
                        ui.label(RichText::new(fmt_ago(now, e.at_ms)).size(12.0).color(FAINT));
                        if let Some(c) = e.category {
                            ui.label(RichText::new(category_name(c)).size(12.0).color(MUTED));
                        }
                    },
                );
            }
        });
    }

    // ------------------------------------------------------------ settings

    pub(super) fn settings(&mut self, ui: &mut Ui, v: &View) {
        card(ui, "Mini widget", |ui| {
            let mut changed = false;
            setting_row(
                ui,
                "Show the widget in the background",
                "Appears when the window is minimised or goes behind another app: status, counter and switch stay on screen.",
                |ui| changed |= toggle(ui, &mut self.cfg.ui.mini_on_minimize, true).changed(),
            );
            ui.separator();
            setting_row(ui, "Always on top", "The widget stays above other windows.", |ui| {
                changed |= toggle(ui, &mut self.cfg.ui.always_on_top, true).changed()
            });
            ui.separator();
            setting_row(ui, "Opacity", "See-through level of the widget background.", |ui| {
                ui.horizontal(|ui| {
                    changed |= slider(ui, &mut self.cfg.ui.opacity, 0.4..=1.0, 130.0).changed();
                    ui.label(
                        RichText::new(format!("{:>3.0}%", self.cfg.ui.opacity * 100.0))
                            .monospace()
                            .size(12.5)
                            .color(MUTED),
                    );
                });
            });
            ui.separator();
            setting_row(ui, "Start minimised", "Show only the widget at startup.", |ui| {
                changed |= toggle(ui, &mut self.cfg.ui.start_minimized, true).changed()
            });
            ui.add_space(4.0);
            if ghost_button(ui, "Show the widget now").clicked() {
                self.mini_forced = Some(std::time::Instant::now());
                self.mini_hidden = false;
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Minimized(true));
            }
            if changed {
                self.mark_cfg_dirty();
            }
        });
        ui.add_space(12.0);

        card(ui, "Startup", |ui| {
            setting_row(ui, "Open PrivacyShield at login", "Start the app when you log in.", |ui| {
                let mut on = self.autostart;
                if toggle(ui, &mut on, true).changed() {
                    let r =
                        if on { crate::service::install_autostart() } else { crate::service::uninstall_autostart() };
                    match r {
                        Ok(_) => self.autostart = on,
                        Err(e) => super::worker::toast(&self.shared, e, true),
                    }
                }
            });
        });
        ui.add_space(12.0);

        card(ui, "System service", |ui| {
            let (state, col) = match (v.mode, v.service_installed) {
                (Mode::Service, _) => match v.protection {
                    Protection::Active => ("Running: protects the whole system, even with the window closed.", ACCENT),
                    Protection::Limited => ("Running, but system DNS is not routed through the filter yet.", WARN),
                    Protection::Paused => ("Running, but the shield is switched off.", WARN),
                    _ => ("Running: starting up.", MUTED),
                },
                (_, true) => ("Installed but not reachable.", WARN),
                _ => ("Not installed: without the service nothing is blocked.", DANGER),
            };
            ui.horizontal(|ui| {
                dot(ui, col);
                ui.label(RichText::new(state).color(TEXT));
            });
            ui.add_space(6.0);
            let busy = v.busy.is_some();
            ui.horizontal(|ui| {
                let label = if v.service_installed { "Reinstall / repair" } else { "Install service" };
                if ui.add_enabled(!busy, egui::Button::new(label)).clicked() {
                    let _ = self.jobs.send(Job::InstallService);
                }
                if v.service_installed {
                    if self.confirm_uninstall {
                        ui.label(RichText::new("Sure? Protection will be turned off.").color(WARN));
                        if ui.add_enabled(!busy, egui::Button::new(RichText::new("Remove").color(DANGER))).clicked() {
                            self.confirm_uninstall = false;
                            let _ = self.jobs.send(Job::UninstallService);
                        }
                        if ui.button("Cancel").clicked() {
                            self.confirm_uninstall = false;
                        }
                    } else if ui.add_enabled(!busy, egui::Button::new("Remove service")).clicked() {
                        self.confirm_uninstall = true;
                    }
                }
            });
            if let Some(b) = &v.busy {
                ui.horizontal(|ui| {
                    ui.add(egui::Spinner::new().size(14.0).color(ACCENT));
                    ui.label(muted(b));
                });
            }
        });
        ui.add_space(12.0);

        card(ui, "Tamper protection", |ui| {
            let on = v.tamper_protected();
            ui.horizontal(|ui| {
                dot(ui, if on { ACCENT } else { MUTED });
                ui.label(RichText::new(if on { "On" } else { "Off (needs the system service)" }).family(bold()));
            });
            ui.add(
                egui::Label::new(muted(
                    "Turning the shield off, lowering the level, disabling categories, allowing domains, \
                     removing blocks and resetting statistics require an administrator password. \
                     Programs running as your user, including AI agents, cannot weaken the protection, \
                     stop the service or edit its rules. Strengthening it never needs a password.",
                ))
                .wrap(),
            );
            if v.passwordless_sudo {
                ui.add_space(4.0);
                egui::Frame::new()
                    .fill(WARN.gamma_multiply(0.12))
                    .stroke(Stroke::new(1.0, WARN.gamma_multiply(0.5)))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    "Warning: your user can run sudo without a password. Any program you run, \
                                     AI agents included, could use it to disable the protection. Remove NOPASSWD \
                                     from your sudoers configuration to close this gap.",
                                )
                                .color(WARN),
                            )
                            .wrap(),
                        );
                    });
            }
        });
        ui.add_space(12.0);

        let (listen, upstreams) = {
            let net_cfg = self.net_config(v.mode);
            let ups: Vec<String> = net_cfg.dns.upstreams.iter().map(|u| u.to_string()).collect();
            (net_cfg.dns.listen.to_string(), ups.join(", "))
        };
        card(ui, "Network", |ui| {
            let st = v.status.as_ref();
            egui::Grid::new("net").num_columns(2).spacing([24.0, 8.0]).show(ui, |ui| {
                ui.label(muted("DNS filter"));
                ui.label(format!("{listen} (UDP and TCP)"));
                ui.end_row();
                ui.label(muted("Upstream resolvers"));
                ui.label(upstreams);
                ui.end_row();
                ui.label(muted("System DNS capture"));
                ui.label(if v.dns_captured() {
                    RichText::new("on: no manual setup needed").color(ACCENT)
                } else if cfg!(target_os = "linux") {
                    RichText::new("off (turned on by the system service)").color(MUTED)
                } else {
                    RichText::new("manual on this system: see below").color(WARN)
                });
                ui.end_row();
                if let Some(st) = st {
                    for e in &st.enforcers {
                        ui.label(muted(&e.name));
                        match &e.error {
                            None => ui.label(RichText::new("ok").color(ACCENT)),
                            Some(err) => ui.add(egui::Label::new(RichText::new(err).color(WARN)).wrap()),
                        };
                        ui.end_row();
                    }
                }
            });
            if !cfg!(target_os = "linux") {
                ui.add_space(6.0);
                egui::CollapsingHeader::new("How to point the system DNS at the filter").show(ui, |ui| {
                    ui.label(RichText::new(crate::service::dns_setup_instructions(&listen)).monospace().size(12.0));
                });
            }
        });
        ui.add_space(12.0);

        card(ui, "About", |ui| {
            let sys = crate::config::Paths::system();
            egui::Grid::new("info").num_columns(2).spacing([24.0, 6.0]).show(ui, |ui| {
                ui.label(muted("Version"));
                ui.label(privacyshield_core::VERSION);
                ui.end_row();
                ui.label(muted("User configuration"));
                ui.label(RichText::new(self.paths.config_file.display().to_string()).monospace().size(12.0));
                ui.end_row();
                ui.label(muted("Service configuration"));
                ui.label(RichText::new(sys.config_file.display().to_string()).monospace().size(12.0));
                ui.end_row();
            });
        });
    }
}

/// One rule of the Rules page. Returns the pattern when "Allow" is clicked.
fn rule_row(ui: &mut Ui, r: &RuleView, editable: bool, tip: &str) -> Option<String> {
    let mut allow = None;
    egui::Sides::new().shrink_left().show(
        ui,
        |ui| {
            let col = if r.active { level_color(r.level) } else { Color32::from_rgb(55, 63, 77) };
            dot(ui, col);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.add(
                    egui::Label::new(RichText::new(&r.pattern).monospace().color(if r.active { TEXT } else { MUTED }))
                        .truncate()
                        .show_tooltip_when_elided(false),
                )
                .on_hover_text(tip);
                ui.add(
                    egui::Label::new(RichText::new(&r.reason).size(12.0).color(MUTED))
                        .truncate()
                        .show_tooltip_when_elided(false),
                )
                .on_hover_text(tip);
            });
        },
        |ui| {
            if r.kind != MatchKind::Glob
                && !r.pattern.contains('*')
                && ui
                    .add_enabled(editable, egui::Button::new(RichText::new("Allow").size(12.0)).small())
                    .on_hover_text("Add to the always-allowed domains")
                    .clicked()
            {
                allow = Some(r.pattern.clone());
            }
            pill(ui, level_name(r.level), level_color(r.level));
            pill(ui, category_name(r.category), MUTED);
        },
    );
    allow
}

#[allow(clippy::too_many_arguments)]
fn host_list(
    ui: &mut Ui,
    title: &str,
    desc: &str,
    items: &std::collections::BTreeSet<String>,
    input_text: &mut String,
    editable: bool,
    color: Color32,
    add: impl Fn(String),
    remove: impl Fn(String),
) {
    card(ui, title, |ui| {
        ui.label(RichText::new(desc).size(12.5).color(MUTED));
        ui.horizontal(|ui| {
            let w = (ui.available_width() - 100.0).max(120.0);
            let r = input(ui, input_text, "domain.example", w);
            if (ui.add_enabled(editable, egui::Button::new("Add")).clicked() || entered(&r, ui))
                && editable
                && !input_text.trim().is_empty()
            {
                add(input_text.trim().to_string());
                input_text.clear();
            }
        });
        if items.is_empty() {
            empty_state(ui, "Empty list.");
        }
        for h in items {
            egui::Sides::new().shrink_left().show(
                ui,
                |ui| {
                    dot(ui, color);
                    ui.add(egui::Label::new(RichText::new(h).monospace()).truncate());
                },
                |ui| {
                    if ui
                        .add_enabled(editable, egui::Button::new(muted("Remove").size(12.0)).small().frame(false))
                        .clicked()
                    {
                        remove(h.clone());
                    }
                },
            );
        }
    });
}

/// Opens a folder in the file manager. The child is waited for on a helper
/// thread, so it is reaped and a failure is reported as a toast.
fn open_path(p: &std::path::Path, shared: &SharedRef) {
    let cmd = if cfg!(windows) {
        "explorer"
    } else if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    let (p, shared) = (p.to_path_buf(), shared.clone());
    std::thread::spawn(move || match std::process::Command::new(cmd).arg(&p).status() {
        Ok(s) if s.success() => {}
        Ok(s) => toast(&shared, format!("Could not open {}: {s}", p.display()), true),
        Err(e) => toast(&shared, format!("Could not open {}: {e}", p.display()), true),
    });
}
