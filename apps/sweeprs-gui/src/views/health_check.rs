//! CCleaner-inspired `Health Check` view with Sweepy mascot hero, 4-pillar summary cards,
//! reversible Quarantine execution, and advisory surfacing.

use cpui::{Align, IconName, Style, Tone, Ui};
use sweeprs_core::{ExecutionMode, TargetKind};
use sweeprs_gui_core::format_bytes;

use crate::state::SweeprsApp;

pub fn render(app: &mut SweeprsApp, ui: &mut Ui<'_>) {
    let Some(plan) = app.health_plan.clone() else {
        render_welcome_hero(app, ui);
        return;
    };
    let advisories = plan.candidates.iter().filter(|c| c.advisory_only).count();
    let reclaimable: Vec<_> = plan
        .candidates
        .iter()
        .filter(|c| !c.advisory_only)
        .collect();
    let reclaimable_files: u64 = reclaimable.iter().map(|c| c.file_count).sum();

    let mut junk_bytes = 0u64;
    let mut privacy_bytes = 0u64;
    let mut dev_bytes = 0u64;
    for cand in &reclaimable {
        match cand.target_kind {
            TargetKind::BrowserCache => {
                privacy_bytes = privacy_bytes.saturating_add(cand.estimated_bytes);
            }
            TargetKind::PackageCache | TargetKind::BuildArtifact => {
                dev_bytes = dev_bytes.saturating_add(cand.estimated_bytes);
            }
            TargetKind::MaintenanceAdvisory => {}
            _ => {
                junk_bytes = junk_bytes.saturating_add(cand.estimated_bytes);
            }
        }
    }

    ui.column().fill().gap(14).children(|ui| {
        // Hero summary bar
        ui.card().w_fill().children(|ui| {
            ui.row().w_fill().items_center().gap(16).children(|ui| {
                if let Some(mascot) = app.health_mascot() {
                    ui.image(mascot).size(64.0, 64.0);
                }
                ui.column().w_fill().gap(4).children(|ui| {
                    ui.title(format!(
                        "{} ready to reclaim safely",
                        format_bytes(plan.total_estimated_bytes)
                    ));
                    ui.text(format!(
                        "{} category group(s) • {reclaimable_files} files ready for safe Quarantine • {advisories} system note(s)",
                        reclaimable.len(),
                    ))
                    .muted()
                    .text_sm();
                });
                if ui.button("Scan again").icon(IconName::Refresh).outline().clicked() {
                    app.start_health_check_scan();
                }
                let can_clean = !reclaimable.is_empty();
                let (clean_label, clean_mode) = if app.prefs.use_quarantine {
                    ("Clean Safe Items (Quarantine)", ExecutionMode::Quarantine)
                } else {
                    ("Clean Safe Items", ExecutionMode::PermanentDelete)
                };
                if ui
                    .button(clean_label)
                    .icon(if app.prefs.use_quarantine {
                        IconName::Shield
                    } else {
                        IconName::Trash
                    })
                    .primary()
                    .disabled(!can_clean)
                    .clicked()
                {
                    app.execute_health_plan(clean_mode);
                }
            });
        });

        // 4 CCleaner Health Check dimension cards
        ui.row().w_fill().gap(12).children(|ui| {
            health_card(
                ui,
                IconName::Trash,
                "Space & Junk",
                &format_bytes(junk_bytes),
                "OS temp & recoverable cache",
                Tone::Accent,
            );
            health_card(
                ui,
                IconName::Globe,
                "Privacy & Browsers",
                &format_bytes(privacy_bytes),
                "Browser caches (logins kept safe)",
                Tone::Neutral,
            );
            health_card(
                ui,
                IconName::Package,
                "Dev & Toolchains",
                &format_bytes(dev_bytes),
                "Cargo / pip / npm / IDE caches",
                Tone::Success,
            );
            health_card(
                ui,
                IconName::Info,
                "System Advisories",
                &format!("{advisories} item(s)"),
                "Read-only guidance (WSL VHDX, etc.)",
                if advisories > 0 {
                    Tone::Warning
                } else {
                    Tone::Neutral
                },
            );
        });

        if let Some(report) = &app.last_report {
            ui.alert(format!(
                "Last Quarantine run reclaimed {} across {} outcome(s) ({} blocked, {} failed).",
                format_bytes(report.total_reclaimed_bytes),
                report.outcomes.len(),
                report.blocked_count,
                report.failed_count
            ))
            .success();
        }

        // Scrollable detail preview table
        ui.card().fill().children(|ui| {
            ui.row().w_fill().items_center().children(|ui| {
                ui.heading("Health Check Candidate Preview");
                ui.spacer();
                if !plan.skipped_rules.is_empty() {
                    let lbl = if app.show_health_skipped {
                        format!("Hide {} skipped rule(s)", plan.skipped_rules.len())
                    } else {
                        format!("{} skipped rule(s)", plan.skipped_rules.len())
                    };
                    if ui.button(lbl).ghost().small().clicked() {
                        app.show_health_skipped = !app.show_health_skipped;
                    }
                }
            });

            if app.show_health_skipped && !plan.skipped_rules.is_empty() {
                ui.scroll().h(90.0).w_fill().children(|ui| {
                    ui.column().w_fill().gap(2).children(|ui| {
                        for sk in &plan.skipped_rules {
                            ui.text(format!("• {}: {}", sk.rule_id, sk.reason))
                                .mono()
                                .text_sm()
                                .muted();
                        }
                    });
                });
            }

            let cols = [
                cpui::TableColumn::new("Rule").w(210.0),
                cpui::TableColumn::new("Path").w_fill(),
                cpui::TableColumn::new("Files").w(80.0).align(Align::End),
                cpui::TableColumn::new("Size").w(100.0).align(Align::End),
                cpui::TableColumn::new("Mode").w(110.0),
            ];

            ui.table(&cols, plan.candidates.len())
                .h(260.0)
                .show(|row, idx| {
                    let cand = &plan.candidates[idx];
                    row.text(&cand.rule_id).mono().text_sm();
                    row.text(cand.path.display().to_string()).mono().text_sm();
                    row.text(cand.file_count.to_string()).mono();
                    row.text(format_bytes(cand.estimated_bytes)).mono();
                    row.cell(|ui| {
                        if cand.advisory_only {
                            ui.badge("Advisory").tone(Tone::Warning);
                        } else {
                            super::risk_badge(ui, cand.risk_tier);
                        }
                    });
                });
        });
    });
}

fn render_welcome_hero(app: &mut SweeprsApp, ui: &mut Ui<'_>) {
    ui.container(Style::column().fill().items_center().gap(16))
        .children(|ui| {
            ui.spacer();
            if let Some(mascot) = app.health_mascot() {
                ui.image(mascot).size(156.0, 156.0);
            }
            ui.title("Run your first scan");
            ui.text(
                "Sweepy inspects temporary junk, browser caches, and toolchain clutter safely.",
            )
            .muted();
            ui.text("Don't worry — nothing is moved or deleted during Dry-Run.")
                .text_sm()
                .muted();
            ui.row().gap(10).children(|ui| {
                if ui
                    .button("Scan now")
                    .icon(IconName::Play)
                    .primary()
                    .clicked()
                {
                    app.start_health_check_scan();
                }
                if ui
                    .button("Open Custom Clean")
                    .icon(IconName::Brush)
                    .outline()
                    .clicked()
                {
                    app.active_tab = sweeprs_gui_core::GuiTab::CustomClean;
                }
            });
            ui.spacer();
        });
}

fn health_card(
    ui: &mut Ui<'_>,
    icon: IconName,
    title: &str,
    metric: &str,
    subtitle: &str,
    tone: Tone,
) {
    ui.container(Style::column().w_fill()).children(|ui| {
        ui.card().w_fill().children(|ui| {
            ui.row().w_fill().items_center().gap(8).children(|ui| {
                ui.icon(icon);
                ui.text(title).font_bold();
                ui.spacer();
                ui.badge(metric).tone(tone);
            });
            ui.text(subtitle).text_sm().muted();
        });
    });
}
