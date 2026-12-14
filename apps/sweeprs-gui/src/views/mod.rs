//! Main desktop workspace shell: CCleaner-inspired collapsible sidebar rail,
//! target/boundary header bar, status banners, progress overlay, and tab routing.

pub mod custom_clean;
pub mod health_check;
pub mod management;
pub mod tools;

use cpui::{Color, IconName, Style, Tone, Ui};
use sweeprs_core::{ExecutionMode, ExecutionOutcome, RiskTier};
use sweeprs_gui_core::design_tokens::{
    NAV_ROW_H, RAIL_W, SIDEBAR_W, SPACE_2, SPACE_3XL, SPACE_6, SPACE_10, SPACE_LG, SPACE_MD,
    SPACE_SM, SPACE_XL, SPACE_XS,
};
use sweeprs_gui_core::{GuiTab, MenuLayout, format_bytes};

use crate::state::{BannerTone, SweeprsApp};

/// Renders the entire `sweeprs` window layout frame-by-frame.
pub fn render_main_window(app: &mut SweeprsApp, ui: &mut Ui<'_>) {
    ui.row().fill().children(|ui| {
        render_sidebar(app, ui);

        ui.column().fill().children(|ui| {
            render_topbar(app, ui);

            if let Some((tone, msg)) = app.banner.clone() {
                ui.row().w_fill().px(SPACE_XL).pt(10).children(|ui| {
                    let cpui_tone = match tone {
                        BannerTone::Info => Tone::Accent,
                        BannerTone::Success => Tone::Success,
                        BannerTone::Warning => Tone::Warning,
                        BannerTone::Error => Tone::Danger,
                    };
                    let mut dismissed = false;
                    ui.row()
                        .w_fill()
                        .gap(SPACE_SM)
                        .items_center()
                        .children(|ui| {
                            ui.container(Style::column().w_fill()).children(|ui| {
                                ui.alert(&msg).tone(cpui_tone);
                            });
                            if ui
                                // Icon-only dismiss: small ghost in the banner row,
                                // accessible name + tooltip via icon_only (ADR 0008).
                                .button("Dismiss")
                                .icon(IconName::Close)
                                .ghost()
                                .small()
                                .icon_only()
                                .tooltip("Dismiss")
                                .clicked()
                            {
                                dismissed = true;
                            }
                        });
                    if dismissed {
                        app.banner = None;
                    }
                });
            }

            if let Some(busy) = app.busy_label.clone() {
                render_progress_view(app, ui, &busy);
            } else {
                ui.container(Style::column().fill().p(SPACE_XL).gap(14))
                    .children(|ui| match app.active_tab {
                        GuiTab::HealthCheck => health_check::render(app, ui),
                        GuiTab::CustomClean => custom_clean::render(app, ui),
                        GuiTab::DiskAnalyzer => tools::render_disk_analyzer(app, ui),
                        GuiTab::DuplicateFinder => tools::render_duplicate_finder(app, ui),
                        GuiTab::StartupAndApps => tools::render_startup_and_apps(app, ui),
                        GuiTab::Quarantine => management::render_quarantine(app, ui),
                        GuiTab::VirtualTargets => management::render_virtual_targets(app, ui),
                        GuiTab::Settings => management::render_settings(app, ui),
                    });
            }
        });
    });

    render_permanent_delete_dialog(app, ui);
    render_running_browsers_dialog(app, ui);
    render_target_switcher_dialog(app, ui);
}

fn render_sidebar(app: &mut SweeprsApp, ui: &mut Ui<'_>) {
    let sidebar_bg = Color::hex(0x1f2634);
    let collapsed = app.prefs.sidebar_collapsed;
    let width = if collapsed { RAIL_W } else { SIDEBAR_W };
    let q_count = app.quarantine_entries.len();

    ui.container(
        Style::column()
            .w(width)
            .h_fill()
            .bg(sidebar_bg)
            .p(SPACE_10)
            .gap(SPACE_6),
    )
    .children(|ui| {
        // Brand + hamburger toggle matching CCleaner's top rail
        ui.row()
            .w_fill()
            .items_center()
            .gap(SPACE_SM)
            .pb(6)
            .children(|ui| {
                if !collapsed {
                    if let Some(mascot) = &app.mascot {
                        ui.image(mascot).size(28.0, 28.0);
                    }
                    ui.column().w_fill().gap(1).children(|ui| {
                        ui.text("sweeprs")
                            .font_bold()
                            .text_color(Color::hex(0xf8fafc));
                        ui.text("Safe Disk Hygiene")
                            .text_sm()
                            .text_color(Color::hex(0xaeb9ca));
                    });
                }
                let (_, menu_resp) = ui
                    .row()
                    .w(32.0)
                    .h(32.0)
                    .p(SPACE_6)
                    .rounded(6)
                    .items_center()
                    .hover(|s| s.bg(Color::hex(0x2f3747)))
                    .children_with_response(|ui| {
                        ui.icon(IconName::Menu).text_color(Color::hex(0xe2e8f0));
                    });
                if menu_resp.clicked() {
                    app.prefs.sidebar_collapsed = !app.prefs.sidebar_collapsed;
                    app.save_preferences();
                }
                ui.tooltip(
                    &menu_resp,
                    if collapsed {
                        "Expand sidebar"
                    } else {
                        "Collapse sidebar"
                    },
                );
            });

        ui.scroll().fill().children(|ui| {
            ui.column().w_fill().gap(SPACE_2).children(|ui| {
                // IA grouping (ADR 0008 P1-3, visual only — GuiTab order and
                // ids are unchanged): Clean / Analyze / System, then
                // Quarantine standalone; Settings is pinned below the scroll.
                if app.prefs.menu_layout == MenuLayout::Categorized && !collapsed {
                    sidebar_section_label(ui, "Clean");
                }
                sidebar_nav_btn(
                    app,
                    ui,
                    GuiTab::HealthCheck,
                    IconName::Heart,
                    "Health Check",
                    None,
                    collapsed,
                );
                sidebar_nav_btn(
                    app,
                    ui,
                    GuiTab::CustomClean,
                    IconName::Brush,
                    "Custom Clean",
                    None,
                    collapsed,
                );

                if app.prefs.menu_layout == MenuLayout::Categorized && !collapsed {
                    sidebar_section_label(ui, "Analyze");
                }
                sidebar_nav_btn(
                    app,
                    ui,
                    GuiTab::DiskAnalyzer,
                    IconName::HardDrive,
                    "Disk Analyzer",
                    None,
                    collapsed,
                );
                sidebar_nav_btn(
                    app,
                    ui,
                    GuiTab::DuplicateFinder,
                    IconName::Copy,
                    "Duplicate Finder",
                    None,
                    collapsed,
                );

                if app.prefs.menu_layout == MenuLayout::Categorized && !collapsed {
                    sidebar_section_label(ui, "System");
                }
                // No badge on Startup: a bare entry count there is not
                // actionable (ADR 0008 badge audit). Quarantine keeps its
                // count below because it maps to a concrete action.
                sidebar_nav_btn(
                    app,
                    ui,
                    GuiTab::StartupAndApps,
                    IconName::Zap,
                    "Startup & Apps",
                    None,
                    collapsed,
                );
                sidebar_nav_btn(
                    app,
                    ui,
                    GuiTab::VirtualTargets,
                    IconName::Server,
                    "Virtual Targets",
                    None,
                    collapsed,
                );
                let q_badge = (q_count > 0).then(|| q_count.to_string());
                sidebar_nav_btn(
                    app,
                    ui,
                    GuiTab::Quarantine,
                    IconName::Undo,
                    "Quarantine",
                    q_badge.as_deref(),
                    collapsed,
                );
            });
        });

        // Settings pinned at the bottom of the rail (ADR 0008 P1-3).
        sidebar_nav_btn(
            app,
            ui,
            GuiTab::Settings,
            IconName::Settings,
            "Settings",
            None,
            collapsed,
        );

        if !collapsed && let Some(boot) = &app.bootstrap {
            let cap = &boot.tray_model.capability;
            ui.container(
                Style::column()
                    .w_fill()
                    .p(SPACE_10)
                    .gap(SPACE_XS)
                    .rounded(8)
                    .bg(Color::hex(0x171d29)),
            )
            .children(|ui| {
                let host_label = match boot.profile.target_id.as_str() {
                    "windows_native" => "Windows Desktop",
                    "linux" => "Linux Desktop",
                    "macos" => "macOS Desktop",
                    "windows_wsl" => "WSL Linux Guest",
                    "android" => "Android (Termux)",
                    other => other,
                };
                ui.text(host_label)
                    .text_sm()
                    .font_bold()
                    .text_color(Color::hex(0xe2e8f0))
                    .truncate();
                ui.text(if cap.supported {
                    format!("Tray active • {q_count} in Quarantine")
                } else {
                    format!("{q_count} in Quarantine")
                })
                .text_sm()
                .text_color(Color::hex(0xaeb9ca))
                .truncate();
            });
        }
    });
}

fn sidebar_section_label(ui: &mut Ui<'_>, text: &str) {
    ui.row().w_fill().px(SPACE_SM).pt(10).pb(4).children(|ui| {
        ui.text(text)
            .text_sm()
            .font_bold()
            .text_color(Color::hex(0xaeb9ca))
            .truncate();
    });
}

fn sidebar_nav_btn(
    app: &mut SweeprsApp,
    ui: &mut Ui<'_>,
    tab: GuiTab,
    icon: IconName,
    label: &str,
    badge: Option<&str>,
    collapsed: bool,
) {
    let selected = app.active_tab == tab;
    let (bg, hover_bg, fg, icon_fg, badge_fg) = if selected {
        (
            Color::hex(0xf8fafc),
            Color::hex(0xf8fafc),
            Color::hex(0x0f172a),
            Color::hex(0x0f766e),
            Color::hex(0x475569),
        )
    } else {
        (
            Color::hex(0x1f2634),
            Color::hex(0x2f3747),
            Color::hex(0xe2e8f0),
            Color::hex(0xaeb9ca),
            Color::hex(0xaeb9ca),
        )
    };

    let mut row = ui
        .row()
        .w_fill()
        .h(NAV_ROW_H)
        .gap(SPACE_10)
        .items_center()
        .rounded(6)
        .bg(bg)
        .hover(|s| s.bg(hover_bg));
    row = if collapsed {
        // Center the icon by padding, not justify_center: with the fixed
        // row height the icon is vertically centered by items_center, and
        // px(SPACE_SM) centers it horizontally in the 36px content box. (Live
        // testing showed centered-row hit activation failing in the rail;
        // padding-based centering keeps paint and hit rects identical.)
        row.px(SPACE_SM).py(0)
    } else {
        row.px(SPACE_10).py(7)
    };
    let (_, resp) = row.children_with_response(|ui| {
        ui.icon(icon).text_color(icon_fg);
        if !collapsed {
            ui.text(label).font_bold().text_color(fg).truncate();
            ui.spacer();
            if let Some(b) = badge {
                ui.text(b).text_sm().text_color(badge_fg);
            }
        }
    });

    if collapsed {
        ui.tooltip(&resp, label);
    }

    if resp.clicked() {
        app.active_tab = tab;
        if tab == GuiTab::StartupAndApps && app.system_snapshot.is_none() {
            app.request_inspect_system();
        }
    }
}

fn render_topbar(app: &mut SweeprsApp, ui: &mut Ui<'_>) {
    ui.container(
        Style::column()
            .w_fill()
            .px(SPACE_XL)
            .py(SPACE_MD)
            .gap(SPACE_SM)
            .bg(Color::hex(0x000000).alpha(0.02)),
    )
    .children(|ui| {
        ui.row()
            .w_fill()
            .items_center()
            .gap(SPACE_10)
            .children(|ui| {
                ui.heading(app.active_tab.title());
                ui.spacer();

                // One persistent target chip (ADR 0008): the friendly label is
                // always visible; switching happens in the target switcher
                // sheet, never in an inline bar that pushes page content down.
                if let Some(boot) = &app.bootstrap {
                    let current = boot
                        .available_targets
                        .iter()
                        .find(|t| t.id == boot.target_spec);
                    let label = current
                        .map(|t| t.label.clone())
                        .unwrap_or_else(|| boot.target_spec.clone());
                    let read_only = current.is_some_and(|t| {
                        t.capability
                            == sweeprs_platform::targets::TargetCapability::ReadOnlyGuestInspect
                    }) || boot
                        .profile
                        .attributes
                        .get("execution_capability")
                        .is_some_and(|v| v == "read_only_guest_inspect");
                    if ui.button(label).icon(IconName::Server).outline().clicked() {
                        app.target_switch_error = None;
                        ui.open_dialog("target_switcher");
                    }
                    if read_only {
                        ui.badge("Read-only").tone(Tone::Accent);
                    }
                }
            });
    });
}

/// Target switcher sheet (ADR 0008): discovered targets first, raw spec
/// syntax only in the Advanced field with inline validation.
fn render_target_switcher_dialog(app: &mut SweeprsApp, ui: &mut Ui<'_>) {
    let Some(boot) = &app.bootstrap else {
        return;
    };
    let targets = boot.available_targets.clone();
    let current_spec = boot.target_spec.clone();

    ui.dialog("target_switcher")
        .title("Switch target")
        .children(|ui| {
            ui.text(
                "Choose where sweeprs works. Guest targets are read-only: looking inside is allowed, but changing files there still needs that workspace's own tools.",
            )
            .muted();
            for target in &targets {
                let is_current = target.id == current_spec;
                ui.row().w_fill().items_center().gap(SPACE_SM).children(|ui| {
                    ui.icon(IconName::Server);
                    ui.column().w_fill().gap(1).children(|ui| {
                        ui.text(&target.label).font_bold();
                        ui.text(&target.detail).text_sm().muted().truncate();
                    });
                    let read_only = target.capability
                        == sweeprs_platform::targets::TargetCapability::ReadOnlyGuestInspect;
                    if read_only {
                        ui.badge("Read-only").tone(Tone::Accent);
                    }
                    if is_current {
                        ui.badge("Current");
                    } else if target.available {
                        // Dense sheet row action; small matches the row (ADR 0008 exception).
                        if ui.button("Work here").outline().small().clicked() {
                            let spec = target.id.clone();
                            app.target_switch_error = None;
                            ui.close_dialog("target_switcher");
                            app.request_target_switch(&spec);
                        }
                    } else {
                        ui.badge("Unavailable");
                    }
                });
            }
            ui.field("Advanced: custom target")
                .children(|ui| {
                    ui.text_input(&mut app.custom_target_input)
                        .placeholder("wsl:Ubuntu, docker:<name>, or path:<dir>")
                        .w_fill();
                    if let Some(err) = &app.target_switch_error {
                        ui.alert(err.clone()).danger();
                    }
                });
            ui.row().w_fill().gap(SPACE_SM).justify_end().children(|ui| {
                if ui.button("Cancel").outline().clicked() {
                    app.target_switch_error = None;
                    ui.close_dialog("target_switcher");
                }
                if ui.button("Switch").primary().clicked() {
                    let spec = app.custom_target_input.trim().to_string();
                    if spec.is_empty() {
                        app.target_switch_error = Some(
                            "Enter a target spec such as wsl:Ubuntu, docker:<name>, or path:<dir>."
                                .to_string(),
                        );
                    } else {
                        app.target_switch_error = None;
                        ui.close_dialog("target_switcher");
                        app.request_target_switch(&spec);
                    }
                }
            });
        });
}

/// Shared empty-state layout (ADR 0008 P1-2): centered icon, heading,
/// and one muted explanation line inside a fill container. Views with a
/// mascot image or a call-to-action button keep their bespoke variant.
pub(crate) fn empty_state(ui: &mut Ui<'_>, icon: IconName, title: &str, subtitle: &str) {
    ui.container(Style::column().fill().items_center().gap(SPACE_10))
        .children(|ui| {
            ui.spacer();
            ui.icon(icon);
            ui.heading(title);
            ui.text(subtitle).muted();
            ui.spacer();
        });
}

/// Labeled number-input row segment (ADR 0008 P1-2): a bold-free label
/// followed by a number input at the default control height, so labeled
/// numeric controls align wherever they appear (Quarantine prune days,
/// Disk Analyzer depth/min-size). Returns whether the value changed.
pub(crate) fn labeled_number_input(
    ui: &mut Ui<'_>,
    label: &str,
    value: &mut u32,
    range: std::ops::RangeInclusive<u32>,
    width: f32,
) -> bool {
    ui.text(label);
    ui.number_input(value, range).w(width).changed()
}

/// Maximum per-item outcomes rendered expanded; larger runs show this subset
/// plus a trailing "...and N more" row instead of thousands of lines.
const OUTCOME_DETAIL_LIMIT: usize = 50;

/// Collapsed-by-default per-item detail for the last `ExecutionReport`
/// (same expandable pattern as the skipped-rules lists). Renders only fields
/// that already exist on `ExecutionOutcome`; parity with the TUI Outcomes
/// panel, without a new tab/panel. `ghost` matches the host view's toggle
/// button style (Health Check uses ghost, Custom Clean uses outline).
pub(crate) fn render_execution_outcomes(
    ui: &mut Ui<'_>,
    outcomes: &[ExecutionOutcome],
    expanded: &mut bool,
    ghost: bool,
) {
    if outcomes.is_empty() {
        return;
    }
    let lbl = if *expanded {
        "Hide last run details".to_string()
    } else {
        format!("{} last-run outcome(s) - details", outcomes.len())
    };
    ui.row().w_fill().items_center().children(|ui| {
        ui.spacer();
        // Expandable-toggle pattern (see callers in health/custom views).
        let mut button = ui.button(lbl).small();
        button = if ghost {
            button.ghost()
        } else {
            button.outline()
        };
        if button.clicked() {
            *expanded = !*expanded;
        }
    });
    if *expanded {
        ui.scroll().h(120.0).w_fill().children(|ui| {
            ui.column().w_fill().gap(SPACE_2).children(|ui| {
                for outcome in outcomes.iter().take(OUTCOME_DETAIL_LIMIT) {
                    let qid = outcome
                        .quarantine_entry_id
                        .as_deref()
                        .map(|id| format!(" [{id}]"))
                        .unwrap_or_default();
                    ui.text(format!(
                        "- {} ({}) | {} | {}{} | {}",
                        outcome.candidate_id,
                        outcome.rule_id,
                        outcome.status,
                        format_bytes(outcome.bytes_reclaimed),
                        qid,
                        outcome.detail
                    ))
                    .mono()
                    .text_sm()
                    .muted();
                }
                if outcomes.len() > OUTCOME_DETAIL_LIMIT {
                    ui.text(format!(
                        "...and {} more",
                        outcomes.len() - OUTCOME_DETAIL_LIMIT
                    ))
                    .mono()
                    .text_sm()
                    .muted();
                }
            });
        });
    }
}

fn render_progress_view(app: &mut SweeprsApp, ui: &mut Ui<'_>, busy_label: &str) {
    ui.container(
        Style::column()
            .fill()
            .p(SPACE_3XL)
            .gap(SPACE_LG)
            .items_center(),
    )
    .children(|ui| {
        ui.spacer();
        ui.spinner();
        ui.title(format!(
            "{}%",
            (app.progress_fraction * 100.0).round() as u32
        ));
        ui.heading(busy_label);
        ui.text(&app.latest_event_text).muted().truncate();
        ui.container(Style::column().w(420.0)).children(|ui| {
            ui.progress(app.progress_fraction).w_fill();
        });
        if app.scan_cancel_requested {
            // Cancel-ack: the overlay stays until the worker's terminal
            // event confirms it finished (worker_events.rs is the sole
            // closer). No banner yet: only that event knows whether any
            // changes actually happened.
            ui.text("Stopping... waiting for the worker to confirm it has stopped.")
                .muted();
        } else if ui.button("Stop checking").outline().clicked() {
            app.scan_cancel_requested = true;
        }
        ui.spacer();
    });
}

fn render_permanent_delete_dialog(app: &mut SweeprsApp, ui: &mut Ui<'_>) {
    let Some(plan) = app.custom_plan.clone() else {
        return;
    };
    let expected = plan.plan_digest.clone();
    let matches_digest = app.perm_delete_digest_input.trim() == expected;
    let can_confirm = matches_digest && app.perm_delete_ack;

    ui.dialog("perm_delete")
        .title("Confirm Permanent Deletion")
        .children(|ui| {
            ui.alert(
                "These files will be erased for good. They will not be stored first, so this cannot be undone.",
            )
            .danger();
            ui.text(format!("Required plan digest: {expected}"))
                .mono()
                .text_sm();
            ui.field("Paste exact plan_digest to authorize")
                .children(|ui| {
                    ui.text_input(&mut app.perm_delete_digest_input)
                        .placeholder("sha256:...")
                        .w_fill();
                });
            ui.checkbox(
                &mut app.perm_delete_ack,
                "I understand these files will be permanently erased.",
            );
            ui.row().w_fill().gap(SPACE_SM).justify_end().children(|ui| {
                if ui.button("Cancel").outline().clicked() {
                    ui.close_dialog("perm_delete");
                }
                if ui
                    .button("Delete Permanently")
                    .danger()
                    .disabled(!can_confirm)
                    .clicked()
                {
                    ui.close_dialog("perm_delete");
                    app.perm_delete_digest_input.clear();
                    app.perm_delete_ack = false;
                    app.execute_custom_plan(ExecutionMode::PermanentDelete);
                }
            });
        });
}

fn render_running_browsers_dialog(app: &mut SweeprsApp, ui: &mut Ui<'_>) {
    if app.running_browsers.is_empty() {
        return;
    }
    let browsers = app.running_browsers.clone();
    ui.dialog("running_browsers")
        .title("Running browsers detected")
        .children(|ui| {
            ui.text(
                "Browser lock files may cause incomplete cache cleanup while these apps stay open:",
            );
            for b in &browsers {
                ui.row().gap(SPACE_SM).items_center().children(|ui| {
                    ui.icon(IconName::Globe);
                    ui.text(format!("{} ({} process)", b.display_name, b.process_count))
                        .font_bold();
                });
            }
            // Read-only pointer only: `skip_browser_prompt` is edited once, in
            // Custom Clean > Configure > Advanced (see custom_clean.rs).
            ui.text("Turn this reminder off in Custom Clean → Configure → Advanced.")
                .text_sm()
                .muted();
            ui.row()
                .w_fill()
                .gap(SPACE_SM)
                .justify_end()
                .children(|ui| {
                    if ui
                        .button("Continue — skip locked files safely")
                        .primary()
                        .clicked()
                    {
                        app.running_browsers.clear();
                        ui.close_dialog("running_browsers");
                    }
                });
        });
}

/// Shared badge styling for [`RiskTier`].
pub fn risk_badge(ui: &mut Ui<'_>, tier: RiskTier) {
    let (label, tone) = match tier {
        RiskTier::Safe => ("Safe", Tone::Success),
        RiskTier::Moderate => ("Moderate", Tone::Accent),
        RiskTier::Caution => ("Caution", Tone::Warning),
        RiskTier::Destructive => ("Destructive", Tone::Danger),
    };
    ui.badge(label).tone(tone);
}
