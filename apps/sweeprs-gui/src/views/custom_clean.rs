//! CCleaner v7-authentic `Custom Clean` view:
//! - 3 sub-tabs (`Junk`, `Browser`, `Advisories`)
//! - Left accordion category tree with tri-state checkboxes + `Select all` / `Reset`
//! - Right `Your scan results` table with sortable/expandable rows (totals are
//!   recomputed from the existing plan when rule selection changes; there are
//!   no live sizes before the first scan)
//! - Right-side `Configure` sheet (Cookies, Include / Exclude, Age, Advanced)
//! - Sticky footer (`X selected`, `Check now`/`Check again`, `Clean up safely (stored first)`, `Erase permanently…`)

use cpui::{Align, IconName, Side, Style, TableColumn, Tone, Ui};
use sweeprs_core::{ExecutionMode, RiskTier};
use sweeprs_gui_core::{GuiTab, format_bytes};
use sweeprs_rules::{CatalogDomain, CatalogMode, CatalogRuleEntry};

use crate::state::{ConfigureTab, CustomCleanSubTab, SettingsSubTab, SweeprsApp};

pub fn render(app: &mut SweeprsApp, ui: &mut Ui<'_>) {
    ui.column().fill().gap(10).children(|ui| {
        // Header strip: 3-tab selector + Configure button
        ui.row().w_fill().items_center().gap(12).children(|ui| {
            let tabs = [
                (CustomCleanSubTab::Junk, "Junk"),
                (CustomCleanSubTab::Browser, "Browser"),
                (CustomCleanSubTab::Advisories, "Advisories"),
            ];
            ui.tabs(&mut app.custom_subtab, &tabs).line();
            ui.spacer();
            let risks = [
                (RiskTier::Safe, "Risk: Safe"),
                (RiskTier::Moderate, "Risk: Moderate"),
                (RiskTier::Caution, "Risk: Caution"),
                (RiskTier::Destructive, "Risk: Destructive"),
            ];
            ui.select(&mut app.risk_ceiling, &risks).w(145.0);
            // Single editor for `compatible_rules_only`: this header is where the
            // rule-tree filter it drives lives; do not add a second editor in Settings.
            if ui
                .checkbox(
                    &mut app.prefs.compatible_rules_only,
                    "Compatible rules only",
                )
                .changed()
            {
                app.save_preferences();
            }
            ui.checkbox(&mut app.include_hidden, "Hidden files");
            if ui
                .button("Configure")
                .icon(IconName::Settings)
                .outline()
                .clicked()
            {
                ui.open_dialog("configure_clean");
            }
        });

        // Main Split: Left Tree (360px) | Right Scan Results
        ui.row().fill().gap(14).children(|ui| {
            render_left_rule_tree(app, ui);
            render_right_results_panel(app, ui);
        });

        // Sticky footer bar matching CCleaner bottom strip
        render_footer_bar(app, ui);
    });

    render_configure_sheet(app, ui);
}

fn render_left_rule_tree(app: &mut SweeprsApp, ui: &mut Ui<'_>) {
    let Some(boot) = app.bootstrap.clone() else {
        ui.text("Loading catalog...").muted();
        return;
    };

    let subtab = app.custom_subtab;
    let compatible_only = app.prefs.compatible_rules_only;

    ui.container(Style::column().w(360.0).h_fill().gap(8))
        .children(|ui| {
            // Collect visible rules across active subtab
            let mut visible_ids = Vec::new();
            let mut groups: Vec<(String, Vec<CatalogRuleEntry>)> = Vec::new();

            for section in &boot.app_catalog.sections {
                let matching: Vec<_> = section
                    .rules
                    .iter()
                    .filter(|r| {
                        let compat = !compatible_only
                            || super::super::state::rule_matches_profile(r, &boot.profile);
                        compat && rule_in_subtab(r, section.domain, subtab)
                    })
                    .cloned()
                    .collect();

                if !matching.is_empty() {
                    for r in &matching {
                        visible_ids.push(r.id.clone());
                    }
                    groups.push((section.title.clone(), matching));
                }
            }

            // Select all / Reset strip
            let checked_visible = visible_ids
                .iter()
                .filter(|id| app.selected_rule_ids.contains(*id))
                .count();
            let mut all_checked = !visible_ids.is_empty() && checked_visible == visible_ids.len();
            let some_checked = checked_visible > 0 && !all_checked;

            ui.row().w_fill().items_center().gap(8).children(|ui| {
                if ui
                    .checkbox(&mut all_checked, "Select all")
                    .indeterminate(some_checked)
                    .changed()
                {
                    if all_checked {
                        for id in &visible_ids {
                            app.selected_rule_ids.insert(id.clone());
                        }
                    } else {
                        for id in &visible_ids {
                            app.selected_rule_ids.remove(id);
                        }
                    }
                }
                ui.spacer();
                // Ghost text action in the panel header row; small keeps
                // it aligned with the "Select all" label (ADR 0008 exception).
                if ui
                    .button("Defaults")
                    .icon(IconName::Refresh)
                    .ghost()
                    .small()
                    .tooltip("Reset selection to safe default rules")
                    .clicked()
                {
                    app.select_default_safe_rules();
                }
            });

            // Scrollable Accordion tree
            ui.scroll().fill().children(|ui| {
                ui.column().w_fill().gap(6).children(|ui| {
                    if groups.is_empty() {
                        ui.card().w_fill().children(|ui| {
                            ui.text("No rules match this tab/target filter.")
                                .muted()
                                .text_sm();
                        });
                    }
                    for (group_title, rules) in &groups {
                        let checked_in_group = rules
                            .iter()
                            .filter(|r| app.selected_rule_ids.contains(&r.id))
                            .count();
                        let mut grp_all = checked_in_group == rules.len();
                        let grp_some = checked_in_group > 0 && !grp_all;

                        ui.card().w_fill().children(|ui| {
                            ui.row().w_fill().items_center().gap(8).children(|ui| {
                                if ui
                                    .checkbox(&mut grp_all, group_title)
                                    .indeterminate(grp_some)
                                    .changed()
                                {
                                    for r in rules {
                                        if grp_all {
                                            app.selected_rule_ids.insert(r.id.clone());
                                        } else {
                                            app.selected_rule_ids.remove(&r.id);
                                        }
                                    }
                                }
                                ui.spacer();
                                ui.badge(format!("{checked_in_group}/{}", rules.len()));
                            });

                            ui.collapsible(format!("Rules ({})", rules.len()))
                                .default_open(groups.len() <= 2)
                                .children(|ui| {
                                    ui.column().w_fill().gap(4).children(|ui| {
                                        for rule in rules {
                                            let mut checked =
                                                app.selected_rule_ids.contains(&rule.id);
                                            ui.row().w_fill().items_center().gap(6).children(
                                                |ui| {
                                                    if ui
                                                        .checkbox(&mut checked, &rule.title)
                                                        .changed()
                                                    {
                                                        if checked {
                                                            app.selected_rule_ids
                                                                .insert(rule.id.clone());
                                                        } else {
                                                            app.selected_rule_ids.remove(&rule.id);
                                                        }
                                                    }
                                                    ui.spacer();
                                                    if rule.mode == CatalogMode::Advisory {
                                                        ui.badge("Advisory").tone(Tone::Warning);
                                                    } else if rule.risk_tier != RiskTier::Safe {
                                                        super::risk_badge(ui, rule.risk_tier);
                                                    }
                                                },
                                            );
                                        }
                                    });
                                });
                        });
                    }
                });
            });
        });
}

fn render_right_results_panel(app: &mut SweeprsApp, ui: &mut Ui<'_>) {
    ui.card().fill().children(|ui| {
        if app.custom_plan.is_none() {
            ui.container(Style::column().fill().items_center().gap(12))
                .children(|ui| {
                    ui.spacer();
                    ui.icon(IconName::Trash);
                    ui.heading("Clean up system clutter");
                    ui.text(
                        "Select OS or app categories on the left, then click Scan now to preview.",
                    )
                    .muted();
                    ui.text(
                        "Checked categories determine which rules run during the next dry-run scan.",
                    )
                    .text_sm()
                    .muted();
                    ui.spacer();
                });
            return;
        }

        let (summaries, total_bytes, total_items) = app.custom_clean_summaries();
        let skipped_rules = app
            .custom_plan
            .as_ref()
            .map(|p| p.skipped_rules.clone())
            .unwrap_or_default();

        ui.column().fill().gap(10).children(|ui| {
            ui.row().w_fill().items_center().children(|ui| {
                ui.heading(format!(
                    "Your scan results ({total_items} items • {})",
                    format_bytes(total_bytes)
                ));
                ui.spacer();
                if !skipped_rules.is_empty() {
                    let lbl = if app.show_custom_skipped {
                        format!("Hide {} skipped", skipped_rules.len())
                    } else {
                        format!("{} skipped by policy", skipped_rules.len())
                    };
                    // Expandable-toggle pattern: small outline aligns with
                    // the heading row (ADR 0008 exception).
                    if ui.button(lbl).outline().small().clicked() {
                        app.show_custom_skipped = !app.show_custom_skipped;
                    }
                }
            });

            if app.show_custom_skipped && !skipped_rules.is_empty() {
                ui.scroll().h(85.0).w_fill().children(|ui| {
                    ui.column().w_fill().gap(2).children(|ui| {
                        for sk in &skipped_rules {
                            ui.text(format!("• {}: {}", sk.rule_id, sk.reason))
                                .mono()
                                .text_sm()
                                .muted();
                        }
                    });
                });
            }

            if let Some(report) = &app.last_report {
                ui.alert(format!(
                    "Last run ({:?}): {} reclaimed across {} outcome(s) ({} blocked, {} failed).",
                    report.mode,
                    format_bytes(report.total_reclaimed_bytes),
                    report.outcomes.len(),
                    report.blocked_count,
                    report.failed_count
                ))
                .success();
                let outcomes = report.outcomes.clone();
                super::render_execution_outcomes(
                    ui,
                    &outcomes,
                    &mut app.show_custom_outcomes,
                    false,
                );
            }

            let cols = [
                TableColumn::new("Category").w_fill().sortable(),
                TableColumn::new("Items")
                    .w(110.0)
                    .align(Align::End)
                    .sortable(),
                TableColumn::new("Size")
                    .w(120.0)
                    .align(Align::End)
                    .sortable(),
                TableColumn::new("Details").w(90.0),
            ];

            ui.table(&cols, summaries.len())
                .sort(&mut app.custom_sort)
                .h(260.0)
                .show(|row, idx| {
                    let item = &summaries[idx];
                    let expanded = app.expanded_groups.contains(&item.group_name);
                    row.text(&item.group_name);
                    row.text(item.item_count.to_string()).mono();
                    row.text(format_bytes(item.total_bytes)).mono();
                    row.cell(|ui| {
                        let btn_label = if expanded { "Hide" } else { "Inspect" };
                        // Dense per-group table action; small matches the
                        // table row height (ADR 0008 exception).
                        if ui.button(btn_label).ghost().small().clicked() {
                            if expanded {
                                app.expanded_groups.remove(&item.group_name);
                            } else {
                                app.expanded_groups.insert(item.group_name.clone());
                            }
                        }
                    });
                });

            // Expandable file path drill-down (CCleaner double-click detail pattern)
            if !app.expanded_groups.is_empty() {
                ui.scroll().h(130.0).w_fill().children(|ui| {
                    ui.column().w_fill().gap(4).children(|ui| {
                        for grp in &summaries {
                            if !app.expanded_groups.contains(&grp.group_name) {
                                continue;
                            }
                            ui.text(format!("{} — Path Breakdown:", grp.group_name))
                                .font_bold()
                                .text_sm();
                            for cand in &grp.candidates {
                                ui.text(format!(
                                    "• {} ({}, {} file(s)) [{}]",
                                    cand.path.display(),
                                    format_bytes(cand.estimated_bytes),
                                    cand.file_count,
                                    cand.rule_id
                                ))
                                .mono()
                                .text_sm()
                                .muted();
                            }
                        }
                    });
                });
            }
        });
    });
}

fn render_footer_bar(app: &mut SweeprsApp, ui: &mut Ui<'_>) {
    let (_, total_bytes, total_items) = app.custom_clean_summaries();
    let has_reclaimable = app
        .custom_plan
        .as_ref()
        .is_some_and(|p| p.candidates.iter().any(|c| !c.advisory_only));
    // Apply executes the full stored plan, never the filtered display, so
    // execution stays disabled while the selection hides part of the plan.
    let has_hidden = app.custom_plan_has_hidden_reclaimable();
    let allow_perm = app
        .bootstrap
        .as_ref()
        .is_some_and(|b| b.effective_policy.allow_permanent_delete);

    ui.card().w_fill().children(|ui| {
        ui.row().w_fill().items_center().gap(10).children(|ui| {
            ui.text(format!("{} selected", app.selected_rule_ids.len()))
                .font_bold();
            if app.custom_plan.is_some() {
                ui.text(format!(
                    "• {} ({total_items} items) to clean",
                    format_bytes(total_bytes)
                ))
                .muted();
            }
            if has_hidden {
                ui.text("Selection changed - check again before cleaning.")
                    .muted();
            }
            ui.spacer();
            if ui
                .button(if app.custom_plan.is_some() {
                    "Check again"
                } else {
                    "Check now"
                })
                .icon(IconName::Search)
                .outline()
                .disabled(app.selected_rule_ids.is_empty())
                .clicked()
            {
                app.start_custom_clean_scan();
            }
            if ui
                .button("Clean up safely (stored first)")
                .icon(IconName::Shield)
                .primary()
                .disabled(!has_reclaimable || has_hidden)
                .clicked()
            {
                app.execute_custom_plan(ExecutionMode::Quarantine);
            }
            if ui
                .button("Erase permanently…")
                .danger()
                .disabled(!has_reclaimable || !allow_perm || has_hidden)
                .clicked()
            {
                ui.open_dialog("perm_delete");
            }
        });
    });
}

fn render_configure_sheet(app: &mut SweeprsApp, ui: &mut Ui<'_>) {
    ui.sheet("configure_clean")
        .title("Configure Custom Clean")
        .side(Side::Right)
        .children(|ui| {
            let tabs = [
                (ConfigureTab::Cookies, "Cookies"),
                (ConfigureTab::FilesToClean, "Include / Exclude"),
                (ConfigureTab::DeletingFiles, "Age"),
                (ConfigureTab::Advanced, "Advanced"),
            ];
            ui.tabs(&mut app.configure_tab, &tabs).line();

            ui.scroll().fill().children(|ui| match app.configure_tab {
                ConfigureTab::Cookies => {
                    ui.column().w_fill().gap(8).children(|ui| {
                        ui.text("Trusted sites (saved preference — recorded in your config; browser cleaning currently follows each rule's own settings):")
                            .font_bold();
                        ui.row().w_fill().gap(6).children(|ui| {
                            ui.text_input(&mut app.configure_cookie_input)
                                .placeholder("e.g. github.com")
                                .w_fill();
                            if ui.button("Add").primary().clicked() {
                                let domain = app.configure_cookie_input.trim().to_string();
                                if !domain.is_empty()
                                    && !app.prefs.trusted_cookie_sites.contains(&domain)
                                {
                                    app.prefs.trusted_cookie_sites.push(domain);
                                    app.configure_cookie_input.clear();
                                    app.save_preferences();
                                }
                            }
                        });
                        let mut remove_idx = None;
                        for (idx, site) in app.prefs.trusted_cookie_sites.iter().enumerate() {
                            ui.row().w_fill().items_center().children(|ui| {
                                ui.text(site).mono();
                                ui.spacer();
                                // Icon-only row action; small keeps the list-row height (ADR 0008 exception).
                                if ui.button("Remove").icon(IconName::Trash).ghost().small().icon_only().tooltip("Remove").clicked() {
                                    remove_idx = Some(idx);
                                }
                            });
                        }
                        if let Some(idx) = remove_idx {
                            app.prefs.trusted_cookie_sites.remove(idx);
                            app.save_preferences();
                        }
                    });
                }
                ConfigureTab::FilesToClean => {
                    ui.column().w_fill().gap(10).children(|ui| {
                        ui.text("Include and Ignore paths are managed centrally in Settings -> Include / Exclude to avoid duplicate rules.")
                            .muted();
                        ui.text(format!(
                            "Currently configured: {} include path(s), {} exclude glob(s).",
                            app.prefs.include_paths.len(),
                            app.prefs.exclude_globs.len()
                        ))
                        .text_sm();
                        if ui.button("Open Settings -> Include / Exclude").outline().clicked() {
                            ui.close_dialog("configure_clean");
                            app.active_tab = GuiTab::Settings;
                            app.settings_subtab = SettingsSubTab::IncludesExclusions;
                        }
                    });
                }
                ConfigureTab::DeletingFiles => {
                    ui.column().w_fill().gap(8).children(|ui| {
                        ui.text("Minimum age guard (hours) before cleaning temp files:")
                            .font_bold();
                        let mut hours = app.prefs.min_age_hours_temp as u32;
                        if ui.number_input(&mut hours, 0..=720).changed() {
                            app.prefs.min_age_hours_temp = u64::from(hours);
                            app.save_preferences();
                        }
                        ui.text("Saved preference — informational for now: temp rules enforce their own per-rule minimum age; this value does not override them.")
                            .text_sm()
                            .muted();
                    });
                }
                ConfigureTab::Advanced => {
                    ui.column().w_fill().gap(8).children(|ui| {
                        if ui
                            .checkbox(
                                &mut app.prefs.skip_browser_prompt,
                                "Skip running-browser close confirmation",
                            )
                            .changed()
                        {
                            app.save_preferences();
                        }
                        ui.alert("By default, cleaned items are stored first so they can be restored. Permanent erasure always requires the exact confirmation code.")
                            .tone(Tone::Accent);
                    });
                }
            });

            ui.spacer();
            ui.row().w_fill().justify_end().children(|ui| {
                if ui.button("Done").primary().clicked() {
                    ui.close_dialog("configure_clean");
                }
            });
        });
}

fn rule_in_subtab(
    rule: &CatalogRuleEntry,
    domain: CatalogDomain,
    subtab: CustomCleanSubTab,
) -> bool {
    match subtab {
        CustomCleanSubTab::Advisories => rule.mode == CatalogMode::Advisory,
        CustomCleanSubTab::Browser => {
            rule.mode != CatalogMode::Advisory && domain == CatalogDomain::Browsers
        }
        CustomCleanSubTab::Junk => {
            rule.mode != CatalogMode::Advisory && domain != CatalogDomain::Browsers
        }
    }
}
