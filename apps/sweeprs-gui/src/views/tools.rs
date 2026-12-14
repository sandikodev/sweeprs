//! Tools views mirroring CCleaner v7's `Disk Analyzer`, `Duplicate Finder`,
//! and `Startup & Apps` inspector.

use std::path::PathBuf;

use cpui::{Align, FileDialog, IconName, Style, TableColumn, Tone, Ui};
use sweeprs_gui_core::design_tokens::{SPACE_2, SPACE_6, SPACE_10, SPACE_LG, SPACE_MD, SPACE_SM};
use sweeprs_gui_core::{format_bytes, toggle_xdg_autostart_entry};

use crate::state::{BannerTone, StartupSubTab, SweeprsApp};

pub fn render_disk_analyzer(app: &mut SweeprsApp, ui: &mut Ui<'_>) {
    ui.column().fill().gap(SPACE_MD).children(|ui| {
        ui.card().w_fill().children(|ui| {
            ui.row().w_fill().items_center().gap(SPACE_10).children(|ui| {
                ui.text("Folder:").font_bold();
                ui.text_input(&mut app.analyze_root)
                    .placeholder("/home/user or C:\\Users\\...")
                    .w_fill();
                if ui
                    .button("Browse...")
                    .icon(IconName::Folder)
                    .outline()
                    .clicked()
                {
                    ui.show_file_dialog("browse_analyze", FileDialog::open_folder());
                }
                if let Some([dir]) = ui.file_dialog_result("browse_analyze") {
                    app.analyze_root = dir.display().to_string();
                }
                ui.text("Depth:");
                ui.number_input(&mut app.analyze_depth, 1..=16).w(72.0);
                ui.text("Min size (MB):");
                ui.number_input(&mut app.analyze_min_mb, 0..=10_000).w(80.0);
                ui.checkbox(&mut app.analyze_hidden, "Hidden");
                if ui
                    .button("Analyze disk")
                    .icon(IconName::Search)
                    .primary()
                    .clicked()
                {
                    app.start_disk_analyze();
                }
            });
            ui.row().w_fill().items_center().gap(SPACE_SM).children(|ui| {
                ui.text("Filter substring/ext:").text_sm().muted();
                ui.text_input(&mut app.analyze_ext_filter)
                    .placeholder("e.g. .iso, .zip, target, node_modules")
                    .w(280.0);
                if !app.analyze_ext_filter.is_empty()
                    && ui.button("Clear").ghost().clicked()
                {
                    app.analyze_ext_filter.clear();
                }
            });
        });

        let Some(report) = &app.analyze_report else {
            ui.card().fill().children(|ui| {
                ui.container(Style::column().fill().items_center().gap(SPACE_10))
                    .children(|ui| {
                        ui.spacer();
                        ui.icon(IconName::HardDrive);
                        ui.heading("See what's using your disk");
                        ui.text("Shows the biggest folders and files first. Nothing is changed, and shortcuts to elsewhere are not followed.")
                            .muted();
                        ui.spacer();
                    });
            });
            return;
        };

        let filter_lower = app.analyze_ext_filter.trim().to_ascii_lowercase();
        let filtered: Vec<_> = report
            .top_entries
            .iter()
            .filter(|n| {
                filter_lower.is_empty()
                    || n.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&filter_lower)
            })
            .cloned()
            .collect();
        let total = report.total_bytes.max(1);

        ui.card().fill().children(|ui| {
            ui.row().w_fill().items_center().children(|ui| {
                ui.heading(format!(
                    "{} — {} across {} file(s)",
                    report.root.display(),
                    format_bytes(report.total_bytes),
                    report.total_files
                ));
                ui.spacer();
                ui.badge(format!("{} skipped", report.skipped_entries))
                    .tone(if report.skipped_entries > 0 {
                        Tone::Warning
                    } else {
                        Tone::Neutral
                    });
            });

            let cols = [
                TableColumn::new("Path").w_fill(),
                TableColumn::new("Type").w(76.0),
                TableColumn::new("Size").w(105.0).align(Align::End),
                TableColumn::new("Share").w(180.0),
            ];
            ui.table(&cols, filtered.len()).h(340.0).show(|row, i| {
                let node = &filtered[i];
                let ratio = (node.bytes as f64 / total as f64).clamp(0.0, 1.0);
                row.text(node.path.display().to_string()).mono().text_sm();
                row.text(if node.is_dir { "Dir" } else { "File" });
                row.text(format_bytes(node.bytes)).mono();
                row.cell(|ui| {
                    ui.row().w_fill().items_center().gap(SPACE_6).children(|ui| {
                        ui.progress(ratio).w(110.0);
                        ui.text(format!("{:.1}%", ratio * 100.0)).text_sm().mono();
                    });
                });
            });
        });
    });
}

pub fn render_duplicate_finder(app: &mut SweeprsApp, ui: &mut Ui<'_>) {
    ui.column().fill().gap(SPACE_MD).children(|ui| {
        ui.card().w_fill().children(|ui| {
            ui.row().w_fill().items_center().gap(SPACE_10).children(|ui| {
                ui.text("Folder to scan:").font_bold();
                ui.text_input(&mut app.dup_root_input)
                    .placeholder("Choose a drive or folder…")
                    .w_fill();
                if ui
                    .button("Browse...")
                    .icon(IconName::Folder)
                    .outline()
                    .clicked()
                {
                    ui.show_file_dialog("browse_dup", FileDialog::open_folder());
                }
                if let Some([dir]) = ui.file_dialog_result("browse_dup") {
                    app.dup_root_input = dir.display().to_string();
                }
                if ui
                    .button("Find duplicates")
                    .icon(IconName::Search)
                    .primary()
                    .clicked()
                {
                    app.start_duplicate_scan();
                }
            });
            ui.row().w_fill().items_center().gap(SPACE_LG).children(|ui| {
                ui.text("Match by:").text_sm().font_bold();
                ui.checkbox(&mut app.dup_match_name, "Name");
                ui.checkbox(&mut app.dup_match_size, "Size");
                ui.checkbox(&mut app.dup_match_content, "Contents (exact match)");
                ui.spacer();
                ui.text("Ignore:").text_sm().font_bold();
                ui.checkbox(&mut app.dup_ignore_zero, "Zero-byte files");
                ui.checkbox(&mut app.dup_ignore_hidden, "Hidden files");
            });
        });

        let Some(report) = app.duplicate_report.clone() else {
            ui.card().fill().children(|ui| {
                ui.container(Style::column().fill().items_center().gap(SPACE_10))
                    .children(|ui| {
                        ui.spacer();
                        ui.icon(IconName::Copy);
                        ui.heading("Find identical copies");
                        ui.text("Uses the match criteria selected above. Shortcuts to elsewhere are not followed.")
                            .muted();
                        ui.spacer();
                    });
            });
            return;
        };

        ui.card().fill().children(|ui| {
            ui.row().w_fill().items_center().gap(SPACE_10).children(|ui| {
                ui.heading(format!(
                    "{} duplicate group(s) • {} reclaimable",
                    report.groups.len(),
                    format_bytes(report.total_wasted_bytes)
                ));
                ui.spacer();
                if ui.button("Select Duplicates (Keep First)").outline().clicked() {
                    app.dup_selected_paths.clear();
                    for grp in &report.groups {
                        for file in grp.files.iter().skip(1) {
                            app.dup_selected_paths.insert(file.path.clone());
                        }
                    }
                }
                if ui.button("Clear Selection").ghost().clicked() {
                    app.dup_selected_paths.clear();
                }
                let count = app.dup_selected_paths.len();
                if ui
                    .button(format!("Store selected first ({count})"))
                    .icon(IconName::Shield)
                    .primary()
                    .disabled(count == 0)
                    .clicked()
                {
                    app.quarantine_selected_duplicates();
                }
            });

            if report.groups.is_empty() {
                ui.text("No duplicate files matched the configured criteria.")
                    .muted();
                return;
            }

            ui.scroll().fill().children(|ui| {
                ui.column().w_fill().gap(SPACE_SM).children(|ui| {
                    for (idx, grp) in report.groups.iter().enumerate() {
                        ui.card().w_fill().children(|ui| {
                            ui.row().w_fill().items_center().gap(SPACE_SM).children(|ui| {
                                ui.text(format!(
                                    "#{} {} ({} copies × {})",
                                    idx + 1,
                                    grp.key_label,
                                    grp.files.len(),
                                    format_bytes(grp.size_bytes)
                                ))
                                .font_bold();
                                ui.spacer();
                                ui.badge(format!("Save {}", format_bytes(grp.wasted_bytes())))
                                    .tone(Tone::Accent);
                            });
                            for file in &grp.files {
                                let mut checked = app.dup_selected_paths.contains(&file.path);
                                ui.row().w_fill().items_center().gap(SPACE_SM).children(|ui| {
                                    if ui
                                        .checkbox(&mut checked, file.path.display().to_string())
                                        .changed()
                                    {
                                        toggle_path(&mut app.dup_selected_paths, file.path.clone(), checked);
                                    }
                                });
                            }
                        });
                    }
                });
            });
        });
    });
}

pub fn render_startup_and_apps(app: &mut SweeprsApp, ui: &mut Ui<'_>) {
    ui.column().fill().gap(SPACE_MD).children(|ui| {
        ui.row().w_fill().items_center().gap(SPACE_10).children(|ui| {
            let tabs = [
                (StartupSubTab::StartupApps, "Startup Manager"),
                (StartupSubTab::InstalledApps, "Installed Apps & Packages"),
            ];
            ui.tabs(&mut app.startup_subtab, &tabs).line();
            ui.spacer();
            // Small aligns with the subtab text row it shares (ADR 0008 exception).
            if ui
                .button("Refresh")
                .icon(IconName::Refresh)
                .outline()
                .small()
                .clicked()
            {
                app.request_inspect_system();
            }
        });

        let Some(snapshot) = app.system_snapshot.clone() else {
            ui.card().fill().children(|ui| {
                ui.container(Style::column().fill().items_center().gap(SPACE_10))
                    .children(|ui| {
                        ui.spacer();
                        ui.icon(IconName::Zap);
                        ui.heading("See what starts automatically");
                        ui.text(
                            "Lists programs that open when you sign in, and apps installed on this device. Looking changes nothing.",
                        )
                        .muted();
                        if ui.button("Look now").primary().clicked() {
                            app.request_inspect_system();
                        }
                        ui.spacer();
                    });
            });
            return;
        };

        for note in &snapshot.notes {
            ui.alert(note).tone(Tone::Accent);
        }

        match app.startup_subtab {
            StartupSubTab::StartupApps => {
                ui.card().fill().children(|ui| {
                    ui.heading(format!(
                        "Startup Entries ({})",
                        snapshot.startup_entries.len()
                    ));
                    if snapshot.startup_entries.is_empty() {
                        ui.text("No user startup entries discovered.").muted();
                        return;
                    }
                    ui.scroll().fill().children(|ui| {
                        ui.column().w_fill().gap(SPACE_6).children(|ui| {
                            for entry in &snapshot.startup_entries {
                                let mut enabled = entry.enabled;
                                ui.card().w_fill().children(|ui| {
                                    ui.row().w_fill().items_center().gap(SPACE_10).children(|ui| {
                                        ui.column().w_fill().gap(SPACE_2).children(|ui| {
                                            ui.text(&entry.name).font_bold();
                                            ui.text(format!(
                                                "{} • {}",
                                                entry.publisher, entry.command
                                            ))
                                            .mono()
                                            .text_sm()
                                            .muted()
                                            .truncate();
                                        });
                                        if entry.toggleable {
                                            if ui.switch(&mut enabled, "Enabled").changed()
                                                && let Some(src) = &entry.source_path
                                            {
                                                match toggle_xdg_autostart_entry(src, enabled) {
                                                    Ok(_) => {
                                                        app.banner = Some((
                                                            BannerTone::Success,
                                                            format!(
                                                                "Updated '{}' autostart -> {}",
                                                                entry.name, enabled
                                                            ),
                                                        ));
                                                        app.request_inspect_system();
                                                    }
                                                    Err(err) => {
                                                        app.banner = Some((
                                                            BannerTone::Error,
                                                            err.to_string(),
                                                        ));
                                                    }
                                                }
                                            }
                                        } else {
                                            ui.badge(if entry.enabled {
                                                "Active (Read-only)"
                                            } else {
                                                "Disabled"
                                            })
                                            .tone(Tone::Neutral);
                                        }
                                    });
                                });
                            }
                        });
                    });
                });
            }
            StartupSubTab::InstalledApps => {
                ui.card().fill().children(|ui| {
                    ui.heading(format!(
                        "Installed Packages / Apps ({})",
                        snapshot.installed_apps.len()
                    ));
                    // Hide the Version column entirely when the inspector
                    // reported no versions at all (ADR 0008 table rules):
                    // an all-empty column is noise, not information.
                    let show_version = snapshot.installed_apps.iter().any(|item| {
                        let v = item.version.trim();
                        !v.is_empty() && v != "-"
                    });
                    let mut cols = vec![TableColumn::new("Package / App").w_fill()];
                    if show_version {
                        cols.push(TableColumn::new("Version").w(180.0));
                    }
                    cols.push(TableColumn::new("Source").w(140.0));
                    ui.table(&cols, snapshot.installed_apps.len())
                        .h(360.0)
                        .show(|row, i| {
                            let item = &snapshot.installed_apps[i];
                            row.text(&item.name);
                            if show_version {
                                row.text(&item.version).mono().text_sm();
                            }
                            // Constant-per-source values are plain muted text;
                            // a badge is reserved for varying status (ADR 0008).
                            row.text(&item.source).text_sm().muted();
                        });
                });
            }
        }
    });
}

fn toggle_path(set: &mut std::collections::HashSet<PathBuf>, path: PathBuf, insert: bool) {
    if insert {
        set.insert(path);
    } else {
        set.remove(&path);
    }
}
