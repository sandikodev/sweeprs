//! Management views: `Quarantine`, `Virtual Targets`, and CCleaner v7's 7-tab `Settings`.

use std::path::PathBuf;

use cpui::{IconName, Style, Tone, Ui};
use sweeprs_gui_core::{GuiTab, MenuLayout, ThemeMode, format_bytes};

use crate::state::{BannerTone, SettingsSubTab, SweeprsApp};
use crate::worker::WorkerCommand;

pub fn render_quarantine(app: &mut SweeprsApp, ui: &mut Ui<'_>) {
    let entries = app.quarantine_entries.clone();
    let total_bytes: u64 = entries.iter().map(|e| e.bytes).fold(0, u64::saturating_add);

    ui.column().fill().gap(12).children(|ui| {
        ui.card().w_fill().children(|ui| {
            ui.row().w_fill().items_center().gap(10).children(|ui| {
                if let Some(mascot) = app.mascot_shield.as_ref().or(app.mascot.as_ref()) {
                    ui.image(mascot).size(44.0, 44.0);
                }
                ui.column().w_fill().gap(2).children(|ui| {
                    ui.heading(format!(
                        "Stored items ({} • {})",
                        entries.len(),
                        format_bytes(total_bytes)
                    ));
                    ui.text("Everything cleaned up is stored safely first, so you can restore it any time.")
                        .text_sm()
                        .muted();
                });
                ui.checkbox(&mut app.quarantine_overwrite, "Overwrite on restore");
                ui.text("Remove after (days):");
                // Compound row (ADR 0008): input and button keep cpui's
                // default control height (Theme 32.0) — do not add
                // `.small()` here or the row heights diverge.
                ui.number_input(&mut app.quarantine_prune_days, 1..=365)
                    .w(70.0);
                if ui
                    .button("Remove old stored items")
                    .icon(IconName::Trash)
                    .outline()
                    .clicked()
                {
                    app.request_prune_quarantine();
                }
            });
        });

        if entries.is_empty() {
            ui.card().fill().children(|ui| {
                ui.container(Style::column().fill().items_center().gap(10))
                    .children(|ui| {
                        ui.spacer();
                        if let Some(mascot) = app.mascot_sleep.as_ref().or(app.mascot.as_ref()) {
                            ui.image(mascot).size(96.0, 96.0);
                        } else {
                            ui.icon(IconName::Undo);
                        }
                        ui.heading("Nothing stored right now");
                        ui.text("Items cleaned up safely will appear here, ready to restore.")
                            .muted();
                        ui.spacer();
                    });
            });
            return;
        }

        ui.scroll().fill().children(|ui| {
            ui.column().w_fill().gap(8).children(|ui| {
                for entry in &entries {
                    ui.card().w_fill().children(|ui| {
                        ui.row().w_fill().items_center().gap(10).children(|ui| {
                            ui.column().w_fill().gap(2).children(|ui| {
                                ui.row().gap(8).items_center().children(|ui| {
                                    ui.text(&entry.entry_id).mono().font_bold();
                                    ui.badge(&entry.rule_id).tone(Tone::Accent);
                                    ui.badge(format_bytes(entry.bytes)).tone(Tone::Neutral);
                                });
                                ui.text(format!("Original: {}", entry.original_path.display()))
                                    .mono()
                                    .text_sm()
                                    .muted()
                                    .truncate();
                            });
                            // Dense per-item row: Restore/Purge share the small
                            // height with each other (ADR 0008 exception).
                            if ui
                                .button("Restore")
                                .icon(IconName::Undo)
                                .primary()
                                .small()
                                .clicked()
                            {
                                app.request_restore_quarantine(&entry.entry_id);
                            }
                            if ui
                                .button("Purge")
                                .icon(IconName::Trash)
                                .danger()
                                .small()
                                .clicked()
                            {
                                app.request_purge_quarantine(&entry.entry_id);
                            }
                        });
                    });
                }
            });
        });
    });
}

pub fn render_virtual_targets(app: &mut SweeprsApp, ui: &mut Ui<'_>) {
    let Some(boot) = app.bootstrap.clone() else {
        ui.text("Detecting environment...").muted();
        return;
    };

    ui.column().fill().gap(12).children(|ui| {
        ui.card().w_fill().children(|ui| {
            ui.row().w_fill().items_center().gap(10).children(|ui| {
                ui.column().w_fill().gap(4).children(|ui| {
                    ui.heading(format!("Now working in: {}", boot.target_spec));
                    ui.text(match boot.profile.boundary.as_str() {
                        "isolated_guest" => {
                            "Inside a guest workspace — host files stay untouched unless you allow the bridge below."
                        }
                        "container" => {
                            "Inside a container workspace — host files stay untouched."
                        }
                        "scoped_sandbox" => {
                            "Inside a confined folder — sweeprs only works there."
                        }
                        _ => "sweeprs is working directly on this device.",
                    })
                    .muted();
                    ui.text(format!(
                        "target_id={} • abi={} • privilege={} • boundary={} • arch={}",
                        boot.profile.target_id,
                        boot.profile.abi,
                        boot.profile.privilege,
                        boot.profile.boundary,
                        boot.profile.arch
                    ))
                    .mono()
                    .text_sm()
                    .muted();
                    ui.text(format!(
                        "home={} | temp={} | cache={}",
                        boot.profile.home_dir.display(),
                        boot.profile.temp_dir.display(),
                        boot.profile.cache_dir.display()
                    ))
                    .mono()
                    .text_sm()
                    .muted();
                });
                if ui
                    .switch(
                        &mut app.allow_host_bridge,
                        "Allow isolated guest workspaces to access the Windows drive (WSL /mnt)",
                    )
                    .changed()
                    && let Some(worker) = &app.worker
                {
                    worker.send(WorkerCommand::ToggleAllowHostBridge(app.allow_host_bridge));
                }
                if ui
                    .button("Refresh")
                    .icon(IconName::Refresh)
                    .outline()
                    .clicked()
                    && let Some(worker) = &app.worker
                {
                    worker.send(WorkerCommand::Bootstrap);
                }
            });
        });

        if let Some(guidance) = boot.profile.attributes.get("advisory_guidance") {
            ui.alert(guidance).tone(Tone::Warning);
        }

        ui.card().fill().children(|ui| {
            ui.heading("Places sweeprs can work in");
            ui.scroll().fill().children(|ui| {
                ui.column().w_fill().gap(8).children(|ui| {
                    for target in &boot.available_targets {
                        let is_active = target.id == boot.target_spec;
                        ui.card().w_fill().children(|ui| {
                            ui.row().w_fill().items_center().gap(10).children(|ui| {
                                ui.icon(if target.id == "host" {
                                    IconName::Monitor
                                } else {
                                    IconName::Server
                                });
                                ui.column().w_fill().gap(2).children(|ui| {
                                    ui.row().gap(8).items_center().children(|ui| {
                                        ui.text(&target.label).font_bold();
                                        ui.badge(&target.runtime_family).tone(Tone::Neutral);
                                        let (cap_label, cap_tone) = match target.capability {
                                            sweeprs_platform::TargetCapability::FullInspectAndClean => {
                                                ("Can clean here", Tone::Accent)
                                            }
                                            sweeprs_platform::TargetCapability::ReadOnlyGuestInspect => {
                                                ("Can look inside (read-only)", Tone::Success)
                                            }
                                            sweeprs_platform::TargetCapability::ProfileAndAdvisoryOnly => {
                                                ("Notes only", Tone::Warning)
                                            }
                                        };
                                        ui.badge(cap_label).tone(cap_tone);
                                        if is_active {
                                            ui.badge("Active").tone(Tone::Success);
                                        } else if !target.available {
                                            ui.badge("Unavailable").tone(Tone::Warning);
                                        }
                                    });
                                    let detail_text =
                                        match target.capability {
                                            sweeprs_platform::TargetCapability::ReadOnlyGuestInspect => {
                                                format!(
                                                    "{} Looking inside is allowed; changing files there still needs that workspace's own tools.",
                                                    target.detail
                                                )
                                            }
                                            sweeprs_platform::TargetCapability::ProfileAndAdvisoryOnly => {
                                                format!(
                                                    "{} Only a profile preview is available here — nothing will be changed there.",
                                                    target.detail
                                                )
                                            }
                                            sweeprs_platform::TargetCapability::FullInspectAndClean => {
                                                target.detail.clone()
                                            }
                                        };
                                    ui.text(&detail_text).text_sm().muted();
                                });
                                // Card action in a dense target list; small
                                // matches the card row (ADR 0008 exception).
                                if ui
                                    .button(if is_active { "Current" } else { "Work here" })
                                    .primary()
                                    .small()
                                    .disabled(is_active || !target.available)
                                    .clicked()
                                {
                                    app.request_target_switch(&target.id);
                                }
                            });
                        });
                    }
                });
            });
        });
    });
}

pub fn render_settings(app: &mut SweeprsApp, ui: &mut Ui<'_>) {
    ui.column().fill().gap(12).children(|ui| {
        let tabs = [
            (SettingsSubTab::General, "General"),
            (SettingsSubTab::Menu, "Menu"),
            (SettingsSubTab::Scheduling, "Scheduling"),
            (SettingsSubTab::IncludesExclusions, "Include / Exclude"),
            (SettingsSubTab::Privacy, "Privacy"),
            (SettingsSubTab::Policy, "Safety Policy"),
            (SettingsSubTab::About, "About"),
        ];
        ui.tabs(&mut app.settings_subtab, &tabs).line();

        ui.scroll().fill().children(|ui| match app.settings_subtab {
            SettingsSubTab::General => {
                ui.column().w_fill().gap(12).children(|ui| {
                    ui.card().w_fill().children(|ui| {
                        ui.heading("Theme & Appearance");
                        ui.text("Matches OS dark/light mode automatically or overrides it globally.")
                            .text_sm()
                            .muted();
                        ui.row().gap(16).children(|ui| {
                            for (mode, label) in [
                                (ThemeMode::Auto, "Auto (System)"),
                                (ThemeMode::Light, "Light"),
                                (ThemeMode::Dark, "Dark"),
                            ] {
                                if ui.radio(&mut app.prefs.theme_mode, mode, label).changed() {
                                    app.theme_dirty = true;
                                    app.save_preferences();
                                }
                            }
                        });
                    });

                    ui.card().w_fill().children(|ui| {
                        ui.heading("Cleanup & System Preferences");
                        if ui
                            .checkbox(
                                &mut app.prefs.use_quarantine,
                                "Health Check cleanup: stage items in Quarantine first (optional undo buffer; uncheck to clean up permanently from Health Check)",
                            )
                            .changed()
                        {
                            app.save_preferences();
                        }
                        ui.text(format!(
                            "Preferences saved to: {}",
                            app.prefs_path.display()
                        ))
                        .mono()
                        .text_sm()
                        .muted();
                    });

                    ui.card().w_fill().children(|ui| {
                        ui.heading("System Tray & Behavior");
                        if ui
                            .checkbox(
                                &mut app.prefs.show_tray_icon,
                                "Show native system tray icon (Win32 / macOS / Linux D-Bus SNI)",
                            )
                            .changed()
                        {
                            app.save_preferences();
                            if let Some(worker) = &app.worker {
                                worker.send(WorkerCommand::RefreshTray);
                            }
                        }
                        if ui
                            .checkbox(
                                &mut app.prefs.minimize_to_tray,
                                "Keep running in the system tray when the main window closes (saved preference — not yet applied by this build)",
                            )
                            .changed()
                        {
                            app.save_preferences();
                        }
                    });

                    ui.card().w_fill().children(|ui| {
                        ui.heading("Let AI assistants use sweeprs safely");
                        ui.text("Your AI assistant (Claude, Cursor, OpenCode, Zed, Antigravity) can check and clean with the same safety limits you set here.")
                            .text_sm()
                            .muted();
                        ui.text(r#"MCP stdio config: {"mcpServers":{"sweeprs":{"command":"sweeprs","args":["mcp","serve"]}}}"#)
                            .mono()
                            .text_sm();
                        if ui
                            .button("Install assistant helpers")
                            .icon(IconName::Package)
                            .outline()
                            .clicked()
                        {
                            match install_embedded_skills() {
                                Ok(dest) => {
                                    app.banner = Some((
                                        BannerTone::Success,
                                        format!("Installed 3 sweeprs agent skills to {}", dest.display()),
                                    ));
                                }
                                Err(err) => {
                                    app.banner = Some((
                                        BannerTone::Error,
                                        format!("Failed to install skills: {err}"),
                                    ));
                                }
                            }
                        }
                    });
                });
            }
            SettingsSubTab::Menu => {
                ui.card().w_fill().children(|ui| {
                    ui.heading("Menu Structure & Landing Page");
                    ui.row().gap(16).children(|ui| {
                        if ui
                            .radio(
                                &mut app.prefs.menu_layout,
                                MenuLayout::Categorized,
                                "Categorized",
                            )
                            .changed()
                        {
                            app.save_preferences();
                        }
                        if ui
                            .radio(&mut app.prefs.menu_layout, MenuLayout::Flat, "Flat list")
                            .changed()
                        {
                            app.save_preferences();
                        }
                    });
                    let landing_opts = [
                        (GuiTab::HealthCheck, "Health Check"),
                        (GuiTab::CustomClean, "Custom Clean"),
                        (GuiTab::DiskAnalyzer, "Disk Analyzer"),
                        (GuiTab::DuplicateFinder, "Duplicate Finder"),
                        (GuiTab::StartupAndApps, "Startup & Apps"),
                        (GuiTab::Quarantine, "Quarantine"),
                        (GuiTab::VirtualTargets, "Virtual Targets"),
                        (GuiTab::Settings, "Settings"),
                    ];
                    ui.field("Landing page at startup").children(|ui| {
                        if ui
                            .select(&mut app.prefs.landing_tab, &landing_opts)
                            .w(220.0)
                            .changed()
                        {
                            app.save_preferences();
                        }
                    });
                });
            }
            SettingsSubTab::Scheduling => {
                ui.card().w_fill().children(|ui| {
                    ui.heading("Scheduled maintenance preferences");
                    if ui
                        .switch(&mut app.prefs.schedule_enabled, "Enable scheduled maintenance")
                        .changed()
                    {
                        app.save_preferences();
                    }
                    ui.field("Interval (days)").children(|ui| {
                        if ui
                            .number_input(&mut app.prefs.schedule_interval_days, 1..=90)
                            .w(100.0)
                            .changed()
                        {
                            app.save_preferences();
                        }
                    });
                    ui.text("Saved in config.toml. sweeprs does not run scheduled tasks by itself — to schedule runs, use the systemd/launchd/Task Scheduler templates in packaging/.")
                        .text_sm()
                        .muted();
                });
            }
            SettingsSubTab::IncludesExclusions => {
                ui.column().w_fill().gap(12).children(|ui| {
                    ui.card().w_fill().children(|ui| {
                        ui.heading("Custom Include Folders");
                        ui.text("Saved preference — folders recorded here for reference; scans use each rule's own paths.")
                            .muted();
                        ui.row().w_fill().gap(8).children(|ui| {
                            ui.text_input(&mut app.configure_include_input)
                                .placeholder("/path/to/custom/cache")
                                .w_fill();
                            if ui.button("Add").primary().clicked() {
                                let raw = app.configure_include_input.trim();
                                if !raw.is_empty() {
                                    app.prefs.include_paths.push(PathBuf::from(raw));
                                    app.configure_include_input.clear();
                                    app.save_preferences();
                                }
                            }
                        });
                        let mut remove_idx = None;
                        for (i, p) in app.prefs.include_paths.iter().enumerate() {
                            ui.row().w_fill().items_center().children(|ui| {
                                ui.text(p.display().to_string()).mono();
                                ui.spacer();
                                // Icon-only row action; small keeps the list-row height (ADR 0008 exception).
                                if ui.button("Remove").icon(IconName::Trash).ghost().small().icon_only().tooltip("Remove").clicked() {
                                    remove_idx = Some(i);
                                }
                            });
                        }
                        if let Some(i) = remove_idx {
                            app.prefs.include_paths.remove(i);
                            app.save_preferences();
                        }
                    });

                    ui.card().w_fill().children(|ui| {
                        ui.heading("Excluded Glob Patterns");
                        ui.text("Saved preference — patterns recorded here for reference; scans apply each rule's own exclude patterns.")
                            .muted();
                        ui.row().w_fill().gap(8).children(|ui| {
                            ui.text_input(&mut app.configure_exclude_input)
                                .placeholder("*.lock | *.sqlite")
                                .w_fill();
                            if ui.button("Add").primary().clicked() {
                                let raw = app.configure_exclude_input.trim().to_string();
                                if !raw.is_empty() && !app.prefs.exclude_globs.contains(&raw) {
                                    app.prefs.exclude_globs.push(raw);
                                    app.configure_exclude_input.clear();
                                    app.save_preferences();
                                }
                            }
                        });
                        let mut remove_idx = None;
                        for (i, g) in app.prefs.exclude_globs.iter().enumerate() {
                            ui.row().w_fill().items_center().children(|ui| {
                                ui.text(g).mono();
                                ui.spacer();
                                // Icon-only row action; small keeps the list-row height (ADR 0008 exception).
                                if ui.button("Remove").icon(IconName::Trash).ghost().small().icon_only().tooltip("Remove").clicked() {
                                    remove_idx = Some(i);
                                }
                            });
                        }
                        if let Some(i) = remove_idx {
                            app.prefs.exclude_globs.remove(i);
                            app.save_preferences();
                        }
                    });
                });
            }
            SettingsSubTab::Privacy => {
                ui.card().w_fill().children(|ui| {
                    ui.heading("Zero Telemetry & Offline Guarantee");
                    ui.alert("sweeprs collects zero usage analytics, sends zero network telemetry, and shows zero upsell ads.")
                        .success();
                    ui.text("• All rule packs execute strictly locally under SafetyPolicy bounds.");
                    ui.text("• Quarantine manifests stay inside your user-scoped quarantine store.");
                    ui.text("• Symlinks, junctions, NTFS reparse points, and cross-mount boundaries are refused.");
                });
            }
            SettingsSubTab::Policy => {
                ui.card().w_fill().children(|ui| {
                    ui.heading("Effective SafetyPolicy Invariants");
                    if let Some(boot) = &app.bootstrap {
                        let p = &boot.effective_policy;
                        ui.text(format!(
                            "max_risk_tier: {} | require_quarantine_for_destructive: {} | allow_permanent_delete: {} | allow_symlinks: {} | allow_host_bridge: {}",
                            p.max_risk_tier,
                            p.require_quarantine_for_destructive,
                            p.allow_permanent_delete,
                            p.allow_symlinks,
                            p.allow_host_bridge
                        ))
                        .mono()
                        .text_sm();
                        ui.text(format!(
                            "max_bytes_per_run: {} | min_free_headroom: {}",
                            format_bytes(p.max_bytes_per_run),
                            format_bytes(p.min_free_headroom_bytes)
                        ))
                        .mono()
                        .text_sm();
                    }
                    ui.text(format!("Preferences path: {}", app.prefs_path.display()))
                        .mono()
                        .text_sm()
                        .muted();
                });
            }
            SettingsSubTab::About => {
                ui.card().w_fill().children(|ui| {
                    ui.row().gap(16).items_center().children(|ui| {
                        if let Some(mascot) = &app.mascot {
                            ui.image(mascot).size(96.0, 96.0);
                        }
                        ui.column().w_fill().gap(4).children(|ui| {
                            ui.title("sweeprs v0.1.0");
                            ui.text("Open-source, safety-first CCleaner alternative built in pure Rust (`cpui`).")
                                .muted();
                            ui.text("Project Initiator & Lead Steward: sandikodev").font_bold();
                            ui.text("License: MIT OR Apache-2.0 • Repository: https://github.com/sandikodev/sweeprs")
                                .text_sm()
                                .muted();
                        });
                    });
                });
            }
        });
    });
}

fn install_embedded_skills() -> std::io::Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "HOME / USERPROFILE environment variable is not set",
            )
        })?;
    let skills_root = home.join(".agents").join("skills");
    let embedded = [
        (
            "sweeprs-safe-cleanup",
            include_str!("../../../../skills/sweeprs-safe-cleanup/SKILL.md"),
        ),
        (
            "sweeprs-wsl-audit",
            include_str!("../../../../skills/sweeprs-wsl-audit/SKILL.md"),
        ),
        (
            "sweeprs-rule-authoring",
            include_str!("../../../../skills/sweeprs-rule-authoring/SKILL.md"),
        ),
    ];
    for (name, body) in embedded {
        let dir = skills_root.join(name);
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join("SKILL.md"), body)?;
    }
    Ok(skills_root)
}
