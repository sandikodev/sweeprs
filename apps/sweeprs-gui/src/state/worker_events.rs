//! SweeprsApp worker-event handling: folds background worker results into UI state.

use super::*;

impl SweeprsApp {
    pub(crate) fn process_worker_events(&mut self) {
        let Some(worker) = &self.worker else { return };
        for event in worker.drain() {
            match event {
                WorkerEvent::Bootstrapped(boot) => {
                    if self.analyze_root == "." {
                        self.analyze_root = boot.profile.home_dir.display().to_string();
                    }
                    if self.dup_root_input.is_empty() {
                        self.dup_root_input = boot.profile.home_dir.display().to_string();
                    }
                    self.custom_target_input = boot.target_spec.clone();
                    self.target_switch_error = None;
                    // Sync the host-bridge switch from the worker's effective
                    // policy (launch, toggle rebuild, and target switch all
                    // arrive here as Bootstrapped).
                    self.allow_host_bridge = boot.effective_policy.allow_host_bridge;
                    self.quarantine_entries = boot.quarantine_entries.clone();
                    let tray_model = boot.tray_model.clone();
                    self.bootstrap = Some(boot);
                    if self.selected_rule_ids.is_empty() {
                        self.select_default_safe_rules();
                    }
                    self.ensure_tray(&tray_model);
                    self.busy_label = None;
                    self.progress_fraction = 1.0;
                    self.scan_cancel_requested = false;
                    self.latest_event_text = "Ready.".to_string();
                }
                WorkerEvent::EngineEvent(evt) => {
                    // Post-stop-request progress events are noise: the worker
                    // has no cancel token, so only its terminal event (below)
                    // may close the overlay and reset the stop flag.
                    if self.scan_cancel_requested {
                        continue;
                    }
                    self.progress_fraction = (self.progress_fraction + 0.04).min(0.94);
                    self.latest_event_text = match &evt {
                        EngineEvent::RuleEvaluated {
                            rule_id,
                            matched_candidates,
                        } => format!("Evaluated {rule_id} ({matched_candidates} match)"),
                        EngineEvent::CandidateDiscovered { candidate } => {
                            format!("Found {}", candidate.path.display())
                        }
                        EngineEvent::PlanCreated {
                            candidate_count,
                            total_estimated_bytes,
                            ..
                        } => format!(
                            "Plan created: {candidate_count} candidate(s), {}",
                            format_bytes(*total_estimated_bytes)
                        ),
                        EngineEvent::CandidateProcessed { outcome } => {
                            format!("{}: {}", outcome.rule_id, outcome.detail)
                        }
                        _ => format!("{evt:?}"),
                    };
                }
                WorkerEvent::PlanReady {
                    origin,
                    plan,
                    tray_model,
                } => {
                    self.busy_label = None;
                    self.progress_fraction = 1.0;
                    let stop_requested = self.scan_cancel_requested;
                    self.scan_cancel_requested = false;
                    if !stop_requested {
                        let c_len = plan.candidates.len();
                        let bytes = plan.total_estimated_bytes;
                        match origin {
                            ScanOrigin::CustomClean => self.custom_plan = Some(plan),
                            ScanOrigin::HealthCheck | ScanOrigin::TrayQuickScan => {
                                self.health_plan = Some(plan);
                            }
                        }
                        self.banner = Some((
                            BannerTone::Info,
                            format!(
                                "Dry-run complete: {c_len} candidate(s), {} ready for review.",
                                format_bytes(bytes)
                            ),
                        ));
                    } else {
                        // Dry-run scans never mutate, and the plan is discarded
                        // above, so stopping here is before any changes.
                        self.banner = Some((
                            BannerTone::Warning,
                            "Checking stopped before any changes were made; the scan results were discarded.".into(),
                        ));
                    }
                    self.ensure_tray(&tray_model);
                }
                WorkerEvent::ApplyCompleted {
                    report,
                    quarantine_entries,
                    tray_model,
                } => {
                    self.busy_label = None;
                    self.progress_fraction = 1.0;
                    let stop_requested = self.scan_cancel_requested;
                    self.scan_cancel_requested = false;
                    self.quarantine_entries = quarantine_entries;
                    // Mutating apply cannot be rewound by a stop request: the
                    // banner always reports what the ExecutionReport actually
                    // did, never a generic "nothing changed".
                    let (tone, message) = if stop_requested {
                        (
                            BannerTone::Warning,
                            format!(
                                "Stop requested during execution; actual result: reclaimed {} (blocked: {}, failed: {}).",
                                format_bytes(report.total_reclaimed_bytes),
                                report.blocked_count,
                                report.failed_count
                            ),
                        )
                    } else {
                        (
                            if report.failed_count > 0 {
                                BannerTone::Warning
                            } else {
                                BannerTone::Success
                            },
                            format!(
                                "Execution complete: reclaimed {} (blocked: {}, failed: {}).",
                                format_bytes(report.total_reclaimed_bytes),
                                report.blocked_count,
                                report.failed_count
                            ),
                        )
                    };
                    self.banner = Some((tone, message));
                    self.last_report = Some(report);
                    self.ensure_tray(&tray_model);
                }
                WorkerEvent::AnalyzeReady(report) => {
                    self.busy_label = None;
                    self.progress_fraction = 1.0;
                    self.scan_cancel_requested = false;
                    self.banner = Some((
                        BannerTone::Info,
                        format!(
                            "Disk analysis complete: {} across {} file(s).",
                            format_bytes(report.total_bytes),
                            report.total_files
                        ),
                    ));
                    self.analyze_report = Some(report);
                }
                WorkerEvent::DuplicateReady(report) => {
                    self.busy_label = None;
                    self.progress_fraction = 1.0;
                    self.scan_cancel_requested = false;
                    self.banner = Some((
                        BannerTone::Info,
                        format!(
                            "Duplicate scan complete: {} group(s), {} reclaimable.",
                            report.groups.len(),
                            format_bytes(report.total_wasted_bytes)
                        ),
                    ));
                    self.duplicate_report = Some(report);
                }
                WorkerEvent::FilesQuarantined {
                    staged,
                    quarantine_entries,
                    tray_model,
                } => {
                    self.busy_label = None;
                    self.progress_fraction = 1.0;
                    self.scan_cancel_requested = false;
                    self.quarantine_entries = quarantine_entries;
                    self.dup_selected_paths.clear();
                    self.banner = Some((
                        BannerTone::Success,
                        format!("Quarantined {} selected file(s).", staged.len()),
                    ));
                    self.ensure_tray(&tray_model);
                    self.start_duplicate_scan();
                }
                WorkerEvent::QuarantineUpdated {
                    entries,
                    tray_model,
                    message,
                } => {
                    self.busy_label = None;
                    self.progress_fraction = 1.0;
                    self.scan_cancel_requested = false;
                    self.quarantine_entries = entries;
                    self.banner = Some((BannerTone::Success, message));
                    self.ensure_tray(&tray_model);
                }
                WorkerEvent::SystemInspected(snapshot) => {
                    self.busy_label = None;
                    self.progress_fraction = 1.0;
                    self.scan_cancel_requested = false;
                    self.system_snapshot = Some(snapshot);
                }
                WorkerEvent::RunningBrowsers(browsers) => {
                    // Consumption of `prefs.skip_browser_prompt`: when the
                    // user opted out, the running-browsers reminder is not
                    // surfaced at all (the dialog renders iff this is non-empty).
                    self.running_browsers = if self.prefs.skip_browser_prompt {
                        Vec::new()
                    } else {
                        browsers
                    };
                }
                WorkerEvent::TrayModelUpdated(model) => {
                    self.ensure_tray(&model);
                }
                WorkerEvent::Error(msg) => {
                    self.busy_label = None;
                    self.progress_fraction = 1.0;
                    self.scan_cancel_requested = false;
                    self.banner = Some((BannerTone::Error, msg));
                }
            }
        }
    }

    pub(crate) fn process_tray_actions_ui(&mut self, ui: &mut Ui<'_>) {
        while let Ok(action) = self.tray_rx.try_recv() {
            match action {
                TrayMenuAction::OpenWindow => {
                    ui.focus_window();
                }
                TrayMenuAction::QuickScanSafe => {
                    ui.focus_window();
                    self.busy_label = Some("Running Tray Quick Safe Scan (Dry-Run)...".to_string());
                    self.progress_fraction = 0.08;
                    self.scan_cancel_requested = false;
                    self.active_tab = GuiTab::HealthCheck;
                    if let Some(worker) = &self.worker {
                        worker.send(WorkerCommand::Scan {
                            origin: ScanOrigin::TrayQuickScan,
                            rule_ids: Vec::new(),
                            max_risk_tier: RiskTier::Safe,
                            include_hidden: self.include_hidden,
                            exclude_globs: self.prefs.exclude_globs.clone(),
                            min_age_hours_floor: Some(self.prefs.min_age_hours_temp),
                        });
                    }
                }
                TrayMenuAction::RunDiskAnalyze => {
                    ui.focus_window();
                    self.active_tab = GuiTab::DiskAnalyzer;
                    self.start_disk_analyze();
                }
                TrayMenuAction::OpenQuarantine => {
                    ui.focus_window();
                    self.active_tab = GuiTab::Quarantine;
                }
                TrayMenuAction::SwitchTarget(spec) => {
                    self.request_target_switch(&spec);
                }
                TrayMenuAction::Quit => {
                    ui.quit();
                }
            }
        }
    }

    pub(crate) fn ensure_tray(&mut self, model: &sweeprs_gui_core::TrayMenuModel) {
        let Some(waker) = &self.waker else { return };
        if !self.prefs.show_tray_icon {
            self.tray_bridge = None;
            return;
        }
        match &mut self.tray_bridge {
            Some(bridge) => bridge.update_model(model),
            None => {
                self.tray_bridge = Some(TrayBridge::init(
                    model,
                    self.tray_tx.clone(),
                    waker.clone(),
                    true,
                ));
            }
        }
    }
}
