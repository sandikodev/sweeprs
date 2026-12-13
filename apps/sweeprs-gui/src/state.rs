//! Application UI state and frame-loop coordination for `sweeprs-gui` (`cpui`).

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};

use cpui::{App, Appearance, Bitmap, Sort, Ui, Waker, Window};
use sweeprs_core::{
    AnalyzeReport, AnalyzeRequest, CleanupCandidate, EngineEvent, ExecutionMode, ExecutionPlan,
    ExecutionReport, QuarantineEntry, RiskTier, TargetKind, TargetProfile,
};
use sweeprs_gui_core::{
    DuplicateReport, DuplicateScanRequest, GuiBootstrap, GuiLaunchConfig, GuiPreferences, GuiTab,
    RunningProgram, SystemInspectionSnapshot, ThemeMode, TrayMenuAction, format_bytes,
};
use sweeprs_rules::CatalogRuleEntry;

use crate::tray_bridge::TrayBridge;
use crate::views;
use crate::worker::{ScanOrigin, WorkerCommand, WorkerEvent, WorkerHandle};

const SWEEPY_MASCOT_PNG: &[u8] = include_bytes!("../../../docs/assets/sweepy-avatar.png");
const SWEEPY_SCANNING_PNG: &[u8] = include_bytes!("../assets/sweepy-scanning.png");
const SWEEPY_HAPPY_PNG: &[u8] = include_bytes!("../assets/sweepy-happy.png");
const SWEEPY_SHIELD_PNG: &[u8] = include_bytes!("../assets/sweepy-shield.png");
const SWEEPY_SLEEP_PNG: &[u8] = include_bytes!("../assets/sweepy-sleep.png");

/// CCleaner-inspired 3-tab strip inside Custom Clean.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CustomCleanSubTab {
    Junk,
    Browser,
    Advisories,
}

/// Configure drawer sub-sections inside Custom Clean.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ConfigureTab {
    Cookies,
    FilesToClean,
    FilesToIgnore,
    DeletingFiles,
    Advanced,
}

/// Sub-tabs inside Settings (mirroring CCleaner v7's Manage & Personalize).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SettingsSubTab {
    General,
    Menu,
    Scheduling,
    IncludesExclusions,
    Privacy,
    Policy,
    About,
}

/// Sub-tabs inside Startup & Apps.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum StartupSubTab {
    StartupApps,
    InstalledApps,
}

/// Status banner tone surfaced at the top of the workspace.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BannerTone {
    Info,
    Success,
    Warning,
    Error,
}

/// Aggregate result bucket for live recalculation in Custom Clean.
#[derive(Clone, Debug)]
pub struct CustomCleanGroupSummary {
    pub group_name: String,
    pub item_count: u64,
    pub total_bytes: u64,
    pub rule_ids: Vec<String>,
    pub candidates: Vec<CleanupCandidate>,
}

/// Complete `cpui::App` state for the `sweeprs` native desktop application.
pub struct SweeprsApp {
    pub prefs: GuiPreferences,
    pub prefs_path: PathBuf,
    pub mascot: Option<Bitmap>,
    pub mascot_scanning: Option<Bitmap>,
    pub mascot_happy: Option<Bitmap>,
    pub mascot_shield: Option<Bitmap>,
    pub mascot_sleep: Option<Bitmap>,
    pub active_tab: GuiTab,
    pub custom_subtab: CustomCleanSubTab,
    pub configure_tab: ConfigureTab,
    pub settings_subtab: SettingsSubTab,
    pub startup_subtab: StartupSubTab,

    pub bootstrap: Option<GuiBootstrap>,
    pub selected_rule_ids: HashSet<String>,
    pub health_plan: Option<ExecutionPlan>,
    pub custom_plan: Option<ExecutionPlan>,
    pub last_report: Option<ExecutionReport>,
    pub analyze_report: Option<AnalyzeReport>,
    pub duplicate_report: Option<DuplicateReport>,
    pub system_snapshot: Option<SystemInspectionSnapshot>,
    pub running_browsers: Vec<RunningProgram>,
    pub quarantine_entries: Vec<QuarantineEntry>,

    pub risk_ceiling: RiskTier,
    pub include_hidden: bool,
    pub custom_target_input: String,
    pub show_custom_target_bar: bool,

    // Scan / progress indicator
    pub busy_label: Option<String>,
    pub progress_fraction: f64,
    pub scan_cancel_requested: bool,
    pub latest_event_text: String,
    pub banner: Option<(BannerTone, String)>,

    // Custom Clean interactive controls
    pub custom_sort: Option<Sort>,
    pub expanded_groups: HashSet<String>,
    pub show_health_skipped: bool,
    pub show_custom_skipped: bool,
    pub configure_cookie_input: String,
    pub configure_include_input: String,
    pub configure_exclude_input: String,

    // Disk Analyzer inputs
    pub analyze_root: String,
    pub analyze_depth: u32,
    pub analyze_min_mb: u32,
    pub analyze_hidden: bool,
    pub analyze_ext_filter: String,

    // Duplicate Finder inputs
    pub dup_root_input: String,
    pub dup_match_name: bool,
    pub dup_match_size: bool,
    pub dup_match_content: bool,
    pub dup_ignore_zero: bool,
    pub dup_ignore_hidden: bool,
    pub dup_selected_paths: HashSet<PathBuf>,

    // Quarantine controls
    pub quarantine_overwrite: bool,
    pub quarantine_prune_days: u32,
    pub perm_delete_digest_input: String,
    pub perm_delete_ack: bool,

    // Target / Policy toggles
    pub allow_host_bridge: bool,
    pub theme_dirty: bool,

    // Runtime bridges
    pub(crate) worker: Option<WorkerHandle>,
    tray_bridge: Option<TrayBridge>,
    tray_tx: Sender<TrayMenuAction>,
    tray_rx: Receiver<TrayMenuAction>,
    waker: Option<Waker>,
}

impl SweeprsApp {
    /// Initializes `SweeprsApp` with persisted preferences and embedded mascot bitmap.
    #[must_use]
    pub fn new(initial_target_spec: Option<String>) -> Self {
        let prefs_path = GuiPreferences::default_config_path();
        let prefs = GuiPreferences::load_from_path(&prefs_path).unwrap_or_default();
        let mascot = Bitmap::from_png(SWEEPY_MASCOT_PNG).ok();
        let mascot_scanning = Bitmap::from_png(SWEEPY_SCANNING_PNG).ok();
        let mascot_happy = Bitmap::from_png(SWEEPY_HAPPY_PNG).ok();
        let mascot_shield = Bitmap::from_png(SWEEPY_SHIELD_PNG).ok();
        let mascot_sleep = Bitmap::from_png(SWEEPY_SLEEP_PNG).ok();
        let (tray_tx, tray_rx) = mpsc::channel();
        let active_tab = prefs.landing_tab;
        let custom_target_input = initial_target_spec.unwrap_or_else(|| "host".to_string());

        Self {
            prefs,
            prefs_path,
            mascot,
            mascot_scanning,
            mascot_happy,
            mascot_shield,
            mascot_sleep,
            active_tab,
            custom_subtab: CustomCleanSubTab::Junk,
            configure_tab: ConfigureTab::Cookies,
            settings_subtab: SettingsSubTab::General,
            startup_subtab: StartupSubTab::StartupApps,
            bootstrap: None,
            selected_rule_ids: HashSet::new(),
            health_plan: None,
            custom_plan: None,
            last_report: None,
            analyze_report: None,
            duplicate_report: None,
            system_snapshot: None,
            running_browsers: Vec::new(),
            quarantine_entries: Vec::new(),
            risk_ceiling: RiskTier::Safe,
            include_hidden: false,
            custom_target_input,
            show_custom_target_bar: false,
            busy_label: Some("Initializing sweeprs engine...".to_string()),
            progress_fraction: 0.1,
            scan_cancel_requested: false,
            latest_event_text: "Starting background worker...".to_string(),
            banner: None,
            custom_sort: None,
            expanded_groups: HashSet::new(),
            show_health_skipped: false,
            show_custom_skipped: false,
            configure_cookie_input: String::new(),
            configure_include_input: String::new(),
            configure_exclude_input: String::new(),
            analyze_root: ".".to_string(),
            analyze_depth: 3,
            analyze_min_mb: 1,
            analyze_hidden: false,
            analyze_ext_filter: String::new(),
            dup_root_input: String::new(),
            dup_match_name: false,
            dup_match_size: true,
            dup_match_content: true,
            dup_ignore_zero: true,
            dup_ignore_hidden: true,
            dup_selected_paths: HashSet::new(),
            quarantine_overwrite: false,
            quarantine_prune_days: 14,
            perm_delete_digest_input: String::new(),
            perm_delete_ack: false,
            allow_host_bridge: false,
            theme_dirty: false,
            worker: None,
            tray_bridge: None,
            tray_tx,
            tray_rx,
            waker: None,
        }
    }

    /// Selects the contextual Sweepy mascot expression for Health Check & status views.
    #[must_use]
    pub fn health_mascot(&self) -> Option<&Bitmap> {
        if self.busy_label.is_some() {
            self.mascot_scanning.as_ref().or(self.mascot.as_ref())
        } else if self.last_report.is_some()
            || self
                .health_plan
                .as_ref()
                .is_some_and(|p| p.total_estimated_bytes == 0)
        {
            self.mascot_happy.as_ref().or(self.mascot.as_ref())
        } else {
            self.mascot.as_ref()
        }
    }

    /// Maps persisted [`ThemeMode`] to `cpui::Appearance`.
    #[must_use]
    pub fn cpui_appearance(&self) -> Appearance {
        match self.prefs.theme_mode {
            ThemeMode::Auto => Appearance::System,
            ThemeMode::Light => Appearance::Light,
            ThemeMode::Dark => Appearance::Dark,
        }
    }

    /// Persists current preferences cleanly to disk, reporting errors in the status banner.
    pub fn save_preferences(&mut self) {
        if let Err(err) = self.prefs.save_to_path(&self.prefs_path) {
            self.banner = Some((
                BannerTone::Warning,
                format!("Could not save preferences: {err}"),
            ));
        }
    }

    /// Triggers a Health Check safe scan in the background worker.
    pub fn start_health_check_scan(&mut self) {
        let Some(worker) = &self.worker else { return };
        self.busy_label = Some("Scanning system health & safe hygiene candidates...".to_string());
        self.progress_fraction = 0.08;
        self.scan_cancel_requested = false;
        self.last_report = None;
        self.active_tab = GuiTab::HealthCheck;
        worker.send(WorkerCommand::Scan {
            origin: ScanOrigin::HealthCheck,
            rule_ids: Vec::new(),
            max_risk_tier: RiskTier::Safe,
            include_hidden: self.include_hidden,
        });
    }

    /// Triggers a Custom Clean dry-run scan over checked rules.
    pub fn start_custom_clean_scan(&mut self) {
        let Some(worker) = &self.worker else { return };
        let rule_ids: Vec<String> = self.selected_rule_ids.iter().cloned().collect();
        self.busy_label = Some("Analyzing checked Custom Clean rules (Dry-Run)...".to_string());
        self.progress_fraction = 0.08;
        self.scan_cancel_requested = false;
        self.last_report = None;
        self.active_tab = GuiTab::CustomClean;
        worker.send(WorkerCommand::DetectRunningBrowsers);
        worker.send(WorkerCommand::Scan {
            origin: ScanOrigin::CustomClean,
            rule_ids,
            max_risk_tier: self.risk_ceiling,
            include_hidden: self.include_hidden,
        });
    }

    /// Executes Quarantine or PermanentDelete for the active Health Check plan.
    pub fn execute_health_plan(&mut self, mode: ExecutionMode) {
        let plan = self.health_plan.clone();
        self.execute_plan(plan, mode);
    }

    /// Executes Quarantine or PermanentDelete for the active Custom Clean plan.
    pub fn execute_custom_plan(&mut self, mode: ExecutionMode) {
        let plan = self.custom_plan.clone();
        self.execute_plan(plan, mode);
    }

    fn execute_plan(&mut self, plan: Option<ExecutionPlan>, mode: ExecutionMode) {
        let (Some(worker), Some(plan)) = (&self.worker, plan) else {
            return;
        };
        let label = match mode {
            ExecutionMode::Quarantine => "Moving selected candidates to reversible Quarantine...",
            ExecutionMode::PermanentDelete => "Executing permanent deletion...",
            ExecutionMode::AnalyzeOnly => "Dry-run...",
        };
        self.busy_label = Some(label.to_string());
        self.progress_fraction = 0.15;
        worker.send(WorkerCommand::Apply {
            plan: Box::new(plan),
            mode,
        });
    }

    /// Triggers boundary-safe Disk Analyzer in background.
    pub fn start_disk_analyze(&mut self) {
        let Some(worker) = &self.worker else { return };
        let root = if self.analyze_root.trim().is_empty() {
            PathBuf::from(".")
        } else {
            PathBuf::from(self.analyze_root.trim())
        };
        self.busy_label = Some(format!(
            "Analyzing disk footprint under {}...",
            root.display()
        ));
        self.progress_fraction = 0.25;
        worker.send(WorkerCommand::Analyze(AnalyzeRequest {
            root,
            max_depth: self.analyze_depth as usize,
            top_n: 50,
            min_bytes: u64::from(self.analyze_min_mb).saturating_mul(1_048_576),
            include_hidden: self.analyze_hidden,
        }));
    }

    /// Triggers Duplicate Finder scan in background.
    pub fn start_duplicate_scan(&mut self) {
        let Some(worker) = &self.worker else { return };
        let root = if self.dup_root_input.trim().is_empty() {
            self.bootstrap
                .as_ref()
                .map(|b| b.profile.home_dir.clone())
                .unwrap_or_else(|| PathBuf::from("."))
        } else {
            PathBuf::from(self.dup_root_input.trim())
        };
        self.busy_label = Some(format!("Scanning duplicates under {}...", root.display()));
        self.progress_fraction = 0.2;
        self.dup_selected_paths.clear();
        worker.send(WorkerCommand::DuplicateScan(DuplicateScanRequest {
            roots: vec![root],
            match_by_name: self.dup_match_name,
            match_by_size: self.dup_match_size,
            match_by_content: self.dup_match_content,
            ignore_zero_byte: self.dup_ignore_zero,
            ignore_hidden: self.dup_ignore_hidden,
            min_bytes: if self.dup_ignore_zero { 1 } else { 0 },
            max_depth: 12,
        }));
    }

    /// Quarantines all checked duplicate files via `WorkerCommand::QuarantineFiles`.
    pub fn quarantine_selected_duplicates(&mut self) {
        let Some(worker) = &self.worker else { return };
        if self.dup_selected_paths.is_empty() {
            return;
        }
        let paths: Vec<PathBuf> = self.dup_selected_paths.iter().cloned().collect();
        self.busy_label = Some(format!("Quarantining {} duplicate file(s)...", paths.len()));
        self.progress_fraction = 0.3;
        worker.send(WorkerCommand::QuarantineFiles(paths));
    }

    pub fn request_target_switch(&mut self, spec: &str) {
        let Some(worker) = &self.worker else { return };
        self.busy_label = Some(format!("Switching target to '{spec}'..."));
        self.progress_fraction = 0.3;
        worker.send(WorkerCommand::SwitchTarget(spec.to_string()));
    }

    pub fn request_restore_quarantine(&mut self, entry_id: &str) {
        let Some(worker) = &self.worker else { return };
        self.busy_label = Some(format!("Restoring '{entry_id}'..."));
        worker.send(WorkerCommand::QuarantineRestore {
            entry_id: entry_id.to_string(),
            overwrite: self.quarantine_overwrite,
        });
    }

    pub fn request_purge_quarantine(&mut self, entry_id: &str) {
        let Some(worker) = &self.worker else { return };
        self.busy_label = Some(format!("Purging '{entry_id}'..."));
        worker.send(WorkerCommand::QuarantinePurge(entry_id.to_string()));
    }

    pub fn request_prune_quarantine(&mut self) {
        let Some(worker) = &self.worker else { return };
        let days = u64::from(self.quarantine_prune_days);
        self.busy_label = Some(format!("Pruning entries older than {days} day(s)..."));
        worker.send(WorkerCommand::QuarantinePrune(days));
    }

    pub fn request_inspect_system(&mut self) {
        let Some(worker) = &self.worker else { return };
        self.busy_label = Some("Inspecting startup items & installed packages...".to_string());
        self.progress_fraction = 0.25;
        worker.send(WorkerCommand::InspectSystem);
    }

    pub fn select_default_safe_rules(&mut self) {
        let Some(boot) = &self.bootstrap else { return };
        self.selected_rule_ids.clear();
        for section in &boot.app_catalog.sections {
            for rule in &section.rules {
                if (!self.prefs.compatible_rules_only || rule_matches_profile(rule, &boot.profile))
                    && rule.risk_tier == RiskTier::Safe
                    && rule.mode == sweeprs_rules::CatalogMode::Quarantine
                {
                    self.selected_rule_ids.insert(rule.id.clone());
                }
            }
        }
    }

    /// Computes Custom Clean results matching currently checked rules.
    #[must_use]
    pub fn custom_clean_summaries(&self) -> (Vec<CustomCleanGroupSummary>, u64, u64) {
        let Some(plan) = &self.custom_plan else {
            return (Vec::new(), 0, 0);
        };

        let mut buckets: BTreeMap<String, CustomCleanGroupSummary> = BTreeMap::new();
        for cand in &plan.candidates {
            if !self.selected_rule_ids.contains(&cand.rule_id) {
                continue;
            }
            let group_name = rule_group_title(&cand.rule_id, cand.target_kind);
            let entry =
                buckets
                    .entry(group_name.clone())
                    .or_insert_with(|| CustomCleanGroupSummary {
                        group_name,
                        item_count: 0,
                        total_bytes: 0,
                        rule_ids: Vec::new(),
                        candidates: Vec::new(),
                    });
            entry.item_count = entry.item_count.saturating_add(cand.file_count);
            entry.total_bytes = entry.total_bytes.saturating_add(cand.estimated_bytes);
            if !entry.rule_ids.contains(&cand.rule_id) {
                entry.rule_ids.push(cand.rule_id.clone());
            }
            entry.candidates.push(cand.clone());
        }

        let mut list: Vec<_> = buckets.into_values().collect();
        match self.custom_sort {
            Some(sort) => list.sort_by(|a, b| match sort.column {
                0 => sort.order(a.group_name.cmp(&b.group_name)),
                1 => sort.order(a.item_count.cmp(&b.item_count)),
                _ => sort.order(a.total_bytes.cmp(&b.total_bytes)),
            }),
            None => list.sort_by(|a, b| {
                b.total_bytes
                    .cmp(&a.total_bytes)
                    .then_with(|| a.group_name.cmp(&b.group_name))
            }),
        }

        let total_bytes = list
            .iter()
            .map(|g| g.total_bytes)
            .fold(0u64, u64::saturating_add);
        let total_items = list
            .iter()
            .map(|g| g.item_count)
            .fold(0u64, u64::saturating_add);
        (list, total_bytes, total_items)
    }

    fn process_worker_events(&mut self) {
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
                    self.quarantine_entries = boot.quarantine_entries.clone();
                    let tray_model = boot.tray_model.clone();
                    self.bootstrap = Some(boot);
                    if self.selected_rule_ids.is_empty() {
                        self.select_default_safe_rules();
                    }
                    self.ensure_tray(&tray_model);
                    self.busy_label = None;
                    self.progress_fraction = 1.0;
                    self.latest_event_text = "Ready.".to_string();
                }
                WorkerEvent::EngineEvent(evt) => {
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
                    if !self.scan_cancel_requested {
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
                        self.banner = Some((BannerTone::Warning, "Scan cancelled by user.".into()));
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
                    self.quarantine_entries = quarantine_entries;
                    self.banner = Some((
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
                    ));
                    self.last_report = Some(report);
                    self.ensure_tray(&tray_model);
                }
                WorkerEvent::AnalyzeReady(report) => {
                    self.busy_label = None;
                    self.progress_fraction = 1.0;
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
                    self.quarantine_entries = entries;
                    self.banner = Some((BannerTone::Success, message));
                    self.ensure_tray(&tray_model);
                }
                WorkerEvent::SystemInspected(snapshot) => {
                    self.busy_label = None;
                    self.progress_fraction = 1.0;
                    self.system_snapshot = Some(snapshot);
                }
                WorkerEvent::RunningBrowsers(browsers) => {
                    self.running_browsers = browsers;
                }
                WorkerEvent::TrayModelUpdated(model) => {
                    self.ensure_tray(&model);
                }
                WorkerEvent::Error(msg) => {
                    self.busy_label = None;
                    self.progress_fraction = 1.0;
                    self.banner = Some((BannerTone::Error, msg));
                }
            }
        }
    }

    fn process_tray_actions_ui(&mut self, ui: &mut Ui<'_>) {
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

    fn ensure_tray(&mut self, model: &sweeprs_gui_core::TrayMenuModel) {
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

impl App for SweeprsApp {
    fn close_requested(&mut self, window: Window) -> bool {
        let _ = window;
        true
    }

    fn ui(&mut self, ui: &mut Ui<'_>) {
        if self.waker.is_none() {
            let waker = ui.waker();
            self.waker = Some(waker.clone());
            let mut config = GuiLaunchConfig::default();
            if self.custom_target_input != "host" {
                config.target_spec = self.custom_target_input.clone();
            }
            self.worker = Some(WorkerHandle::spawn(config, waker));
        }

        if self.theme_dirty {
            ui.set_appearance(self.cpui_appearance());
            self.theme_dirty = false;
        }
        self.process_worker_events();
        self.process_tray_actions_ui(ui);
        views::render_main_window(self, ui);
    }
}

/// Returns the shared `(light, dark)` theme pair for `sweeprs`.
#[must_use]
pub fn app_themes() -> (cpui::Theme, cpui::Theme) {
    (
        cpui::Theme::light().with_accent(cpui::Color::hex(0x0f766e)),
        cpui::Theme::dark().with_accent(cpui::Color::hex(0x14b8a6)),
    )
}

/// Builds window options for `sweeprs` main window with Sweepy icon and accent theme.
#[must_use]
pub fn main_window_options(appearance: Appearance) -> cpui::Options {
    let (light, dark) = app_themes();
    let icon_png: &[u8] = include_bytes!("../assets/sweepy-icon.png");
    let mut opts = cpui::Options::new("sweeprs — Safe Disk Hygiene")
        .size(1160.0, 740.0)
        .min_size(900.0, 580.0)
        .appearance(appearance)
        .themes(light, dark);
    if let Ok(bitmap) = Bitmap::from_png(icon_png) {
        opts = opts.icon(bitmap);
    }
    opts
}

/// Mirrors `CleanerEngine` rule compatibility check for UI filtering/badging.
#[must_use]
pub fn rule_matches_profile(rule: &CatalogRuleEntry, profile: &TargetProfile) -> bool {
    if !rule.target_ids.is_empty()
        && !rule
            .target_ids
            .iter()
            .any(|id| id.eq_ignore_ascii_case(&profile.target_id))
    {
        return false;
    }
    if !rule.family_tags.is_empty() {
        let ok = rule.family_tags.iter().any(|tag| {
            profile
                .family_tags
                .iter()
                .any(|p| p.eq_ignore_ascii_case(tag))
                || tag.eq_ignore_ascii_case(&profile.target_id)
        });
        if !ok {
            return false;
        }
    }
    rule.abi_allowlist.is_empty()
        || rule
            .abi_allowlist
            .iter()
            .any(|abi| abi.eq_ignore_ascii_case(&profile.abi))
}

fn rule_group_title(rule_id: &str, kind: TargetKind) -> String {
    if rule_id.starts_with("browsers.") {
        if rule_id.contains("chrome") {
            return "Google Chrome".to_string();
        }
        if rule_id.contains("edge") {
            return "Microsoft Edge".to_string();
        }
        if rule_id.contains("firefox") {
            return "Mozilla Firefox".to_string();
        }
        if rule_id.contains("brave") {
            return "Brave Browser".to_string();
        }
        return "Browsers".to_string();
    }
    if rule_id.starts_with("windows.") {
        return "Windows System".to_string();
    }
    if rule_id.starts_with("editors.") {
        return "Text Editors & IDEs".to_string();
    }
    if rule_id.starts_with("dev.") {
        return "Package Managers & Dev".to_string();
    }
    if matches!(kind, TargetKind::MaintenanceAdvisory) {
        return "Maintenance Advisories".to_string();
    }
    rule_id
        .split('.')
        .next()
        .unwrap_or("System")
        .to_ascii_uppercase()
}
