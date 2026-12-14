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

const SWEEPY_MASCOT_PNG: &[u8] = include_bytes!("../../../../docs/assets/sweepy-avatar.png");
const SWEEPY_SCANNING_PNG: &[u8] = include_bytes!("../../assets/sweepy-scanning.png");
const SWEEPY_HAPPY_PNG: &[u8] = include_bytes!("../../assets/sweepy-happy.png");
const SWEEPY_SHIELD_PNG: &[u8] = include_bytes!("../../assets/sweepy-shield.png");
const SWEEPY_SLEEP_PNG: &[u8] = include_bytes!("../../assets/sweepy-sleep.png");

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

/// Aggregate result bucket for Custom Clean. Totals are recomputed from the
/// existing plan whenever rule selection changes; there are no live sizes
/// before the first scan.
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
    /// Inline validation message for the target switcher sheet's custom
    /// spec field (ADR 0008); cleared on open and on successful switch.
    pub target_switch_error: Option<String>,

    // Scan / progress indicator
    pub busy_label: Option<String>,
    pub progress_fraction: f64,
    /// GUI-layer stop request only. The worker runs to its terminal event
    /// (PlanReady/ApplyCompleted/...), which is the sole overlay closer and
    /// resets this flag; there is no cancel token in `sweeprs-core`.
    pub scan_cancel_requested: bool,
    pub latest_event_text: String,
    pub banner: Option<(BannerTone, String)>,

    // Custom Clean interactive controls
    pub custom_sort: Option<Sort>,
    pub expanded_groups: HashSet<String>,
    pub show_health_skipped: bool,
    pub show_custom_skipped: bool,
    pub show_health_outcomes: bool,
    pub show_custom_outcomes: bool,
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

pub mod actions;
pub mod app;
pub mod worker_events;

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
            target_switch_error: None,
            busy_label: Some("Initializing sweeprs engine...".to_string()),
            progress_fraction: 0.1,
            scan_cancel_requested: false,
            latest_event_text: "Starting background worker...".to_string(),
            banner: None,
            custom_sort: None,
            expanded_groups: HashSet::new(),
            show_health_skipped: false,
            show_custom_skipped: false,
            show_health_outcomes: false,
            show_custom_outcomes: false,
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
    let icon_png: &[u8] = include_bytes!("../../assets/sweepy-icon.png");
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
