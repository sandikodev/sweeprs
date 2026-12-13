//! Cross-desktop-environment system tray capability detection and dynamic menu modeling.

use std::collections::HashMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use sweeprs_core::{ExecutionMode, ExecutionPlan, ExecutionReport};
use sweeprs_platform::VirtualTarget;

/// Detected desktop environment or headless session context.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopEnvironment {
    Windows,
    MacOs,
    Kde,
    Gnome,
    Xfce,
    Hyprland,
    Sway,
    I3,
    LinuxGeneric,
    Headless,
}

impl DesktopEnvironment {
    /// Detects the active [`DesktopEnvironment`] from the live process environment.
    #[must_use]
    pub fn detect() -> Self {
        let env: HashMap<String, String> = std::env::vars().collect();
        Self::detect_from_env(std::env::consts::OS, &env)
    }

    /// Detects [`DesktopEnvironment`] deterministically from `os` (`std::env::consts::OS`)
    /// and an environment variable map (`XDG_CURRENT_DESKTOP`, `XDG_SESSION_TYPE`,
    /// `WAYLAND_DISPLAY`, `DISPLAY`).
    #[must_use]
    pub fn detect_from_env(os: &str, env: &HashMap<String, String>) -> Self {
        if os.eq_ignore_ascii_case("windows") {
            return Self::Windows;
        }
        if os.eq_ignore_ascii_case("macos") {
            return Self::MacOs;
        }
        if os.eq_ignore_ascii_case("android") {
            return Self::Headless;
        }

        let session_type = env_non_empty(env, "XDG_SESSION_TYPE").map(str::to_ascii_lowercase);
        let wayland_display = env_non_empty(env, "WAYLAND_DISPLAY");
        let x11_display = env_non_empty(env, "DISPLAY");

        let has_graphical_session = wayland_display.is_some()
            || x11_display.is_some()
            || matches!(session_type.as_deref(), Some("wayland" | "x11"));

        if session_type.as_deref() == Some("tty")
            && wayland_display.is_none()
            && x11_display.is_none()
        {
            return Self::Headless;
        }

        if !has_graphical_session {
            return Self::Headless;
        }

        let desktop_raw = env_non_empty(env, "XDG_CURRENT_DESKTOP")
            .or_else(|| env_non_empty(env, "DESKTOP_SESSION"))
            .unwrap_or_default();

        classify_linux_desktop(desktop_raw)
    }

    /// Maps this [`DesktopEnvironment`] to its [`TrayBackendSupport`].
    #[must_use]
    pub const fn tray_backend(self) -> TrayBackendSupport {
        match self {
            Self::Windows => TrayBackendSupport::WindowsShellTray,
            Self::MacOs => TrayBackendSupport::MacOsStatusBar,
            Self::Kde
            | Self::Gnome
            | Self::Xfce
            | Self::Hyprland
            | Self::Sway
            | Self::I3
            | Self::LinuxGeneric => TrayBackendSupport::LinuxStatusNotifier,
            Self::Headless => TrayBackendSupport::HeadlessNoTray,
        }
    }

    /// Returns the `snake_case` identifier for this desktop environment.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::MacOs => "macos",
            Self::Kde => "kde",
            Self::Gnome => "gnome",
            Self::Xfce => "xfce",
            Self::Hyprland => "hyprland",
            Self::Sway => "sway",
            Self::I3 => "i3",
            Self::LinuxGeneric => "linux_generic",
            Self::Headless => "headless",
        }
    }

    /// Returns a human-readable display name for this desktop environment.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Windows => "Windows Desktop",
            Self::MacOs => "macOS Desktop",
            Self::Kde => "KDE Plasma",
            Self::Gnome => "GNOME",
            Self::Xfce => "XFCE",
            Self::Hyprland => "Hyprland",
            Self::Sway => "Sway",
            Self::I3 => "i3",
            Self::LinuxGeneric => "Linux Desktop",
            Self::Headless => "Headless / TTY",
        }
    }

    /// Returns `true` when GNOME Shell's AppIndicator / StatusNotifierItem extension
    /// is typically needed to display system tray icons.
    #[must_use]
    pub const fn requires_appindicator_extension(self) -> bool {
        matches!(self, Self::Gnome)
    }

    /// Returns operator guidance explaining tray integration requirements on this environment.
    #[must_use]
    pub const fn guidance(self) -> &'static str {
        match self {
            Self::Windows => "Native Windows shell notification area (Shell_NotifyIcon).",
            Self::MacOs => "Native macOS menu bar NSStatusItem.",
            Self::Kde | Self::Xfce => {
                "Native StatusNotifierItem (SNI) / AppIndicator tray host supported."
            }
            Self::Gnome => {
                "Uses Linux StatusNotifierItem; GNOME Shell requires the AppIndicator / KStatusNotifierItem extension."
            }
            Self::Hyprland | Self::Sway | Self::I3 => {
                "Uses Linux StatusNotifierItem; requires a bar with SNI tray support (e.g. waybar, swaybar, polybar)."
            }
            Self::LinuxGeneric => {
                "Uses Linux StatusNotifierItem (SNI) when a desktop tray host is running."
            }
            Self::Headless => {
                "No graphical display session detected; system tray is disabled."
            }
        }
    }
}

impl fmt::Display for DesktopEnvironment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Platform tray backend capability classification.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrayBackendSupport {
    WindowsShellTray,
    MacOsStatusBar,
    LinuxStatusNotifier,
    HeadlessNoTray,
}

impl TrayBackendSupport {
    /// Detects the active [`TrayBackendSupport`] from the live environment.
    #[must_use]
    pub fn detect() -> Self {
        DesktopEnvironment::detect().tray_backend()
    }

    /// Detects [`TrayBackendSupport`] deterministically from `os` and `env`.
    #[must_use]
    pub fn detect_from_env(os: &str, env: &HashMap<String, String>) -> Self {
        DesktopEnvironment::detect_from_env(os, env).tray_backend()
    }

    /// Returns `true` when a graphical system tray backend is available.
    #[must_use]
    pub const fn is_supported(self) -> bool {
        !matches!(self, Self::HeadlessNoTray)
    }

    /// Returns the `snake_case` wire identifier for this tray backend.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WindowsShellTray => "windows_shell_tray",
            Self::MacOsStatusBar => "macos_status_bar",
            Self::LinuxStatusNotifier => "linux_status_notifier",
            Self::HeadlessNoTray => "headless_no_tray",
        }
    }
}

impl fmt::Display for TrayBackendSupport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Complete tray environment capability snapshot serialized to GUI frontends.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrayCapability {
    pub desktop_environment: DesktopEnvironment,
    pub backend: TrayBackendSupport,
    pub supported: bool,
    pub session_type: Option<String>,
    pub requires_appindicator_extension: bool,
    pub guidance: String,
}

impl TrayCapability {
    /// Probes the live process environment for tray backend capability.
    #[must_use]
    pub fn detect() -> Self {
        let env: HashMap<String, String> = std::env::vars().collect();
        Self::detect_from_env(std::env::consts::OS, &env)
    }

    /// Probes tray backend capability deterministically from `os` and `env`.
    #[must_use]
    pub fn detect_from_env(os: &str, env: &HashMap<String, String>) -> Self {
        let desktop_environment = DesktopEnvironment::detect_from_env(os, env);
        let backend = desktop_environment.tray_backend();
        let session_type = env_non_empty(env, "XDG_SESSION_TYPE").map(str::to_ascii_lowercase);
        Self {
            desktop_environment,
            backend,
            supported: backend.is_supported(),
            session_type,
            requires_appindicator_extension: desktop_environment.requires_appindicator_extension(),
            guidance: desktop_environment.guidance().to_string(),
        }
    }
}

/// Actions triggered by clicking a tray menu item.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrayMenuAction {
    OpenWindow,
    QuickScanSafe,
    RunDiskAnalyze,
    SwitchTarget(String),
    OpenQuarantine,
    Quit,
}

/// Single entry inside a [`TrayMenuModel`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TrayMenuItem {
    Action {
        id: String,
        label: String,
        enabled: bool,
        checked: bool,
        action: TrayMenuAction,
    },
    Status {
        id: String,
        label: String,
    },
    Separator,
}

/// Summary of the current [`ExecutionPlan`] / [`ExecutionReport`] state shown in the tray.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TrayPlanSummary {
    Idle,
    PlanReady {
        plan_id: String,
        candidate_count: usize,
        reclaimable_candidate_count: usize,
        advisory_count: usize,
        total_estimated_bytes: u64,
    },
    Applied {
        plan_id: String,
        mode: ExecutionMode,
        reclaimed_bytes: u64,
        blocked_count: usize,
        failed_count: usize,
    },
}

/// Complete, framework-agnostic tray menu model generated dynamically from
/// discovered [`VirtualTarget`] entries and the active [`ExecutionPlan`] status.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrayMenuModel {
    pub capability: TrayCapability,
    pub active_target_spec: String,
    pub plan_summary: TrayPlanSummary,
    pub status_label: String,
    pub tooltip: String,
    pub items: Vec<TrayMenuItem>,
}

impl TrayMenuModel {
    /// Builds a [`TrayMenuModel`] from detected capability, active target, discovered
    /// [`VirtualTarget`]s, optional [`ExecutionPlan`] / [`ExecutionReport`], and quarantine count.
    #[must_use]
    pub fn build(
        capability: TrayCapability,
        active_target_spec: &str,
        targets: &[VirtualTarget],
        active_plan: Option<&ExecutionPlan>,
        last_report: Option<&ExecutionReport>,
        quarantine_count: usize,
    ) -> Self {
        let plan_summary = summarize_plan(active_plan, last_report);
        let status_label = format_status_label(active_target_spec, &plan_summary);
        let tooltip = format!("sweeprs — {status_label}");

        let mut items = Vec::new();
        items.push(TrayMenuItem::Status {
            id: "status".to_string(),
            label: status_label.clone(),
        });
        items.push(TrayMenuItem::Separator);

        items.push(TrayMenuItem::Action {
            id: "open_window".to_string(),
            label: "Open sweeprs".to_string(),
            enabled: true,
            checked: false,
            action: TrayMenuAction::OpenWindow,
        });

        let quick_scan_label = match &plan_summary {
            TrayPlanSummary::PlanReady {
                reclaimable_candidate_count,
                total_estimated_bytes,
                ..
            } => format!(
                "Quick Scan (Safe) — {reclaimable_candidate_count} ready ({})",
                format_bytes(*total_estimated_bytes)
            ),
            _ => "Quick Scan (Safe)".to_string(),
        };
        items.push(TrayMenuItem::Action {
            id: "quick_scan_safe".to_string(),
            label: quick_scan_label,
            enabled: true,
            checked: false,
            action: TrayMenuAction::QuickScanSafe,
        });

        items.push(TrayMenuItem::Action {
            id: "run_disk_analyze".to_string(),
            label: "Analyze Disk Usage".to_string(),
            enabled: true,
            checked: false,
            action: TrayMenuAction::RunDiskAnalyze,
        });

        let quarantine_label = if quarantine_count == 0 {
            "Quarantine (Empty)".to_string()
        } else if quarantine_count == 1 {
            "Quarantine (1 item)".to_string()
        } else {
            format!("Quarantine ({quarantine_count} items)")
        };
        items.push(TrayMenuItem::Action {
            id: "open_quarantine".to_string(),
            label: quarantine_label,
            enabled: true,
            checked: false,
            action: TrayMenuAction::OpenQuarantine,
        });

        items.push(TrayMenuItem::Separator);

        let mut active_seen = false;
        for target in targets {
            let is_active = target.id == active_target_spec;
            if is_active {
                active_seen = true;
            }
            let label = if target.available {
                format!("Target: {}", target.label)
            } else {
                format!("Target: {} (Unavailable)", target.label)
            };
            items.push(TrayMenuItem::Action {
                id: format!("switch_target:{}", target.id),
                label,
                enabled: target.available,
                checked: is_active,
                action: TrayMenuAction::SwitchTarget(target.id.clone()),
            });
        }

        if !active_seen && !active_target_spec.trim().is_empty() {
            items.push(TrayMenuItem::Action {
                id: format!("switch_target:{active_target_spec}"),
                label: format!("Target: {active_target_spec}"),
                enabled: true,
                checked: true,
                action: TrayMenuAction::SwitchTarget(active_target_spec.to_string()),
            });
        }

        items.push(TrayMenuItem::Separator);
        items.push(TrayMenuItem::Action {
            id: "quit".to_string(),
            label: "Quit sweeprs".to_string(),
            enabled: true,
            checked: false,
            action: TrayMenuAction::Quit,
        });

        Self {
            capability,
            active_target_spec: active_target_spec.to_string(),
            plan_summary,
            status_label,
            tooltip,
            items,
        }
    }

    /// Returns all interactive [`TrayMenuItem::Action`] entries in menu order.
    pub fn action_items(&self) -> impl Iterator<Item = (&str, &str, bool, bool, &TrayMenuAction)> {
        self.items.iter().filter_map(|item| match item {
            TrayMenuItem::Action {
                id,
                label,
                enabled,
                checked,
                action,
            } => Some((id.as_str(), label.as_str(), *enabled, *checked, action)),
            _ => None,
        })
    }
}

fn summarize_plan(
    active_plan: Option<&ExecutionPlan>,
    last_report: Option<&ExecutionReport>,
) -> TrayPlanSummary {
    if let Some(plan) = active_plan {
        if let Some(report) = last_report {
            if report.plan_id == plan.plan_id {
                return TrayPlanSummary::Applied {
                    plan_id: report.plan_id.clone(),
                    mode: report.mode,
                    reclaimed_bytes: report.total_reclaimed_bytes,
                    blocked_count: report.blocked_count,
                    failed_count: report.failed_count,
                };
            }
        }
        let advisory_count = plan.candidates.iter().filter(|c| c.advisory_only).count();
        let reclaimable_candidate_count = plan.candidates.len().saturating_sub(advisory_count);
        return TrayPlanSummary::PlanReady {
            plan_id: plan.plan_id.clone(),
            candidate_count: plan.candidates.len(),
            reclaimable_candidate_count,
            advisory_count,
            total_estimated_bytes: plan.total_estimated_bytes,
        };
    }

    if let Some(report) = last_report {
        return TrayPlanSummary::Applied {
            plan_id: report.plan_id.clone(),
            mode: report.mode,
            reclaimed_bytes: report.total_reclaimed_bytes,
            blocked_count: report.blocked_count,
            failed_count: report.failed_count,
        };
    }

    TrayPlanSummary::Idle
}

fn format_status_label(active_target_spec: &str, summary: &TrayPlanSummary) -> String {
    match summary {
        TrayPlanSummary::Idle => {
            format!("Target: {active_target_spec} | Ready (no scan yet)")
        }
        TrayPlanSummary::PlanReady {
            candidate_count,
            advisory_count,
            total_estimated_bytes,
            ..
        } => {
            if *advisory_count > 0 {
                format!(
                    "Target: {active_target_spec} | Plan: {candidate_count} candidate(s) ({advisory_count} advisory), {}",
                    format_bytes(*total_estimated_bytes)
                )
            } else {
                format!(
                    "Target: {active_target_spec} | Plan: {candidate_count} candidate(s), {}",
                    format_bytes(*total_estimated_bytes)
                )
            }
        }
        TrayPlanSummary::Applied {
            mode,
            reclaimed_bytes,
            blocked_count,
            failed_count,
            ..
        } => format!(
            "Target: {active_target_spec} | Last {mode}: {} reclaimed (blocked={blocked_count}, failed={failed_count})",
            format_bytes(*reclaimed_bytes)
        ),
    }
}

fn env_non_empty<'a>(env: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    env.get(key)
        .map(String::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn classify_linux_desktop(raw: &str) -> DesktopEnvironment {
    for token in raw.split([':', ';', ',', ' ']) {
        let lower = token.trim().to_ascii_lowercase();
        if lower.is_empty() {
            continue;
        }
        if lower == "kde" || lower == "plasma" || lower.contains("kde") {
            return DesktopEnvironment::Kde;
        }
        if lower == "gnome" || lower.contains("gnome") {
            return DesktopEnvironment::Gnome;
        }
        if lower == "xfce" || lower.contains("xfce") {
            return DesktopEnvironment::Xfce;
        }
        if lower == "hyprland" || lower.contains("hyprland") {
            return DesktopEnvironment::Hyprland;
        }
        if lower == "sway" {
            return DesktopEnvironment::Sway;
        }
        if lower == "i3" || lower == "i3wm" {
            return DesktopEnvironment::I3;
        }
    }
    DesktopEnvironment::LinuxGeneric
}

/// Formats a byte count into human-readable binary units (`B`, `KiB`, `MiB`, `GiB`, `TiB`).
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit_idx = 0usize;
    while value >= 1024.0 && unit_idx + 1 < UNITS.len() {
        value /= 1024.0;
        unit_idx += 1;
    }
    format!("{value:.1} {}", UNITS[unit_idx])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use sweeprs_core::{
        BoundaryPosture, CleanupCandidate, CleanupFilter, PrivilegeLevel, RiskTier, TargetKind,
        TargetProfile, CURRENT_SCHEMA_VERSION,
    };
    use sweeprs_platform::{TargetCapability, VirtualTargetKind};

    fn env_from(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    fn sample_targets() -> Vec<VirtualTarget> {
        vec![
            VirtualTarget {
                id: "host".to_string(),
                kind: VirtualTargetKind::Host,
                capability: TargetCapability::FullInspectAndClean,
                label: "Host (linux)".to_string(),
                runtime_family: "linux".to_string(),
                available: true,
                root_path: None,
                detail: "target_id=linux".to_string(),
            },
            VirtualTarget {
                id: "wsl:Ubuntu-24.04".to_string(),
                kind: VirtualTargetKind::IsolatedGuest,
                capability: TargetCapability::ProfileAndAdvisoryOnly,
                label: "WSL Guest (Ubuntu-24.04)".to_string(),
                runtime_family: "windows_wsl".to_string(),
                available: true,
                root_path: None,
                detail: "WSL distro".to_string(),
            },
            VirtualTarget {
                id: "docker:api-srv".to_string(),
                kind: VirtualTargetKind::Container,
                capability: TargetCapability::ProfileAndAdvisoryOnly,
                label: "Docker: api-srv".to_string(),
                runtime_family: "docker".to_string(),
                available: false,
                root_path: None,
                detail: "exited".to_string(),
            },
        ]
    }

    fn sample_plan() -> ExecutionPlan {
        let profile = TargetProfile {
            target_id: "linux".to_string(),
            family_tags: vec!["debian".to_string()],
            abi: "gnu".to_string(),
            init_system: Some("systemd".to_string()),
            is_immutable: false,
            privilege: PrivilegeLevel::User,
            boundary: BoundaryPosture::DirectHost,
            arch: "x86_64".to_string(),
            home_dir: PathBuf::from("/home/tester"),
            temp_dir: PathBuf::from("/tmp"),
            cache_dir: PathBuf::from("/home/tester/.cache"),
            confined_roots: Vec::new(),
            denied_prefixes: Vec::new(),
            attributes: BTreeMap::new(),
        };
        ExecutionPlan {
            schema_version: CURRENT_SCHEMA_VERSION,
            plan_id: "plan-100-0001".to_string(),
            plan_digest: "sha256:abc".to_string(),
            created_at_unix: 100,
            profile,
            max_risk_tier: RiskTier::Safe,
            candidates: vec![CleanupCandidate {
                id: "cand-0001".to_string(),
                rule_id: "common.pip.cache".to_string(),
                path: PathBuf::from("/home/tester/.cache/pip"),
                estimated_bytes: 2048,
                file_count: 2,
                risk_tier: RiskTier::Safe,
                target_kind: TargetKind::PackageCache,
                reason: "Matched pip cache".to_string(),
                reversible: true,
                advisory_only: false,
                filter: CleanupFilter::default(),
            }],
            total_estimated_bytes: 2048,
            skipped_rules: Vec::new(),
        }
    }

    #[test]
    fn detects_tray_backend_across_desktop_environment_fixtures() {
        let win_cap = TrayCapability::detect_from_env("windows", &HashMap::new());
        assert_eq!(win_cap.desktop_environment, DesktopEnvironment::Windows);
        assert_eq!(win_cap.backend, TrayBackendSupport::WindowsShellTray);
        assert!(win_cap.supported);

        let mac_cap = TrayCapability::detect_from_env("macos", &HashMap::new());
        assert_eq!(mac_cap.desktop_environment, DesktopEnvironment::MacOs);
        assert_eq!(mac_cap.backend, TrayBackendSupport::MacOsStatusBar);
        assert!(mac_cap.supported);

        let gnome_cap = TrayCapability::detect_from_env(
            "linux",
            &env_from(&[
                ("XDG_CURRENT_DESKTOP", "ubuntu:GNOME"),
                ("XDG_SESSION_TYPE", "wayland"),
                ("WAYLAND_DISPLAY", "wayland-0"),
            ]),
        );
        assert_eq!(gnome_cap.desktop_environment, DesktopEnvironment::Gnome);
        assert_eq!(gnome_cap.backend, TrayBackendSupport::LinuxStatusNotifier);
        assert!(gnome_cap.supported);
        assert!(gnome_cap.requires_appindicator_extension);

        let kde_cap = TrayCapability::detect_from_env(
            "linux",
            &env_from(&[
                ("XDG_CURRENT_DESKTOP", "KDE"),
                ("XDG_SESSION_TYPE", "x11"),
                ("DISPLAY", ":0"),
            ]),
        );
        assert_eq!(kde_cap.desktop_environment, DesktopEnvironment::Kde);
        assert_eq!(kde_cap.backend, TrayBackendSupport::LinuxStatusNotifier);
        assert!(!kde_cap.requires_appindicator_extension);

        let xfce_cap = TrayCapability::detect_from_env(
            "linux",
            &env_from(&[
                ("XDG_CURRENT_DESKTOP", "XFCE"),
                ("XDG_SESSION_TYPE", "x11"),
                ("DISPLAY", ":0"),
            ]),
        );
        assert_eq!(xfce_cap.desktop_environment, DesktopEnvironment::Xfce);
        assert_eq!(xfce_cap.backend, TrayBackendSupport::LinuxStatusNotifier);

        for (raw, expected) in [
            ("Hyprland", DesktopEnvironment::Hyprland),
            ("sway", DesktopEnvironment::Sway),
            ("i3", DesktopEnvironment::I3),
        ] {
            let cap = TrayCapability::detect_from_env(
                "linux",
                &env_from(&[
                    ("XDG_CURRENT_DESKTOP", raw),
                    ("WAYLAND_DISPLAY", "wayland-1"),
                ]),
            );
            assert_eq!(cap.desktop_environment, expected, "desktop {raw}");
            assert_eq!(cap.backend, TrayBackendSupport::LinuxStatusNotifier);
            assert!(cap.supported);
        }

        let headless_cap =
            TrayCapability::detect_from_env("linux", &env_from(&[("XDG_SESSION_TYPE", "tty")]));
        assert_eq!(
            headless_cap.desktop_environment,
            DesktopEnvironment::Headless
        );
        assert_eq!(headless_cap.backend, TrayBackendSupport::HeadlessNoTray);
        assert!(!headless_cap.supported);
    }

    #[test]
    fn generates_dynamic_tray_menu_from_targets_and_execution_plan() {
        let cap = TrayCapability::detect_from_env(
            "linux",
            &env_from(&[("XDG_CURRENT_DESKTOP", "KDE"), ("DISPLAY", ":0")]),
        );
        let targets = sample_targets();

        let idle_model = TrayMenuModel::build(cap.clone(), "host", &targets, None, None, 0);
        assert_eq!(idle_model.plan_summary, TrayPlanSummary::Idle);
        assert!(idle_model.status_label.contains("Ready (no scan yet)"));

        let plan = sample_plan();
        let active_model =
            TrayMenuModel::build(cap, "wsl:Ubuntu-24.04", &targets, Some(&plan), None, 2);
        assert!(matches!(
            active_model.plan_summary,
            TrayPlanSummary::PlanReady {
                candidate_count: 1,
                total_estimated_bytes: 2048,
                ..
            }
        ));
        assert!(active_model
            .status_label
            .contains("1 candidate(s), 2.0 KiB"));

        let actions: Vec<_> = active_model.action_items().collect();
        assert!(actions.iter().any(|(_, label, _, _, action)| {
            *action == &TrayMenuAction::OpenQuarantine && label.contains("2 items")
        }));
        assert!(actions.iter().any(|(_, _, enabled, checked, action)| {
            *action == &TrayMenuAction::SwitchTarget("wsl:Ubuntu-24.04".to_string())
                && *enabled
                && *checked
        }));
        assert!(actions.iter().any(|(_, _, enabled, checked, action)| {
            *action == &TrayMenuAction::SwitchTarget("docker:api-srv".to_string())
                && !*enabled
                && !*checked
        }));
        assert!(actions
            .iter()
            .any(|(_, _, _, _, action)| *action == &TrayMenuAction::Quit));
    }
}
