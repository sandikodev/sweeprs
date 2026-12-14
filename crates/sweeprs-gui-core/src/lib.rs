//! `sweeprs-gui-core` — Framework-agnostic desktop GUI controller, bootstrap DTOs,
//! tab catalog grouping, and cross-desktop-environment tray modeling for `sweeprs`.
//!
//! All rule evaluation, policy guardrails, quarantine staging, and target boundary checks
//! remain strictly in `sweeprs-core`, `sweeprs-rules`, and `sweeprs-platform`.

pub mod controller;
pub mod design_tokens;
pub mod preferences;
pub mod tray;

pub use sweeprs_platform::{duplicates, inspector};

use std::fmt;

use serde::{Deserialize, Serialize};

pub use controller::{
    group_catalog_for_tab, GuiAppController, GuiBootstrap, GuiError, GuiLaunchConfig, Result,
};
pub use duplicates::{DuplicateFileEntry, DuplicateGroup, DuplicateReport, DuplicateScanRequest};
pub use inspector::{
    detect_running_browsers, inspect_startup_and_apps, toggle_xdg_autostart_entry,
    InstalledAppEntry, RunningProgram, StartupCategory, StartupEntry, SystemInspectionSnapshot,
};
pub use preferences::{GuiPreferences, MenuLayout, ThemeMode};
pub use tray::{
    format_bytes, DesktopEnvironment, TrayBackendSupport, TrayCapability, TrayMenuAction,
    TrayMenuItem, TrayMenuModel, TrayPlanSummary,
};

/// Top-level navigation tabs surfaced by the `sweeprs` desktop GUI.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuiTab {
    HealthCheck,
    CustomClean,
    DiskAnalyzer,
    DuplicateFinder,
    StartupAndApps,
    Quarantine,
    VirtualTargets,
    Settings,
}

impl GuiTab {
    /// Ordered list of all GUI navigation tabs.
    pub const ALL: [Self; 8] = [
        Self::HealthCheck,
        Self::CustomClean,
        Self::DiskAnalyzer,
        Self::DuplicateFinder,
        Self::StartupAndApps,
        Self::Quarantine,
        Self::VirtualTargets,
        Self::Settings,
    ];

    /// Returns the `snake_case` wire identifier for this tab.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HealthCheck => "health_check",
            Self::CustomClean => "custom_clean",
            Self::DiskAnalyzer => "disk_analyzer",
            Self::DuplicateFinder => "duplicate_finder",
            Self::StartupAndApps => "startup_and_apps",
            Self::Quarantine => "quarantine",
            Self::VirtualTargets => "virtual_targets",
            Self::Settings => "settings",
        }
    }

    /// Returns the human-readable tab heading.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::HealthCheck => "Health Check",
            Self::CustomClean => "Custom Clean",
            Self::DiskAnalyzer => "Disk Analyzer",
            Self::DuplicateFinder => "Duplicate Finder",
            Self::StartupAndApps => "Startup & Apps",
            Self::Quarantine => "Quarantine",
            Self::VirtualTargets => "Virtual Targets",
            Self::Settings => "Settings",
        }
    }
}

impl fmt::Display for GuiTab {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gui_tab_roundtrips_snake_case_json() {
        for tab in GuiTab::ALL {
            let json = serde_json::to_string(&tab).expect("tab should serialize");
            let parsed: GuiTab = serde_json::from_str(&json).expect("tab should deserialize");
            assert_eq!(parsed, tab);
            assert_eq!(json, format!("\"{}\"", tab.as_str()));
        }
    }
}
