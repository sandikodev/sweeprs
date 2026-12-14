//! Persisted desktop GUI preferences (`Theme`, `MenuLayout`, `Tray`, `Includes/Exclusions`)
//! modeled after CCleaner's `Settings` and `Custom Clean -> Configure` panels.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sweeprs_core::{PolicyOverride, SweeprsConfig};
use sweeprs_platform::config::{
    default_user_config_path_for_target, load_config_file, save_config_file,
};

use crate::{GuiTab, Result};

/// Color appearance preference matching CCleaner's General -> Theme cards.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    #[default]
    Auto,
    Light,
    Dark,
}

/// Sidebar navigation structure matching CCleaner's Settings -> Menu choice.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MenuLayout {
    #[default]
    Categorized,
    Flat,
}

impl FromStr for ThemeMode {
    type Err = GuiPreferencesError;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "light" => Ok(Self::Light),
            "dark" => Ok(Self::Dark),
            _ => Ok(Self::Auto),
        }
    }
}

impl FromStr for MenuLayout {
    type Err = GuiPreferencesError;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "flat" => Ok(Self::Flat),
            _ => Ok(Self::Categorized),
        }
    }
}

/// Error returned when parsing a GUI preference value from its `config.toml` string form.
#[derive(Debug)]
pub struct GuiPreferencesError;

impl std::fmt::Display for GuiPreferencesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid GUI preference value")
    }
}

impl std::error::Error for GuiPreferencesError {}

/// Persisted GUI preferences stored under user config (`sweeprs/gui-preferences.toml`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GuiPreferences {
    pub theme_mode: ThemeMode,
    pub menu_layout: MenuLayout,
    pub landing_tab: GuiTab,
    pub sidebar_collapsed: bool,
    pub show_tray_icon: bool,
    pub minimize_to_tray: bool,
    pub use_quarantine: bool,
    pub compatible_rules_only: bool,
    pub min_age_hours_temp: u64,
    pub skip_browser_prompt: bool,
    pub trusted_cookie_sites: Vec<String>,
    pub include_paths: Vec<PathBuf>,
    pub exclude_globs: Vec<String>,
    pub protected_paths: Vec<PathBuf>,
    pub schedule_enabled: bool,
    pub schedule_interval_days: u32,
}

impl Default for GuiPreferences {
    /// Defaults derive from [`SweeprsConfig::default()`] so universal defaults
    /// (trusted sites, exclusions, schedule, ...) are defined exactly once.
    fn default() -> Self {
        Self::from_sweeprs_config(&SweeprsConfig::default())
    }
}

impl GuiPreferences {
    /// Resolves the default user preferences file path from process environment variables.
    #[must_use]
    pub fn default_config_path() -> PathBuf {
        let env: HashMap<String, String> = std::env::vars().collect();
        Self::default_config_path_from_env(std::env::consts::OS, &env)
    }

    /// Resolves the deterministic user config path (`config.toml`) from OS and environment map.
    #[must_use]
    pub fn default_config_path_from_env(os: &str, env: &HashMap<String, String>) -> PathBuf {
        let home_dir = env
            .get("HOME")
            .or_else(|| env.get("USERPROFILE"))
            .map(PathBuf::from)
            .unwrap_or_default();
        default_user_config_path_for_target(os, &home_dir, env)
    }

    /// Maps a [`SweeprsConfig`] into [`GuiPreferences`].
    #[must_use]
    pub fn from_sweeprs_config(cfg: &SweeprsConfig) -> Self {
        let theme_mode = ThemeMode::from_str(&cfg.gui.theme_mode).unwrap_or_default();
        let menu_layout = MenuLayout::from_str(&cfg.gui.menu_layout).unwrap_or_default();
        let landing_tab = match cfg.gui.landing_tab.as_str() {
            "custom_clean" => GuiTab::CustomClean,
            "disk_analyzer" => GuiTab::DiskAnalyzer,
            "duplicate_finder" => GuiTab::DuplicateFinder,
            "startup_and_apps" => GuiTab::StartupAndApps,
            "quarantine" => GuiTab::Quarantine,
            "virtual_targets" => GuiTab::VirtualTargets,
            "settings" => GuiTab::Settings,
            _ => GuiTab::HealthCheck,
        };
        Self {
            theme_mode,
            menu_layout,
            landing_tab,
            sidebar_collapsed: cfg.gui.sidebar_collapsed,
            show_tray_icon: cfg.gui.show_status_indicator,
            minimize_to_tray: cfg.gui.minimize_to_background,
            use_quarantine: cfg.general.use_quarantine,
            compatible_rules_only: cfg.general.compatible_rules_only,
            min_age_hours_temp: cfg.general.min_age_hours_temp,
            skip_browser_prompt: cfg.gui.skip_browser_prompt,
            trusted_cookie_sites: cfg.gui.trusted_cookie_sites.clone(),
            include_paths: cfg.general.include_paths.clone(),
            exclude_globs: cfg.general.exclude_globs.clone(),
            protected_paths: cfg.policy.extra_protected_prefixes.clone(),
            schedule_enabled: cfg.gui.schedule_enabled,
            schedule_interval_days: cfg.gui.schedule_interval_days,
        }
    }

    /// Applies these preferences into an existing [`SweeprsConfig`], preserving CLI/TUI/MCP sections.
    pub fn apply_to_sweeprs_config(&self, cfg: &mut SweeprsConfig) {
        cfg.general.use_quarantine = self.use_quarantine;
        cfg.general.compatible_rules_only = self.compatible_rules_only;
        cfg.general.min_age_hours_temp = self.min_age_hours_temp;
        cfg.general.include_paths = self.include_paths.clone();
        cfg.general.exclude_globs = self.exclude_globs.clone();
        cfg.policy.extra_protected_prefixes = self.protected_paths.clone();

        cfg.gui.theme_mode = match self.theme_mode {
            ThemeMode::Auto => "auto",
            ThemeMode::Light => "light",
            ThemeMode::Dark => "dark",
        }
        .to_string();
        cfg.gui.menu_layout = match self.menu_layout {
            MenuLayout::Categorized => "categorized",
            MenuLayout::Flat => "flat",
        }
        .to_string();
        cfg.gui.landing_tab = self.landing_tab.as_str().to_string();
        cfg.gui.sidebar_collapsed = self.sidebar_collapsed;
        cfg.gui.show_status_indicator = self.show_tray_icon;
        cfg.gui.minimize_to_background = self.minimize_to_tray;
        cfg.gui.skip_browser_prompt = self.skip_browser_prompt;
        cfg.gui.trusted_cookie_sites = self.trusted_cookie_sites.clone();
        cfg.gui.schedule_enabled = self.schedule_enabled;
        cfg.gui.schedule_interval_days = self.schedule_interval_days;
    }

    /// Loads preferences from universal `config.toml` (or legacy `gui-preferences.toml`),
    /// returning defaults when neither file exists yet.
    ///
    /// # Errors
    ///
    /// Returns [`crate::GuiError`] if reading or parsing the TOML file fails.
    pub fn load_from_path(path: &Path) -> Result<Self> {
        if path.exists() {
            if let Ok(cfg) = load_config_file(path) {
                return Ok(Self::from_sweeprs_config(&cfg));
            }
            let raw = fs::read_to_string(path)?;
            return toml::from_str(&raw).map_err(|err| crate::GuiError::PolicyFile {
                path: path.to_path_buf(),
                reason: format!("invalid preferences TOML: {err}"),
            });
        }
        if let Some(legacy_path) = path.parent().map(|d| d.join("gui-preferences.toml")) {
            if legacy_path.exists() {
                let raw = fs::read_to_string(&legacy_path)?;
                return toml::from_str(&raw).map_err(|err| crate::GuiError::PolicyFile {
                    path: legacy_path,
                    reason: format!("invalid legacy gui preferences TOML: {err}"),
                });
            }
        }
        Ok(Self::default())
    }

    /// Saves preferences into the universal `config.toml`, preserving non-GUI sections.
    ///
    /// # Errors
    ///
    /// Returns [`crate::GuiError`] if parent directory creation, serialization, or write fails.
    pub fn save_to_path(&self, path: &Path) -> Result<()> {
        let mut cfg = if path.exists() {
            load_config_file(path).unwrap_or_default()
        } else {
            SweeprsConfig::default()
        };
        self.apply_to_sweeprs_config(&mut cfg);
        save_config_file(path, &cfg).map_err(|err| crate::GuiError::PolicyFile {
            path: path.to_path_buf(),
            reason: err.to_string(),
        })
    }

    /// Converts user-configured protected paths into a [`PolicyOverride`] fragment.
    #[must_use]
    pub fn to_policy_override(&self) -> PolicyOverride {
        PolicyOverride {
            extra_protected_prefixes: self.protected_paths.clone(),
            ..PolicyOverride::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preferences_roundtrip_toml_and_default_paths() {
        let mut win_env = HashMap::new();
        win_env.insert(
            "APPDATA".to_string(),
            r"C:\Users\dev\AppData\Roaming".into(),
        );
        assert_eq!(
            GuiPreferences::default_config_path_from_env("windows", &win_env),
            PathBuf::from(r"C:\Users\dev\AppData\Roaming")
                .join("sweeprs")
                .join("config.toml")
        );

        let mut mac_env = HashMap::new();
        mac_env.insert("HOME".to_string(), "/Users/dev".into());
        assert_eq!(
            GuiPreferences::default_config_path_from_env("macos", &mac_env),
            PathBuf::from("/Users/dev/Library/Application Support/sweeprs/config.toml")
        );

        let mut linux_env = HashMap::new();
        linux_env.insert("HOME".to_string(), "/home/dev".into());
        assert_eq!(
            GuiPreferences::default_config_path_from_env("linux", &linux_env),
            PathBuf::from("/home/dev/.config/sweeprs/config.toml")
        );

        let dir = std::env::temp_dir().join(format!("sweeprs-pref-test-{}", std::process::id()));
        let file = dir.join("config.toml");
        let prefs = GuiPreferences {
            theme_mode: ThemeMode::Dark,
            menu_layout: MenuLayout::Flat,
            landing_tab: GuiTab::CustomClean,
            schedule_enabled: true,
            protected_paths: vec![PathBuf::from("/opt/keep-safe")],
            ..GuiPreferences::default()
        };
        prefs.save_to_path(&file).unwrap();
        let loaded = GuiPreferences::load_from_path(&file).unwrap();
        assert_eq!(loaded, prefs);
        assert_eq!(
            loaded.to_policy_override().extra_protected_prefixes,
            vec![PathBuf::from("/opt/keep-safe")]
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
