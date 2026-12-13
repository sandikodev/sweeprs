//! Persisted desktop GUI preferences (`Theme`, `MenuLayout`, `Tray`, `Includes/Exclusions`)
//! modeled after CCleaner's `Settings` and `Custom Clean -> Configure` panels.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sweeprs_core::PolicyOverride;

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
    fn default() -> Self {
        Self {
            theme_mode: ThemeMode::Auto,
            menu_layout: MenuLayout::Categorized,
            landing_tab: GuiTab::HealthCheck,
            sidebar_collapsed: false,
            show_tray_icon: true,
            minimize_to_tray: true,
            compatible_rules_only: true,
            min_age_hours_temp: 24,
            skip_browser_prompt: false,
            trusted_cookie_sites: vec![
                "github.com".to_string(),
                "accounts.google.com".to_string(),
                "login.microsoftonline.com".to_string(),
            ],
            include_paths: Vec::new(),
            exclude_globs: vec!["*.lock".to_string(), "*.pid".to_string()],
            protected_paths: Vec::new(),
            schedule_enabled: false,
            schedule_interval_days: 14,
        }
    }
}

impl GuiPreferences {
    /// Resolves the default user preferences file path from process environment variables.
    #[must_use]
    pub fn default_config_path() -> PathBuf {
        let env: HashMap<String, String> = std::env::vars().collect();
        Self::default_config_path_from_env(std::env::consts::OS, &env)
    }

    /// Resolves the deterministic user preferences path from OS and environment map.
    #[must_use]
    pub fn default_config_path_from_env(os: &str, env: &HashMap<String, String>) -> PathBuf {
        if os.eq_ignore_ascii_case("windows") {
            if let Some(app_data) = env
                .get("APPDATA")
                .or_else(|| env.get("AppData"))
                .filter(|v| !v.trim().is_empty())
            {
                return PathBuf::from(app_data)
                    .join("sweeprs")
                    .join("gui-preferences.toml");
            }
        }
        if let Some(xdg) = env.get("XDG_CONFIG_HOME").filter(|v| !v.trim().is_empty()) {
            return PathBuf::from(xdg)
                .join("sweeprs")
                .join("gui-preferences.toml");
        }
        if let Some(home) = env
            .get("HOME")
            .or_else(|| env.get("USERPROFILE"))
            .filter(|v| !v.trim().is_empty())
        {
            return PathBuf::from(home)
                .join(".config")
                .join("sweeprs")
                .join("gui-preferences.toml");
        }
        std::env::temp_dir()
            .join("sweeprs")
            .join("gui-preferences.toml")
    }

    /// Loads preferences from `path`, returning defaults when the file does not exist yet.
    ///
    /// # Errors
    ///
    /// Returns [`crate::GuiError`] if reading or parsing the TOML file fails.
    pub fn load_from_path(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)?;
        toml::from_str(&raw).map_err(|err| crate::GuiError::PolicyFile {
            path: path.to_path_buf(),
            reason: format!("invalid gui preferences TOML: {err}"),
        })
    }

    /// Saves preferences cleanly as formatted TOML to `path`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::GuiError`] if parent directory creation, serialization, or write fails.
    pub fn save_to_path(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let raw = toml::to_string_pretty(self).map_err(|err| crate::GuiError::PolicyFile {
            path: path.to_path_buf(),
            reason: format!("failed to serialize gui preferences: {err}"),
        })?;
        fs::write(path, raw)?;
        Ok(())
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
                .join("gui-preferences.toml")
        );

        let dir = std::env::temp_dir().join(format!("sweeprs-pref-test-{}", std::process::id()));
        let file = dir.join("gui-preferences.toml");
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
