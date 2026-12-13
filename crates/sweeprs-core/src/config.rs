//! Universal configuration schema (`SweeprsConfig`) shared across CLI, TUI, GUI, and MCP.
//!
//! This module defines pure, vendor-free `serde` data contracts (`schema_version = 1`).
//! OS-native path discovery and TOML/JSON file I/O live in `sweeprs-platform`.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::model::{default_schema_version, RiskTier, CURRENT_SCHEMA_VERSION};
use crate::policy::PolicyOverride;

/// Universal configuration document (`config.toml`) shared by all `sweeprs` frontends.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SweeprsConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub general: GeneralConfig,
    pub policy: PolicyOverride,
    pub cli: CliConfig,
    pub tui: TuiConfig,
    pub mcp: McpConfig,
    pub gui: GuiConfig,
}

impl Default for SweeprsConfig {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            general: GeneralConfig::default(),
            policy: PolicyOverride::default(),
            cli: CliConfig::default(),
            tui: TuiConfig::default(),
            mcp: McpConfig::default(),
            gui: GuiConfig::default(),
        }
    }
}

/// Cross-frontend cleanup defaults (`[general]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneralConfig {
    pub default_target: String,
    pub use_quarantine: bool,
    pub quarantine_prune_days: u32,
    pub compatible_rules_only: bool,
    pub min_age_hours_temp: u64,
    pub include_hidden: bool,
    pub include_paths: Vec<PathBuf>,
    pub exclude_globs: Vec<String>,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            default_target: "host".to_string(),
            use_quarantine: true,
            quarantine_prune_days: 14,
            compatible_rules_only: true,
            min_age_hours_temp: 24,
            include_hidden: false,
            include_paths: Vec::new(),
            exclude_globs: vec!["*.lock".to_string(), "*.pid".to_string()],
        }
    }
}

/// Output format preference for CLI commands (`[cli]`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliOutputFormat {
    #[default]
    Human,
    Json,
    Jsonl,
}

/// Terminal color preference (`[cli]`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColorPreference {
    #[default]
    Auto,
    Always,
    Never,
}

/// CLI-specific defaults (`[cli]`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CliConfig {
    pub default_format: CliOutputFormat,
    pub color: ColorPreference,
}

/// Terminal UI renderer mode (`[tui]`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TuiRendererMode {
    #[default]
    Auto,
    Ansi,
    Plain,
}

/// Interactive terminal UI defaults (`[tui]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TuiConfig {
    pub renderer: TuiRendererMode,
    pub show_mascot: bool,
    pub default_panel: String,
}

impl Default for TuiConfig {
    fn default() -> Self {
        Self {
            renderer: TuiRendererMode::Auto,
            show_mascot: true,
            default_panel: "candidates".to_string(),
        }
    }
}

/// MCP server defaults (`[mcp]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct McpConfig {
    pub allow_host_bridge: bool,
    pub default_max_risk: RiskTier,
    pub log_events_to_stderr: bool,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            allow_host_bridge: false,
            default_max_risk: RiskTier::Safe,
            log_events_to_stderr: true,
        }
    }
}

/// Desktop GUI appearance and background status preferences (`[gui]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GuiConfig {
    pub theme_mode: String,
    pub menu_layout: String,
    pub landing_tab: String,
    pub sidebar_collapsed: bool,
    pub show_status_indicator: bool,
    pub minimize_to_background: bool,
    pub skip_browser_prompt: bool,
    pub trusted_cookie_sites: Vec<String>,
    pub schedule_enabled: bool,
    pub schedule_interval_days: u32,
}

impl Default for GuiConfig {
    fn default() -> Self {
        Self {
            theme_mode: "auto".to_string(),
            menu_layout: "categorized".to_string(),
            landing_tab: "health_check".to_string(),
            sidebar_collapsed: false,
            show_status_indicator: true,
            minimize_to_background: true,
            skip_browser_prompt: false,
            trusted_cookie_sites: vec![
                "github.com".to_string(),
                "accounts.google.com".to_string(),
                "login.microsoftonline.com".to_string(),
            ],
            schedule_enabled: false,
            schedule_interval_days: 14,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sweeprs_config_roundtrips_json_with_defaults() {
        let cfg = SweeprsConfig::default();
        assert_eq!(cfg.schema_version, CURRENT_SCHEMA_VERSION);
        assert!(cfg.general.use_quarantine);
        assert!(cfg.tui.show_mascot);

        let json = serde_json::to_string_pretty(&cfg).expect("config should serialize");
        let parsed: SweeprsConfig = serde_json::from_str(&json).expect("config should deserialize");
        assert_eq!(parsed, cfg);
    }

    #[test]
    fn partial_config_populates_defaults() {
        let parsed: SweeprsConfig = serde_json::from_str(r#"{"general":{"use_quarantine":false}}"#)
            .expect("partial config should parse");
        assert!(!parsed.general.use_quarantine);
        assert_eq!(parsed.general.quarantine_prune_days, 14);
        assert_eq!(parsed.cli.default_format, CliOutputFormat::Human);
    }
}
