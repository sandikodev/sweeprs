//! Shared runtime wiring (`default_quarantine_dir`, `build_host_engine_for_target`)
//! consumed uniformly by CLI, TUI, MCP, and GUI frontends.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use sweeprs_core::{
    BoundaryPosture, DefaultCleanerEngine, QuarantineManager, Result, RuleProvider, SafetyPolicy,
    SweeprsConfig, TargetProfile,
};

use crate::config::{get_env, get_env_ci, load_effective_config_with_env};
use crate::{HostPlatformAdapter, PlatformDetector};

/// Resolves the OS-appropriate default quarantine directory for `profile`.
#[must_use]
pub fn default_quarantine_dir(profile: &TargetProfile) -> PathBuf {
    let env: HashMap<String, String> = std::env::vars().collect();
    default_quarantine_dir_with_env(profile, &env)
}

/// Environment-parameterized variant of [`default_quarantine_dir`] for deterministic tests.
#[must_use]
pub fn default_quarantine_dir_with_env(
    profile: &TargetProfile,
    env: &HashMap<String, String>,
) -> PathBuf {
    if profile.target_id == "windows_native" {
        if let Some(local_app_data) = get_env_ci(env, "LOCALAPPDATA") {
            return PathBuf::from(local_app_data)
                .join("sweeprs")
                .join("quarantine");
        }
        return profile.cache_dir.join("sweeprs").join("quarantine");
    }

    if let Some(xdg_data_home) = get_env(env, "XDG_DATA_HOME") {
        return PathBuf::from(xdg_data_home)
            .join("sweeprs")
            .join("quarantine");
    }

    profile
        .home_dir
        .join(".local")
        .join("share")
        .join("sweeprs")
        .join("quarantine")
}

/// Loaded runtime bundle returned by [`build_host_runtime_for_target`].
pub struct HostRuntime<R: RuleProvider> {
    pub engine: DefaultCleanerEngine<HostPlatformAdapter, R>,
    pub host_profile: TargetProfile,
    pub target_profile: TargetProfile,
    pub config: SweeprsConfig,
    pub config_path: PathBuf,
    pub policy: SafetyPolicy,
    pub quarantine_dir: PathBuf,
}

/// Builds a [`DefaultCleanerEngine`] wired to [`HostPlatformAdapter::for_target_spec`],
/// universal [`SweeprsConfig`] / legacy `policy.toml` discovery, and [`QuarantineManager`].
pub fn build_host_runtime_for_target<R: RuleProvider>(
    rules: R,
    quarantine_dir: Option<&Path>,
    explicit_config_or_policy: Option<&Path>,
    allow_host_bridge: bool,
    target_spec: &str,
    env_overrides: Option<&HashMap<String, String>>,
) -> Result<HostRuntime<R>> {
    let env: HashMap<String, String> = match env_overrides {
        Some(map) => map.clone(),
        None => std::env::vars().collect(),
    };

    let base_adapter = match env_overrides {
        Some(_) => HostPlatformAdapter::for_target_spec_with_env(target_spec, env.clone())
            .map_err(crate::to_core_error)?,
        None => HostPlatformAdapter::for_target_spec(target_spec).map_err(crate::to_core_error)?,
    };
    let host_profile = match env_overrides {
        Some(_) => PlatformDetector::with_env(env.clone())
            .detect_profile()
            .map_err(crate::to_core_error)?,
        None => PlatformDetector::new()
            .detect_profile()
            .map_err(crate::to_core_error)?,
    };

    let (config_path, config) =
        load_effective_config_with_env(&host_profile, &env, explicit_config_or_policy)?;

    let mut policy_override = config.policy.clone();
    if policy_override.allow_host_bridge.is_none() && config.mcp.allow_host_bridge {
        policy_override.allow_host_bridge = Some(true);
    }

    let effective_bridge = allow_host_bridge || policy_override.allow_host_bridge.unwrap_or(false);
    let platform = base_adapter.with_wsl_host_bridge(effective_bridge);
    let target_profile = sweeprs_core::PlatformAdapter::detect_profile(&platform)?;

    let mut policy = SafetyPolicy::default_for(&target_profile).with_override(&policy_override);
    if effective_bridge {
        policy.allow_host_bridge = true;
    }

    let quarantine_profile = match target_profile.boundary {
        BoundaryPosture::Container | BoundaryPosture::IsolatedGuest => &host_profile,
        _ => &target_profile,
    };
    let qdir = quarantine_dir
        .map(Path::to_path_buf)
        .or_else(|| policy_override.quarantine_dir.clone())
        .unwrap_or_else(|| default_quarantine_dir_with_env(quarantine_profile, &env));

    let quarantine = match policy_override.quarantine_max_total_bytes {
        Some(limit) => QuarantineManager::new_with_budget(&qdir, limit)?,
        None => QuarantineManager::new(&qdir)?,
    };

    let engine = DefaultCleanerEngine::with_policy(platform, rules, quarantine, policy.clone());

    Ok(HostRuntime {
        engine,
        host_profile,
        target_profile,
        config,
        config_path,
        policy,
        quarantine_dir: qdir,
    })
}

/// Convenience wrapper returning only the configured [`DefaultCleanerEngine`].
pub fn build_host_engine_for_target<R: RuleProvider>(
    rules: R,
    quarantine_dir: Option<&Path>,
    explicit_config_or_policy: Option<&Path>,
    allow_host_bridge: bool,
    target_spec: &str,
) -> Result<DefaultCleanerEngine<HostPlatformAdapter, R>> {
    Ok(build_host_runtime_for_target(
        rules,
        quarantine_dir,
        explicit_config_or_policy,
        allow_host_bridge,
        target_spec,
        None,
    )?
    .engine)
}
