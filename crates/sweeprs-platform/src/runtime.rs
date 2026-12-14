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

/// Options for building a host runtime (see [`build_host_runtime_for_target_with_options`]).
///
/// This is the single composition input every frontend (CLI, TUI, MCP, GUI)
/// supplies; frontends must not re-implement their own engine builders.
#[derive(Clone, Debug, Default)]
pub struct HostOptions {
    /// Virtual target spec (`"host"`, `"wsl:<distro>"`, `"path:<dir>"`, ...).
    /// `None` is equivalent to `"host"`.
    pub target_spec: Option<String>,
    /// Explicit quarantine directory; overrides config/policy and the OS default.
    pub quarantine_dir: Option<PathBuf>,
    /// Explicit universal `config.toml` or legacy `policy.toml`/`policy.json` file.
    pub config_or_policy: Option<PathBuf>,
    /// Allow traversing the WSL host bridge (`/mnt/<drive>`) for guest targets.
    pub allow_host_bridge: bool,
    /// Deterministic environment overrides for tests; `None` reads the process env.
    pub env_overrides: Option<HashMap<String, String>>,
}

impl HostOptions {
    /// Options targeting `target_spec` with otherwise-default settings.
    #[must_use]
    pub fn for_target(target_spec: impl Into<String>) -> Self {
        Self {
            target_spec: Some(target_spec.into()),
            ..Self::default()
        }
    }

    /// Resolved target spec (`"host"` when unset).
    #[must_use]
    pub fn target_spec(&self) -> &str {
        self.target_spec.as_deref().unwrap_or("host")
    }
}

/// Builds a [`DefaultCleanerEngine`] wired to [`HostPlatformAdapter::for_target_spec`],
/// universal [`SweeprsConfig`] / legacy `policy.toml` discovery, and [`QuarantineManager`].
///
/// Prefer [`build_host_runtime_for_target_with_options`] with [`HostOptions`];
/// this positional form is kept as a thin delegating wrapper for existing callers.
pub fn build_host_runtime_for_target<R: RuleProvider>(
    rules: R,
    quarantine_dir: Option<&Path>,
    explicit_config_or_policy: Option<&Path>,
    allow_host_bridge: bool,
    target_spec: &str,
    env_overrides: Option<&HashMap<String, String>>,
) -> Result<HostRuntime<R>> {
    let options = HostOptions {
        target_spec: Some(target_spec.to_string()),
        quarantine_dir: quarantine_dir.map(Path::to_path_buf),
        config_or_policy: explicit_config_or_policy.map(Path::to_path_buf),
        allow_host_bridge,
        env_overrides: env_overrides.cloned(),
    };
    build_host_runtime_for_target_with_options(rules, &options)
}

/// Builds a host runtime from [`HostOptions`] (the single frontend entry point).
///
/// # Errors
/// Returns [`sweeprs_core::CoreError`] when target detection, config loading,
/// or quarantine-manager creation fails.
pub fn build_host_runtime_for_target_with_options<R: RuleProvider>(
    rules: R,
    options: &HostOptions,
) -> Result<HostRuntime<R>> {
    let target_spec = options.target_spec();
    let env_overrides = options.env_overrides.as_ref();
    let env: HashMap<String, String> = match env_overrides {
        Some(map) => (*map).clone(),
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
        load_effective_config_with_env(&host_profile, &env, options.config_or_policy.as_deref())?;

    let mut policy_override = config.policy.clone();
    if policy_override.allow_host_bridge.is_none() && config.mcp.allow_host_bridge {
        policy_override.allow_host_bridge = Some(true);
    }

    let effective_bridge =
        options.allow_host_bridge || policy_override.allow_host_bridge.unwrap_or(false);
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
    let qdir = options
        .quarantine_dir
        .clone()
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
    let options = HostOptions {
        target_spec: Some(target_spec.to_string()),
        quarantine_dir: quarantine_dir.map(Path::to_path_buf),
        config_or_policy: explicit_config_or_policy.map(Path::to_path_buf),
        allow_host_bridge,
        env_overrides: None,
    };
    Ok(build_host_runtime_for_target_with_options(rules, &options)?.engine)
}

/// Builds only the configured [`DefaultCleanerEngine`] from [`HostOptions`].
pub fn build_host_engine_with_options<R: RuleProvider>(
    rules: R,
    options: &HostOptions,
) -> Result<DefaultCleanerEngine<HostPlatformAdapter, R>> {
    Ok(build_host_runtime_for_target_with_options(rules, options)?.engine)
}

/// Maps an engine-build [`sweeprs_core::CoreError`] to the equivalent
/// [`crate::PlatformError`] when one exists; `None` means callers should keep
/// the original core error. This is the single home for the
/// unsafe-path/platform-message mapping frontends previously copied.
#[must_use]
pub fn platform_error_for_engine_error(
    err: &sweeprs_core::CoreError,
) -> Option<crate::PlatformError> {
    match err {
        sweeprs_core::CoreError::UnsafePath { reason, .. } => {
            Some(crate::PlatformError::InvalidPath(reason.clone()))
        }
        sweeprs_core::CoreError::Platform(msg) => {
            Some(crate::PlatformError::Unsupported(msg.clone()))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_options_default_to_host_target() {
        assert_eq!(HostOptions::default().target_spec(), "host");
        assert_eq!(
            HostOptions::for_target("wsl:Ubuntu").target_spec(),
            "wsl:Ubuntu"
        );
    }

    #[test]
    fn platform_error_mapping_covers_unsafe_and_platform_errors() {
        let unsafe_err = sweeprs_core::CoreError::UnsafePath {
            path: "/etc/passwd".to_string(),
            reason: "protected".to_string(),
        };
        assert!(matches!(
            platform_error_for_engine_error(&unsafe_err),
            Some(crate::PlatformError::InvalidPath(ref reason)) if reason == "protected"
        ));
        let platform_err = sweeprs_core::CoreError::Platform("nope".to_string());
        assert!(matches!(
            platform_error_for_engine_error(&platform_err),
            Some(crate::PlatformError::Unsupported(_))
        ));
        let other = sweeprs_core::CoreError::InvalidArgument("x".to_string());
        assert!(platform_error_for_engine_error(&other).is_none());
    }
}
