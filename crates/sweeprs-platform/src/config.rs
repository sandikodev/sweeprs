//! Single-source-of-truth OS configuration discovery, loading, and persistence.
//!
//! Resolves `config.toml` (and legacy `policy.toml` / `policy.json`) across Linux/XDG,
//! macOS, Windows, WSL, and Termux without duplicating path or parser logic in frontends.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use sweeprs_core::{
    CoreError, PolicyOverride, Result, SweeprsConfig, TargetProfile, CURRENT_SCHEMA_VERSION,
};

use crate::default_system_policy_paths_with_env;

pub(crate) fn get_env<'a>(env: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    env.get(key)
        .map(String::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

pub(crate) fn get_env_ci<'a>(env: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    env.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str().trim())
        .filter(|v| !v.is_empty())
}

fn push_config_variants(out: &mut Vec<PathBuf>, dir: PathBuf) {
    out.push(dir.join("config.toml"));
    out.push(dir.join("config.json"));
}

/// Returns the preferred per-user `config.toml` path for `profile` using process env.
#[must_use]
pub fn default_user_config_path(profile: &TargetProfile) -> PathBuf {
    let env: HashMap<String, String> = std::env::vars().collect();
    default_user_config_path_with_env(profile, &env)
}

/// Environment-parameterized variant of [`default_user_config_path`] for deterministic tests.
#[must_use]
pub fn default_user_config_path_with_env(
    profile: &TargetProfile,
    env: &HashMap<String, String>,
) -> PathBuf {
    default_user_config_path_for_target(&profile.target_id, &profile.home_dir, env)
}

/// Resolves the preferred per-user `config.toml` path from target/OS identifier and home directory.
#[must_use]
pub fn default_user_config_path_for_target(
    target_or_os: &str,
    home_dir: &Path,
    env: &HashMap<String, String>,
) -> PathBuf {
    if target_or_os.eq_ignore_ascii_case("windows_native")
        || target_or_os.eq_ignore_ascii_case("windows")
    {
        if let Some(app_data) = get_env_ci(env, "APPDATA") {
            return PathBuf::from(app_data).join("sweeprs").join("config.toml");
        }
        if !home_dir.as_os_str().is_empty() {
            return home_dir
                .join("AppData")
                .join("Roaming")
                .join("sweeprs")
                .join("config.toml");
        }
    } else if target_or_os.eq_ignore_ascii_case("mac_os")
        || target_or_os.eq_ignore_ascii_case("macos")
    {
        if let Some(xdg) = get_env(env, "XDG_CONFIG_HOME") {
            return PathBuf::from(xdg).join("sweeprs").join("config.toml");
        }
        if !home_dir.as_os_str().is_empty() {
            return home_dir
                .join("Library")
                .join("Application Support")
                .join("sweeprs")
                .join("config.toml");
        }
    } else {
        if let Some(xdg) = get_env(env, "XDG_CONFIG_HOME") {
            return PathBuf::from(xdg).join("sweeprs").join("config.toml");
        }
        if !home_dir.as_os_str().is_empty() {
            return home_dir.join(".config").join("sweeprs").join("config.toml");
        }
        if let Some(home) = get_env(env, "HOME").or_else(|| get_env(env, "USERPROFILE")) {
            return PathBuf::from(home)
                .join(".config")
                .join("sweeprs")
                .join("config.toml");
        }
    }

    std::env::temp_dir().join("sweeprs").join("config.toml")
}

/// Returns candidate universal config file paths (`config.toml` / `config.json`) in priority order.
#[must_use]
pub fn default_system_config_paths(profile: &TargetProfile) -> Vec<PathBuf> {
    let env: HashMap<String, String> = std::env::vars().collect();
    default_system_config_paths_with_env(profile, &env)
}

/// Environment-parameterized variant of [`default_system_config_paths`].
#[must_use]
pub fn default_system_config_paths_with_env(
    profile: &TargetProfile,
    env: &HashMap<String, String>,
) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    match profile.target_id.as_str() {
        "windows_native" => {
            if let Some(app_data) = get_env_ci(env, "APPDATA") {
                push_config_variants(&mut paths, PathBuf::from(app_data).join("sweeprs"));
            } else if !profile.home_dir.as_os_str().is_empty() {
                push_config_variants(
                    &mut paths,
                    profile
                        .home_dir
                        .join("AppData")
                        .join("Roaming")
                        .join("sweeprs"),
                );
            }
            if let Some(program_data) = get_env_ci(env, "PROGRAMDATA") {
                push_config_variants(&mut paths, PathBuf::from(program_data).join("sweeprs"));
            } else {
                push_config_variants(&mut paths, PathBuf::from(r"C:\ProgramData\sweeprs"));
            }
        }
        "mac_os" => {
            if let Some(xdg) = get_env(env, "XDG_CONFIG_HOME") {
                push_config_variants(&mut paths, PathBuf::from(xdg).join("sweeprs"));
            }
            if !profile.home_dir.as_os_str().is_empty() {
                push_config_variants(
                    &mut paths,
                    profile
                        .home_dir
                        .join("Library")
                        .join("Application Support")
                        .join("sweeprs"),
                );
                push_config_variants(&mut paths, profile.home_dir.join(".config").join("sweeprs"));
            }
            push_config_variants(
                &mut paths,
                PathBuf::from("/Library/Application Support/sweeprs"),
            );
            push_config_variants(&mut paths, PathBuf::from("/etc/sweeprs"));
        }
        "android" => {
            if let Some(xdg) = get_env(env, "XDG_CONFIG_HOME") {
                push_config_variants(&mut paths, PathBuf::from(xdg).join("sweeprs"));
            }
            if !profile.home_dir.as_os_str().is_empty() {
                push_config_variants(&mut paths, profile.home_dir.join(".config").join("sweeprs"));
            }
            if let Some(prefix) = get_env(env, "TERMUX_PREFIX").or_else(|| get_env(env, "PREFIX")) {
                push_config_variants(
                    &mut paths,
                    PathBuf::from(prefix).join("etc").join("sweeprs"),
                );
            }
        }
        _ => {
            if let Some(xdg) = get_env(env, "XDG_CONFIG_HOME") {
                push_config_variants(&mut paths, PathBuf::from(xdg).join("sweeprs"));
            }
            if !profile.home_dir.as_os_str().is_empty() {
                push_config_variants(&mut paths, profile.home_dir.join(".config").join("sweeprs"));
            }
            push_config_variants(&mut paths, PathBuf::from("/etc/sweeprs"));
        }
    }
    paths
}

/// Parses a `config.toml` or `config.json` file into [`SweeprsConfig`].
pub fn load_config_file(path: &Path) -> Result<SweeprsConfig> {
    let raw = fs::read_to_string(path)?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let parsed: SweeprsConfig = match ext.as_deref() {
        Some("json") => serde_json::from_str(&raw)?,
        _ => toml::from_str(&raw).map_err(|err| {
            CoreError::InvalidArgument(format!("invalid TOML config in {}: {err}", path.display()))
        })?,
    };
    if parsed.schema_version != CURRENT_SCHEMA_VERSION {
        return Err(CoreError::InvalidArgument(format!(
            "unsupported config schema_version {} in {} (expected {})",
            parsed.schema_version,
            path.display(),
            CURRENT_SCHEMA_VERSION
        )));
    }
    Ok(parsed)
}

/// Serializes [`SweeprsConfig`] as formatted TOML.
pub fn render_config_toml(config: &SweeprsConfig) -> Result<String> {
    toml::to_string_pretty(config)
        .map_err(|err| CoreError::InvalidArgument(format!("failed to serialize config: {err}")))
}

/// Persists [`SweeprsConfig`] as formatted TOML to `path`, creating parent directories.
pub fn save_config_file(path: &Path, config: &SweeprsConfig) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let body = render_config_toml(config)?;
    fs::write(path, body)?;
    Ok(())
}

/// Parses a standalone legacy `policy.toml` / `policy.json` file into [`PolicyOverride`].
pub fn load_policy_override_file(path: &Path) -> Result<PolicyOverride> {
    let raw = fs::read_to_string(path)?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let parsed: PolicyOverride = match ext.as_deref() {
        Some("json") => serde_json::from_str(&raw)?,
        _ => toml::from_str(&raw).map_err(|err| {
            CoreError::InvalidArgument(format!("invalid TOML policy in {}: {err}", path.display()))
        })?,
    };
    if parsed.schema_version != CURRENT_SCHEMA_VERSION {
        return Err(CoreError::InvalidArgument(format!(
            "unsupported policy schema_version {} in {} (expected {})",
            parsed.schema_version,
            path.display(),
            CURRENT_SCHEMA_VERSION
        )));
    }
    Ok(parsed)
}

/// Discovers and loads the effective [`SweeprsConfig`], falling back to legacy `policy.toml`
/// when `config.toml` does not exist yet.
pub fn load_effective_config(
    profile: &TargetProfile,
    explicit_config_file: Option<&Path>,
) -> Result<(PathBuf, SweeprsConfig)> {
    let env: HashMap<String, String> = std::env::vars().collect();
    load_effective_config_with_env(profile, &env, explicit_config_file)
}

/// Environment-parameterized variant of [`load_effective_config`].
pub fn load_effective_config_with_env(
    profile: &TargetProfile,
    env: &HashMap<String, String>,
    explicit_config_file: Option<&Path>,
) -> Result<(PathBuf, SweeprsConfig)> {
    if let Some(path) = explicit_config_file {
        let is_legacy_policy_name = path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
            !n.eq_ignore_ascii_case("config.toml") && !n.eq_ignore_ascii_case("config.json")
        });
        if is_legacy_policy_name {
            if let Ok(policy) = load_policy_override_file(path) {
                if policy != PolicyOverride::default() {
                    let cfg = SweeprsConfig {
                        policy,
                        ..SweeprsConfig::default()
                    };
                    return Ok((path.to_path_buf(), cfg));
                }
            }
        }
        let cfg = load_config_file(path)?;
        return Ok((path.to_path_buf(), cfg));
    }

    for candidate in default_system_config_paths_with_env(profile, env) {
        if fs::metadata(&candidate).is_ok_and(|meta| meta.is_file()) {
            let cfg = load_config_file(&candidate)?;
            return Ok((candidate, cfg));
        }
    }

    let mut cfg = SweeprsConfig::default();
    if let Some(policy) = discover_legacy_policy_only(profile, env)? {
        cfg.policy = policy;
    }
    Ok((default_user_config_path_with_env(profile, env), cfg))
}

fn discover_legacy_policy_only(
    profile: &TargetProfile,
    env: &HashMap<String, String>,
) -> Result<Option<PolicyOverride>> {
    for candidate in default_system_policy_paths_with_env(profile, env) {
        if fs::metadata(&candidate).is_ok_and(|meta| meta.is_file()) {
            return load_policy_override_file(&candidate).map(Some);
        }
    }
    Ok(None)
}

/// Discovers [`PolicyOverride`] from an explicit `--policy-file`, universal `config.toml`,
/// or legacy `policy.toml` / `policy.json`.
pub fn discover_policy_override(
    profile: &TargetProfile,
    explicit_policy_file: Option<&Path>,
) -> Result<Option<PolicyOverride>> {
    let env: HashMap<String, String> = std::env::vars().collect();
    discover_policy_override_with_env(profile, &env, explicit_policy_file)
}

/// Environment-parameterized variant of [`discover_policy_override`].
pub fn discover_policy_override_with_env(
    profile: &TargetProfile,
    env: &HashMap<String, String>,
    explicit_policy_file: Option<&Path>,
) -> Result<Option<PolicyOverride>> {
    if let Some(path) = explicit_policy_file {
        // Support passing either a standalone policy.toml or a full config.toml.
        if path.file_name().and_then(|n| n.to_str()) == Some("config.toml")
            || path.file_name().and_then(|n| n.to_str()) == Some("config.json")
        {
            return load_config_file(path).map(|c| Some(c.policy));
        }
        return load_policy_override_file(path).map(Some);
    }

    for candidate in default_system_config_paths_with_env(profile, env) {
        if fs::metadata(&candidate).is_ok_and(|meta| meta.is_file()) {
            return load_config_file(&candidate).map(|c| Some(c.policy));
        }
    }

    discover_legacy_policy_only(profile, env)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_profile(id: &str, home: &str) -> TargetProfile {
        let home_path = PathBuf::from(home);
        TargetProfile {
            target_id: id.to_string(),
            family_tags: Vec::new(),
            abi: "gnu".to_string(),
            init_system: None,
            is_immutable: false,
            privilege: sweeprs_core::PrivilegeLevel::User,
            boundary: sweeprs_core::BoundaryPosture::DirectHost,
            arch: "x86_64".to_string(),
            temp_dir: home_path.join("tmp"),
            cache_dir: home_path.join(".cache"),
            home_dir: home_path,
            confined_roots: Vec::new(),
            denied_prefixes: Vec::new(),
            attributes: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn user_config_paths_match_os_conventions() {
        let mut env = HashMap::new();
        assert_eq!(
            default_user_config_path_with_env(&test_profile("linux", "/home/dev"), &env),
            PathBuf::from("/home/dev/.config/sweeprs/config.toml")
        );
        assert_eq!(
            default_user_config_path_with_env(&test_profile("mac_os", "/Users/dev"), &env),
            PathBuf::from("/Users/dev/Library/Application Support/sweeprs/config.toml")
        );

        env.insert(
            "APPDATA".to_string(),
            r"C:\Users\dev\AppData\Roaming".to_string(),
        );
        assert_eq!(
            default_user_config_path_with_env(&test_profile("windows_native", ""), &env),
            PathBuf::from(r"C:\Users\dev\AppData\Roaming")
                .join("sweeprs")
                .join("config.toml")
        );
    }

    #[test]
    fn config_roundtrip_and_discovery_work() {
        let dir = std::env::temp_dir().join(format!("sweeprs-cfg-test-{}", std::process::id()));
        let cfg_path = dir.join("sweeprs").join("config.toml");

        let mut cfg = SweeprsConfig::default();
        cfg.general.use_quarantine = false;
        cfg.tui.show_mascot = false;
        cfg.policy.max_bytes_per_run = Some(12345);
        save_config_file(&cfg_path, &cfg).expect("save should succeed");

        let mut env = HashMap::new();
        env.insert(
            "XDG_CONFIG_HOME".to_string(),
            dir.to_string_lossy().into_owned(),
        );
        let profile = test_profile("linux", "/home/dev");
        let (found_path, loaded) =
            load_effective_config_with_env(&profile, &env, None).expect("discover should succeed");
        assert_eq!(found_path, cfg_path);
        assert!(!loaded.general.use_quarantine);
        assert!(!loaded.tui.show_mascot);
        assert_eq!(loaded.policy.max_bytes_per_run, Some(12345));

        let policy = discover_policy_override_with_env(&profile, &env, None)
            .expect("policy discover should succeed")
            .expect("policy should be present");
        assert_eq!(policy.max_bytes_per_run, Some(12345));

        let _ = fs::remove_dir_all(&dir);
    }
}
