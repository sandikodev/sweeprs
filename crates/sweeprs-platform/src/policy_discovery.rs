//! User and system `policy.toml` / `policy.json` candidate path discovery.

use std::collections::HashMap;
use std::path::PathBuf;

use sweeprs_core::TargetProfile;

use crate::android;

/// Returns candidate user and system policy override file paths (`policy.toml` / `policy.json`)
/// in priority order for `profile`.
pub fn default_system_policy_paths(profile: &TargetProfile) -> Vec<PathBuf> {
    let env: HashMap<String, String> = std::env::vars().collect();
    default_system_policy_paths_with_env(profile, &env)
}

/// Environment-parameterized variant of [`default_system_policy_paths`] for deterministic testing.
pub fn default_system_policy_paths_with_env(
    profile: &TargetProfile,
    env: &HashMap<String, String>,
) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let get_env = |key: &str| -> Option<&str> {
        env.get(key)
            .map(String::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
    };
    let get_env_ci = |key: &str| -> Option<&str> {
        env.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str().trim())
            .filter(|v| !v.is_empty())
    };

    match profile.target_id.as_str() {
        "windows_native" => {
            if let Some(app_data) = get_env_ci("APPDATA") {
                push_policy_variants(&mut paths, PathBuf::from(app_data).join("sweeprs"));
            } else if !profile.home_dir.as_os_str().is_empty() {
                push_policy_variants(
                    &mut paths,
                    profile
                        .home_dir
                        .join("AppData")
                        .join("Roaming")
                        .join("sweeprs"),
                );
            }

            if let Some(program_data) = get_env_ci("PROGRAMDATA") {
                push_policy_variants(&mut paths, PathBuf::from(program_data).join("sweeprs"));
            } else {
                push_policy_variants(&mut paths, PathBuf::from(r"C:\ProgramData\sweeprs"));
            }
        }
        "mac_os" => {
            if let Some(xdg) = get_env("XDG_CONFIG_HOME") {
                push_policy_variants(&mut paths, PathBuf::from(xdg).join("sweeprs"));
            }
            if !profile.home_dir.as_os_str().is_empty() {
                push_policy_variants(
                    &mut paths,
                    profile
                        .home_dir
                        .join("Library")
                        .join("Application Support")
                        .join("sweeprs"),
                );
                push_policy_variants(&mut paths, profile.home_dir.join(".config").join("sweeprs"));
            }
            push_policy_variants(
                &mut paths,
                PathBuf::from("/Library/Application Support/sweeprs"),
            );
            push_policy_variants(&mut paths, PathBuf::from("/etc/sweeprs"));
        }
        "android" => {
            if let Some(xdg) = get_env("XDG_CONFIG_HOME") {
                push_policy_variants(&mut paths, PathBuf::from(xdg).join("sweeprs"));
            }
            if !profile.home_dir.as_os_str().is_empty() {
                push_policy_variants(&mut paths, profile.home_dir.join(".config").join("sweeprs"));
            }
            if let Some(prefix) = android::termux_prefix_from_profile(profile) {
                push_policy_variants(&mut paths, prefix.join("etc").join("sweeprs"));
            }
        }
        _ => {
            if let Some(xdg) = get_env("XDG_CONFIG_HOME") {
                push_policy_variants(&mut paths, PathBuf::from(xdg).join("sweeprs"));
            }
            if !profile.home_dir.as_os_str().is_empty() {
                push_policy_variants(&mut paths, profile.home_dir.join(".config").join("sweeprs"));
            }
            push_policy_variants(&mut paths, PathBuf::from("/etc/sweeprs"));
        }
    }

    paths
}

fn push_policy_variants(out: &mut Vec<PathBuf>, dir: PathBuf) {
    if dir.as_os_str().is_empty() {
        return;
    }
    for name in ["policy.toml", "policy.json"] {
        let candidate = dir.join(name);
        if !out.contains(&candidate) {
            out.push(candidate);
        }
    }
}
