//! macOS platform detection, user cache/log/Homebrew resolution, TCC privacy
//! boundary enforcement, and APFS/Time Machine snapshot advisories.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use sweeprs_core::{BoundaryPosture, PrivilegeLevel, TargetProfile};

use crate::{PlatformError, PlatformWarning, Result, WarningSeverity};

/// System Integrity Protection (SIP) roots on macOS that must never be mutated.
pub const SIP_PROTECTED_ROOTS: &[&str] = &["/System", "/usr", "/bin", "/sbin"];

/// Relative paths under `$HOME` protected by macOS Transparency, Consent, and
/// Control (TCC) or containing private user data that `sweeprs` must never scan.
pub const TCC_PROTECTED_SUBPATHS: &[&str] = &[
    "Library/Mail",
    "Pictures/Photos Library.photoslibrary",
    "Library/Photos",
    "Library/Messages",
    "Library/Safari",
    "Library/Containers/com.apple.Safari",
    "Library/Calendars",
    "Library/Contacts",
    "Library/Reminders",
    "Library/Notes",
    "Desktop",
    "Documents",
    "Downloads",
];

/// Resolved macOS user-space cache, log, and developer directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacOsPaths {
    pub home_dir: PathBuf,
    pub temp_dir: PathBuf,
    pub library_caches: PathBuf,
    pub library_logs: PathBuf,
    pub homebrew_cache: PathBuf,
    pub homebrew_cache_from_env: bool,
    pub xcode_derived_data: PathBuf,
}

/// Resolves macOS user directories (`~/Library/Caches`, `~/Library/Logs`,
/// `~/Library/Developer/Xcode/DerivedData`, and Homebrew cache hints) from `env`.
pub fn resolve_macos_paths(env: &HashMap<String, String>) -> MacOsPaths {
    let home_dir = env
        .get("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/Users/unknown"));

    let temp_dir = env
        .get("TMPDIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"));

    let library_caches = home_dir.join("Library").join("Caches");
    let library_logs = home_dir.join("Library").join("Logs");
    let xcode_derived_data = home_dir
        .join("Library")
        .join("Developer")
        .join("Xcode")
        .join("DerivedData");

    let env_brew = env.get("HOMEBREW_CACHE").filter(|v| !v.is_empty());
    let (homebrew_cache, homebrew_cache_from_env) = match env_brew {
        Some(custom) => (PathBuf::from(custom), true),
        None => (library_caches.join("Homebrew"), false),
    };

    MacOsPaths {
        home_dir,
        temp_dir,
        library_caches,
        library_logs,
        homebrew_cache,
        homebrew_cache_from_env,
        xcode_derived_data,
    }
}

/// Returns `true` if `path` falls inside any macOS TCC-protected prefix under `home_dir`.
///
/// Comparison is case-insensitive on relative path segments to account for
/// default case-insensitive APFS volumes.
pub fn is_tcc_protected(path: &Path, home_dir: &Path) -> bool {
    let Ok(rel) = path.strip_prefix(home_dir) else {
        // Also guard against unexpanded `~/` templates passed before expansion.
        let raw = path.to_string_lossy();
        let trimmed = raw
            .strip_prefix("~/")
            .or_else(|| raw.strip_prefix("$HOME/"))
            .or_else(|| raw.strip_prefix("${HOME}/"));
        if let Some(rel_str) = trimmed {
            return matches_tcc_subpath(rel_str);
        }
        return false;
    };

    let rel_str = rel.to_string_lossy().replace('\\', "/");
    matches_tcc_subpath(&rel_str)
}

fn matches_tcc_subpath(rel_posix: &str) -> bool {
    let norm = rel_posix.trim_start_matches('/').to_ascii_lowercase();
    TCC_PROTECTED_SUBPATHS.iter().any(|protected| {
        let prot_lower = protected.to_ascii_lowercase();
        norm == prot_lower || norm.starts_with(&format!("{prot_lower}/"))
    })
}

/// Checks whether `path` targets a SIP-protected macOS system root.
pub fn is_sip_protected_root(path: &Path) -> bool {
    SIP_PROTECTED_ROOTS
        .iter()
        .any(|root| path == Path::new(root) || path.starts_with(Path::new(root)))
}

/// Expands macOS rule path templates (`$HOME`, `${HOME}`, `~`, `$TMPDIR`,
/// `$HOMEBREW_CACHE`, `$XDG_CACHE_HOME`) while blocking TCC-protected locations.
pub fn expand_macos_placeholder(
    template: &str,
    profile: &TargetProfile,
    env: &HashMap<String, String>,
) -> Result<PathBuf> {
    let paths = resolve_macos_paths(env);
    let expanded = if let Some(rest) = template.strip_prefix("${HOMEBREW_CACHE}") {
        join_suffix(&paths.homebrew_cache, rest)
    } else if let Some(rest) = template.strip_prefix("$HOMEBREW_CACHE") {
        join_suffix(&paths.homebrew_cache, rest)
    } else {
        crate::expand_common_unix_tokens(template, profile)?
    };

    if is_tcc_protected(&expanded, &profile.home_dir) {
        return Err(PlatformError::BoundaryViolation(format!(
            "refusing macOS TCC-protected path: {}",
            expanded.display()
        )));
    }
    if is_sip_protected_root(&expanded) {
        return Err(PlatformError::BoundaryViolation(format!(
            "refusing macOS SIP-protected system path: {}",
            expanded.display()
        )));
    }

    Ok(expanded)
}

fn join_suffix(base: &Path, rest: &str) -> PathBuf {
    let trimmed = rest.trim_start_matches('/');
    if trimmed.is_empty() {
        base.to_path_buf()
    } else {
        base.join(trimmed)
    }
}

/// Emits APFS/Time Machine snapshot advisories, TCC boundary notices, and
/// Homebrew cache location hints for macOS hosts.
pub fn macos_boundary_warnings(
    paths: &MacOsPaths,
    local_snapshots_present: Option<bool>,
) -> Vec<PlatformWarning> {
    let tm_detail = match local_snapshots_present {
        Some(true) => "Local Time Machine APFS snapshots appear active; unlinking large caches (such as Xcode DerivedData or Homebrew) may retain blocks until snapshots expire or are thinned.",
        Some(false) | None => "On APFS volumes with local Time Machine snapshots enabled, unlinking large directories may not immediately reclaim disk space until snapshots expire or are thinned.",
    };

    let brew_source = if paths.homebrew_cache_from_env {
        "HOMEBREW_CACHE environment override"
    } else {
        "default macOS Homebrew cache path"
    };

    vec![
        PlatformWarning {
            code: "macos_apfs_time_machine".to_string(),
            severity: WarningSeverity::Advisory,
            message: tm_detail.to_string(),
            guidance: Some("Inspect snapshots via `tmutil listlocalsnapshots /` if free space does not increase immediately after cleanup.".to_string()),
        },
        PlatformWarning {
            code: "macos_tcc_boundary".to_string(),
            severity: WarningSeverity::Info,
            message: "TCC-protected user directories (Mail, Photos, Messages, Safari, Calendars, Contacts, Reminders, Notes, Desktop, Documents, Downloads) are hard-blocked.".to_string(),
            guidance: Some("Target only ~/Library/Caches, ~/Library/Logs, and explicit developer artifact directories.".to_string()),
        },
        PlatformWarning {
            code: "macos_homebrew_cache_hint".to_string(),
            severity: WarningSeverity::Info,
            message: format!(
                "Resolved Homebrew cache ({brew_source}): {}",
                paths.homebrew_cache.display()
            ),
            guidance: None,
        },
    ]
}

/// Builds a macOS [`TargetProfile`] from an environment map and optional privilege hint.
pub fn build_profile_from_env(
    env: &HashMap<String, String>,
    is_root: bool,
    arch: &str,
) -> TargetProfile {
    let paths = resolve_macos_paths(env);
    let mut denied_prefixes: Vec<PathBuf> = SIP_PROTECTED_ROOTS.iter().map(PathBuf::from).collect();
    for subpath in TCC_PROTECTED_SUBPATHS {
        denied_prefixes.push(paths.home_dir.join(subpath));
    }

    TargetProfile {
        target_id: "mac_os".to_string(),
        family_tags: vec!["macos".to_string(), "darwin".to_string()],
        abi: "system".to_string(),
        init_system: Some("launchd".to_string()),
        is_immutable: false,
        privilege: if is_root {
            PrivilegeLevel::Root
        } else {
            PrivilegeLevel::User
        },
        boundary: BoundaryPosture::DirectHost,
        arch: arch.to_string(),
        home_dir: paths.home_dir,
        temp_dir: paths.temp_dir,
        cache_dir: paths.library_caches,
        confined_roots: Vec::new(),
        denied_prefixes,
        attributes: BTreeMap::new(),
    }
}

/// Detects the live macOS [`TargetProfile`].
pub fn detect_profile(env: &HashMap<String, String>) -> TargetProfile {
    let is_root = env.get("EUID").map(String::as_str) == Some("0")
        || env.get("UID").map(String::as_str) == Some("0");
    build_profile_from_env(env, is_root, std::env::consts::ARCH)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac_env() -> HashMap<String, String> {
        let mut env = HashMap::new();
        env.insert("HOME".to_string(), "/Users/dev".to_string());
        env.insert("TMPDIR".to_string(), "/var/folders/xx/abc/T/".to_string());
        env
    }

    #[test]
    fn resolves_library_caches_logs_and_default_homebrew() {
        let paths = resolve_macos_paths(&mac_env());
        assert_eq!(
            paths.library_caches,
            PathBuf::from("/Users/dev/Library/Caches")
        );
        assert_eq!(paths.library_logs, PathBuf::from("/Users/dev/Library/Logs"));
        assert_eq!(
            paths.homebrew_cache,
            PathBuf::from("/Users/dev/Library/Caches/Homebrew")
        );
        assert!(!paths.homebrew_cache_from_env);
        assert_eq!(
            paths.xcode_derived_data,
            PathBuf::from("/Users/dev/Library/Developer/Xcode/DerivedData")
        );
    }

    #[test]
    fn resolves_homebrew_cache_override_and_emits_warnings() {
        let mut env = mac_env();
        env.insert(
            "HOMEBREW_CACHE".to_string(),
            "/opt/homebrew/var/cache".to_string(),
        );
        let paths = resolve_macos_paths(&env);
        assert_eq!(
            paths.homebrew_cache,
            PathBuf::from("/opt/homebrew/var/cache")
        );
        assert!(paths.homebrew_cache_from_env);

        let warnings = macos_boundary_warnings(&paths, Some(true));
        assert!(warnings.iter().any(|w| w.code == "macos_apfs_time_machine"));
        assert!(warnings.iter().any(|w| w.code == "macos_tcc_boundary"));
        assert!(warnings
            .iter()
            .any(|w| w.code == "macos_homebrew_cache_hint"
                && w.message.contains("/opt/homebrew/var/cache")));
    }

    #[test]
    fn blocks_tcc_and_sip_paths() {
        let env = mac_env();
        let profile = build_profile_from_env(&env, false, "aarch64");
        assert_eq!(profile.target_id, "mac_os");
        assert_eq!(profile.abi, "system");
        assert_eq!(profile.boundary, BoundaryPosture::DirectHost);
        assert!(profile
            .denied_prefixes
            .contains(&PathBuf::from("/Users/dev/Library/Mail")));
        assert!(profile.denied_prefixes.contains(&PathBuf::from("/System")));

        assert!(is_tcc_protected(
            Path::new("/Users/dev/Library/Mail/V10"),
            &profile.home_dir
        ));
        assert!(is_tcc_protected(
            Path::new("/Users/dev/library/safari/Databases"),
            &profile.home_dir
        ));
        assert!(is_tcc_protected(
            Path::new("/Users/dev/Pictures/Photos Library.photoslibrary"),
            &profile.home_dir
        ));
        assert!(!is_tcc_protected(
            Path::new("/Users/dev/Library/Caches/com.apple.dt.Xcode"),
            &profile.home_dir
        ));

        assert!(expand_macos_placeholder("${HOME}/Library/Messages", &profile, &env).is_err());
        assert!(expand_macos_placeholder("/System/Library/Caches", &profile, &env).is_err());
        assert_eq!(
            expand_macos_placeholder("${HOME}/Library/Caches/pip", &profile, &env).unwrap(),
            PathBuf::from("/Users/dev/Library/Caches/pip")
        );
    }
}
