//! Path safety, boundary posture enforcement, glob matching, and non-following
//! symlink/reparse inspection shared across scan, analyze, and apply paths.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

use sweeprs_core::{BoundaryPosture, SafetyPolicy, TargetProfile};

use crate::{
    android, linux, macos, windows_native, windows_wsl, PathSafetyReport, PlatformError, Result,
};

pub(crate) fn has_glob_wildcard(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    raw.contains('*') || raw.contains('?')
}

/// Safely expands path templates containing segment-level `*` or `?` wildcards
/// (e.g., `/home/dev/projects/*/target` or `C:\Users\dev\AppData\Local\Packages\*\LocalState\ext4.vhdx`)
/// without following symlinks or NTFS reparse points.
pub fn expand_glob_segments(pattern: &Path, include_hidden: bool) -> Result<Vec<PathBuf>> {
    if has_parent_dir_component(pattern) {
        return Err(PlatformError::InvalidPath(format!(
            "refusing parent traversal component in glob pattern {}",
            pattern.display()
        )));
    }

    let mut base = PathBuf::new();
    let mut segments = Vec::new();
    for comp in pattern.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                if segments.is_empty() {
                    base.push(comp.as_os_str());
                } else {
                    return Err(PlatformError::InvalidPath(format!(
                        "unexpected root/prefix component in {}",
                        pattern.display()
                    )));
                }
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(PlatformError::InvalidPath(format!(
                    "refusing parent traversal component in {}",
                    pattern.display()
                )));
            }
            Component::Normal(seg) => segments.push(seg.to_os_string()),
        }
    }

    if segments.is_empty() {
        return Ok(if base.as_os_str().is_empty() {
            Vec::new()
        } else {
            vec![base]
        });
    }

    let mut current = vec![base];
    for (idx, seg_os) in segments.iter().enumerate() {
        let has_more = idx + 1 < segments.len();
        let seg = seg_os.to_string_lossy();
        let is_wildcard = seg.contains('*') || seg.contains('?');
        let mut next_paths = Vec::new();

        for dir in current {
            if !dir.as_os_str().is_empty() {
                match fs::symlink_metadata(&dir) {
                    Ok(meta) => {
                        if metadata_is_link_or_reparse(&meta) || !meta.is_dir() {
                            continue;
                        }
                    }
                    Err(_) => continue,
                }
            }

            if !is_wildcard {
                let candidate = if dir.as_os_str().is_empty() {
                    PathBuf::from(seg_os)
                } else {
                    dir.join(seg_os)
                };
                if let Ok(meta) = fs::symlink_metadata(&candidate) {
                    if !metadata_is_link_or_reparse(&meta) && (!has_more || meta.is_dir()) {
                        next_paths.push(candidate);
                    }
                }
            } else {
                let Ok(entries) = fs::read_dir(&dir) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let file_name_os = entry.file_name();
                    let name = file_name_os.to_string_lossy();
                    if !include_hidden && !seg.starts_with('.') && name.starts_with('.') {
                        continue;
                    }
                    if !matches_glob(&seg, &name) {
                        continue;
                    }
                    let candidate = entry.path();
                    if let Ok(meta) = fs::symlink_metadata(&candidate) {
                        if !metadata_is_link_or_reparse(&meta) && (!has_more || meta.is_dir()) {
                            next_paths.push(candidate);
                        }
                    }
                }
            }
        }

        if next_paths.is_empty() {
            return Ok(Vec::new());
        }
        current = next_paths;
    }

    current.sort();
    current.dedup();
    Ok(current)
}

pub(crate) fn has_parent_dir_component(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    if raw.split(['/', '\\']).any(|seg| seg == "..") {
        return true;
    }
    path.components().any(|c| matches!(c, Component::ParentDir))
}

pub(crate) fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Checks if a path is a bare protected OS root regardless of platform.
pub fn is_protected_root(path: &Path) -> bool {
    const UNIX_ROOTS: &[&str] = &[
        "/",
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/etc",
        "/boot",
        "/dev",
        "/proc",
        "/sys",
        "/ostree",
        "/nix",
        "/nix/store",
        "/sysroot",
        "/System",
    ];
    let norm = normalize_lexical(path);
    if UNIX_ROOTS.iter().any(|r| norm == Path::new(r)) {
        return true;
    }
    let raw = path.to_string_lossy();
    windows_native::is_protected_windows_path(&raw)
}

/// Inspects `path` without following symlinks or NTFS reparse points, validating
/// both the target and its intermediate ancestor directories, plus platform
/// boundary rules.
pub fn inspect_path_safety(
    path: &Path,
    profile: &TargetProfile,
    allow_wsl_host_bridge: bool,
) -> Result<PathSafetyReport> {
    if has_parent_dir_component(path) {
        return Err(PlatformError::InvalidPath(format!(
            "refusing parent traversal component in {}",
            path.display()
        )));
    }
    if is_protected_root(path) {
        return Err(PlatformError::BoundaryViolation(format!(
            "refusing protected root path {}",
            path.display()
        )));
    }

    enforce_profile_boundary(path, profile, allow_wsl_host_bridge, true, true)?;

    let has_link_ancestor = has_symlink_or_reparse_ancestor(path)?;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let is_link = metadata_is_link_or_reparse(&meta);
            Ok(PathSafetyReport {
                path: path.to_path_buf(),
                exists: true,
                is_dir: meta.is_dir(),
                is_symlink_or_reparse: is_link,
                has_link_ancestor,
            })
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(PathSafetyReport {
            path: path.to_path_buf(),
            exists: false,
            is_dir: false,
            is_symlink_or_reparse: false,
            has_link_ancestor,
        }),
        Err(err) => Err(PlatformError::Io(err)),
    }
}

pub(crate) fn enforce_profile_boundary(
    path: &Path,
    profile: &TargetProfile,
    allow_host_bridge: bool,
    enforce_confined_roots: bool,
    enforce_immutable_protection: bool,
) -> Result<()> {
    match profile.target_id.as_str() {
        "windows_wsl" => {
            if !allow_host_bridge && windows_wsl::is_wsl_host_mount(path) {
                return Err(PlatformError::BoundaryViolation(format!(
                    "refusing /mnt/<drive> path under IsolatedGuest: {}",
                    path.display()
                )));
            }
            if profile.is_immutable
                && enforce_immutable_protection
                && linux::is_immutable_protected_path(path)
            {
                return Err(PlatformError::BoundaryViolation(format!(
                    "refusing immutable path: {}",
                    path.display()
                )));
            }
        }
        "android" => {
            if profile.boundary == BoundaryPosture::ScopedSandbox && enforce_confined_roots {
                let prefix = android::termux_prefix_from_profile(profile);
                if !android::is_within_termux_sandbox(path, &profile.home_dir, prefix) {
                    return Err(PlatformError::BoundaryViolation(format!(
                        "refusing path outside ScopedSandbox ($PREFIX / $HOME): {}",
                        path.display()
                    )));
                }
            }
        }
        "mac_os" => {
            if macos::is_tcc_protected(path, &profile.home_dir)
                || macos::is_sip_protected_root(path)
            {
                return Err(PlatformError::BoundaryViolation(format!(
                    "refusing macOS TCC/SIP protected path: {}",
                    path.display()
                )));
            }
        }
        "linux" => {
            if profile.is_immutable
                && enforce_immutable_protection
                && linux::is_immutable_protected_path(path)
            {
                return Err(PlatformError::BoundaryViolation(format!(
                    "refusing immutable Linux path: {}",
                    path.display()
                )));
            }
        }
        "windows_native" => {
            let raw = path.to_string_lossy();
            if windows_native::is_protected_windows_path(&raw) {
                return Err(PlatformError::BoundaryViolation(format!(
                    "refusing protected Windows path: {}",
                    path.display()
                )));
            }
        }
        _ => {}
    }

    if enforce_confined_roots
        && !profile.confined_roots.is_empty()
        && !is_within_or_equal_any_root(path, &profile.confined_roots)
    {
        return Err(PlatformError::BoundaryViolation(format!(
            "refusing path outside confined_roots: {}",
            path.display()
        )));
    }
    Ok(())
}

pub(crate) fn metadata_is_link_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if windows_native::is_reparse_point_attributes(meta.file_attributes()) {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

pub(crate) fn has_symlink_or_reparse_ancestor(path: &Path) -> Result<bool> {
    let mut accum = PathBuf::new();
    let components: Vec<Component<'_>> = path.components().collect();
    if components.is_empty() {
        return Ok(false);
    }

    // Check every proper ancestor prefix (skipping the leaf itself).
    for component in &components[..components.len().saturating_sub(1)] {
        accum.push(component.as_os_str());
        if matches!(component, Component::Prefix(_) | Component::RootDir) {
            continue;
        }
        match fs::symlink_metadata(&accum) {
            Ok(meta) => {
                if metadata_is_link_or_reparse(&meta) {
                    return Ok(true);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) => return Err(PlatformError::Io(err)),
        }
    }
    Ok(false)
}

pub(crate) fn is_hidden_file_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.starts_with('.'))
}

pub(crate) fn is_excluded_by_globs(
    root: &Path,
    path: &Path,
    is_dir: bool,
    exclude_globs: &[String],
) -> bool {
    if exclude_globs.is_empty() {
        return false;
    }
    let full = path.to_string_lossy().replace('\\', "/");
    let rel = path
        .strip_prefix(root)
        .ok()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();

    exclude_globs.iter().any(|glob| {
        if matches_glob(glob, file_name)
            || (!rel.is_empty() && matches_glob(glob, &rel))
            || matches_glob(glob, &full)
        {
            return true;
        }
        if is_dir {
            if let Some(dir_prefix) = glob.strip_suffix("/**") {
                if (!rel.is_empty() && matches_glob(dir_prefix, &rel))
                    || matches_glob(dir_prefix, &full)
                {
                    return true;
                }
            }
        }
        false
    })
}

/// Dependency-free glob matcher supporting `*`, `?`, and `**` wildcards.
pub fn matches_glob(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.replace('\\', "/").chars().collect();
    let txt: Vec<char> = text.replace('\\', "/").chars().collect();

    let (mut p_idx, mut t_idx) = (0usize, 0usize);
    let mut star_p: Option<usize> = None;
    let mut star_t: usize = 0;

    while t_idx < txt.len() {
        if p_idx < pat.len() && (pat[p_idx] == '?' || pat[p_idx] == txt[t_idx]) {
            p_idx += 1;
            t_idx += 1;
        } else if p_idx < pat.len() && pat[p_idx] == '*' {
            while p_idx < pat.len() && pat[p_idx] == '*' {
                p_idx += 1;
            }
            star_p = Some(p_idx);
            star_t = t_idx;
        } else if let Some(sp) = star_p {
            star_t += 1;
            t_idx = star_t;
            p_idx = sp;
        } else {
            return false;
        }
    }

    while p_idx < pat.len() && pat[p_idx] == '*' {
        p_idx += 1;
    }
    p_idx == pat.len()
}

pub(crate) fn meets_min_age(
    meta: &fs::Metadata,
    min_age_hours: Option<u64>,
    now: SystemTime,
) -> bool {
    let Some(hours) = min_age_hours else {
        return true;
    };
    if hours == 0 {
        return true;
    }
    let Ok(modified) = meta.modified() else {
        return false;
    };
    let required = Duration::from_secs(hours.saturating_mul(3600));
    now.duration_since(modified)
        .is_ok_and(|age| age >= required)
}

pub(crate) fn is_within_or_equal_any_root(path: &Path, roots: &[PathBuf]) -> bool {
    let norm_path = normalize_lexical(path);
    roots.iter().any(|root| {
        if root.as_os_str().is_empty() {
            return false;
        }
        let norm_root = normalize_lexical(root);
        !norm_root.as_os_str().is_empty() && norm_path.starts_with(&norm_root)
    })
}

pub(crate) fn is_declared_host_bridge_path(path: &Path, profile: &TargetProfile) -> bool {
    let Some(raw) = profile.attributes.get("host_bridge_prefixes") else {
        return false;
    };
    let norm_path = normalize_lexical(path);
    raw.split([',', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .any(|prefix| {
            let norm_prefix = normalize_lexical(Path::new(prefix));
            !norm_prefix.as_os_str().is_empty() && norm_path.starts_with(&norm_prefix)
        })
}

pub(crate) fn check_analyze_boundary(
    path: &Path,
    profile: &TargetProfile,
    policy: &SafetyPolicy,
) -> Result<()> {
    // Read-only analysis skips immutable-root rejection (e.g. `/` on immutable Linux)
    // while strictly enforcing guest host-bridge, sandbox confinement, and TCC/SIP boundaries.
    enforce_profile_boundary(
        path,
        profile,
        policy.allow_host_bridge,
        policy.enforce_confined_roots,
        false,
    )?;

    if profile.boundary == BoundaryPosture::IsolatedGuest
        && !policy.allow_host_bridge
        && is_declared_host_bridge_path(path, profile)
    {
        return Err(PlatformError::BoundaryViolation(format!(
            "refusing guest host-bridge path (allow_host_bridge = false): {}",
            path.display()
        )));
    }

    if !profile.denied_prefixes.is_empty()
        && is_within_or_equal_any_root(path, &profile.denied_prefixes)
    {
        return Err(PlatformError::BoundaryViolation(format!(
            "refusing denied_prefixes path: {}",
            path.display()
        )));
    }

    Ok(())
}
