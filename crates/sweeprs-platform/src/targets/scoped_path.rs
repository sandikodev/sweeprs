//! Scoped directory target (`path:<dir>`) parsing, boundary validation, and profile builder.

use std::fs;
use std::path::{Path, PathBuf};

use sweeprs_core::{BoundaryPosture, PrivilegeLevel, TargetProfile};

use crate::{
    has_parent_dir_component, is_protected_root, metadata_is_link_or_reparse, normalize_lexical,
    PlatformDetector, PlatformError, PlatformWarning, Result, WarningSeverity,
};

use super::VirtualTargetSpec;

pub(crate) fn parse_scoped_dir_spec(raw_dir: &str) -> Result<VirtualTargetSpec> {
    let dir_trimmed = raw_dir.trim();
    if dir_trimmed.is_empty() {
        return Err(PlatformError::InvalidPath(
            "scoped path target requires a directory after 'path:'".to_string(),
        ));
    }
    let raw_path = Path::new(dir_trimmed);
    if has_parent_dir_component(raw_path) {
        return Err(PlatformError::InvalidPath(format!(
            "refusing parent directory traversal ('..') in target path: {dir_trimmed}"
        )));
    }

    let meta = fs::symlink_metadata(raw_path).map_err(|err| {
        PlatformError::InvalidPath(format!(
            "scoped target directory '{}' is not accessible: {err}",
            raw_path.display()
        ))
    })?;
    if metadata_is_link_or_reparse(&meta) {
        return Err(PlatformError::SymlinkOrReparsePoint(
            raw_path.display().to_string(),
        ));
    }
    if !meta.is_dir() {
        return Err(PlatformError::InvalidPath(format!(
            "scoped target path '{}' is not a directory",
            raw_path.display()
        )));
    }

    let canonical = canonicalize_scoped_dir(raw_path)?;
    if is_protected_root(&canonical) {
        return Err(PlatformError::BoundaryViolation(format!(
            "refusing protected root directory as scoped target: {}",
            canonical.display()
        )));
    }

    Ok(VirtualTargetSpec::ScopedDirectory {
        spec: format!("path:{}", canonical.display()),
        root: canonical,
    })
}

pub(crate) fn canonicalize_scoped_dir(raw_path: &Path) -> Result<PathBuf> {
    let canonical = match fs::canonicalize(raw_path) {
        Ok(p) => p,
        Err(_) => {
            if raw_path.is_absolute() {
                normalize_lexical(raw_path)
            } else {
                normalize_lexical(&std::env::current_dir()?.join(raw_path))
            }
        }
    };

    #[cfg(windows)]
    {
        let text = canonical.to_string_lossy();
        if let Some(stripped) = text.strip_prefix(r"\\?\") {
            return Ok(PathBuf::from(stripped));
        }
    }

    Ok(canonical)
}

pub(crate) fn build_scoped_dir_profile(
    spec: &str,
    root: &Path,
    detector: &PlatformDetector,
) -> Result<TargetProfile> {
    let mut profile = detector.detect_profile()?;
    profile.is_immutable = false;
    profile.privilege = PrivilegeLevel::ScopedSandbox;
    profile.boundary = BoundaryPosture::ScopedSandbox;
    profile.home_dir = root.to_path_buf();
    profile.temp_dir = root.to_path_buf();
    profile.cache_dir = root.to_path_buf();
    profile.confined_roots = vec![root.to_path_buf()];
    profile.denied_prefixes.clear();
    profile
        .attributes
        .insert("virtual_target".to_string(), spec.to_string());
    profile.attributes.insert(
        "virtual_target_kind".to_string(),
        "scoped_directory".to_string(),
    );
    profile.attributes.insert(
        "scoped_root".to_string(),
        root.to_string_lossy().into_owned(),
    );
    Ok(profile)
}

pub(crate) fn scoped_dir_warnings(profile: &TargetProfile, vt: &str) -> Vec<PlatformWarning> {
    vec![PlatformWarning {
        code: "scoped_directory_boundary".to_string(),
        severity: WarningSeverity::Info,
        message: format!(
            "Target '{vt}' is confined strictly to '{}'.",
            profile.home_dir.display()
        ),
        guidance: Some(
            "Only paths inside confined_roots are eligible for analysis, scan, or cleanup."
                .to_string(),
        ),
    }]
}
