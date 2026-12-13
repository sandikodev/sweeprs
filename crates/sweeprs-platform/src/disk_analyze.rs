//! Read-only host disk usage analyzer with symlink/reparse guards, single-filesystem
//! boundary enforcement (`st_dev`), and loop/hardlink deduplication.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use sweeprs_core::{
    AnalyzeReport, AnalyzeRequest, DiskUsageNode, SafetyPolicy, TargetProfile,
    CURRENT_SCHEMA_VERSION,
};

use crate::boundary::{
    check_analyze_boundary, has_parent_dir_component, is_hidden_file_name,
    metadata_is_link_or_reparse, normalize_lexical,
};
use crate::{windows_native, PlatformError, Result};

#[cfg(unix)]
pub(crate) fn device_id(meta: &fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(meta.dev())
}

#[cfg(not(unix))]
pub(crate) fn device_id(_meta: &fs::Metadata) -> Option<u64> {
    None
}

#[cfg(unix)]
fn dir_identity(meta: &fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn dir_identity(_meta: &fs::Metadata) -> Option<(u64, u64)> {
    None
}

struct AnalyzeDirFrame {
    path: PathBuf,
    depth: usize,
    bytes: u64,
    file_count: u64,
    dir_count: u64,
    pending_subdirs: Vec<PathBuf>,
}

fn resolve_analyze_root(raw_root: &Path) -> Result<PathBuf> {
    if raw_root.as_os_str().is_empty() {
        return Err(PlatformError::InvalidPath(
            "analysis root path cannot be empty".to_string(),
        ));
    }
    if has_parent_dir_component(raw_root) {
        return Err(PlatformError::InvalidPath(format!(
            "refusing parent traversal component in {}",
            raw_root.display()
        )));
    }
    let joined = if raw_root.is_relative() {
        std::env::current_dir()?.join(raw_root)
    } else {
        raw_root.to_path_buf()
    };
    Ok(normalize_lexical(&joined))
}

fn is_link_or_reparse_at(
    path: &Path,
    meta: &fs::Metadata,
    profile: &TargetProfile,
) -> Result<bool> {
    if metadata_is_link_or_reparse(meta) {
        return Ok(true);
    }
    if profile.target_id == "windows_native" {
        return windows_native::is_reparse_point_or_symlink(path).map_err(PlatformError::Io);
    }
    Ok(false)
}

#[allow(clippy::too_many_arguments)]
fn build_analyze_frame(
    dir: PathBuf,
    depth: usize,
    root_dev: Option<u64>,
    request: &AnalyzeRequest,
    profile: &TargetProfile,
    policy: &SafetyPolicy,
    visited_dirs: &mut HashSet<(u64, u64)>,
    collected: &mut Vec<DiskUsageNode>,
    skipped_entries: &mut u64,
) -> Result<AnalyzeDirFrame> {
    let entries = fs::read_dir(&dir)?;
    let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    children.sort();

    let mut frame = AnalyzeDirFrame {
        path: dir,
        depth,
        bytes: 0,
        file_count: 0,
        dir_count: 0,
        pending_subdirs: Vec::new(),
    };
    let mut subdirs = Vec::new();

    for child_path in children {
        if !request.include_hidden && is_hidden_file_name(&child_path) {
            *skipped_entries = skipped_entries.saturating_add(1);
            continue;
        }

        let Ok(meta) = fs::symlink_metadata(&child_path) else {
            *skipped_entries = skipped_entries.saturating_add(1);
            continue;
        };
        if is_link_or_reparse_at(&child_path, &meta, profile).unwrap_or(true) {
            *skipped_entries = skipped_entries.saturating_add(1);
            continue;
        }
        if let (Some(expected_dev), Some(actual_dev)) = (root_dev, device_id(&meta)) {
            if actual_dev != expected_dev {
                *skipped_entries = skipped_entries.saturating_add(1);
                continue;
            }
        }
        if check_analyze_boundary(&child_path, profile, policy).is_err() {
            *skipped_entries = skipped_entries.saturating_add(1);
            continue;
        }

        if meta.is_file() {
            let len = meta.len();
            frame.bytes = frame.bytes.saturating_add(len);
            frame.file_count = frame.file_count.saturating_add(1);
            if depth < request.max_depth && len >= request.min_bytes {
                collected.push(DiskUsageNode {
                    path: child_path,
                    bytes: len,
                    file_count: 1,
                    dir_count: 0,
                    is_dir: false,
                });
            }
        } else if meta.is_dir() {
            if let Some(id) = dir_identity(&meta) {
                if !visited_dirs.insert(id) {
                    *skipped_entries = skipped_entries.saturating_add(1);
                    continue;
                }
            }
            frame.dir_count = frame.dir_count.saturating_add(1);
            subdirs.push(child_path);
        } else {
            *skipped_entries = skipped_entries.saturating_add(1);
        }
    }

    // Reverse sorted children so `pending_subdirs.pop()` visits in ascending lexical order.
    subdirs.reverse();
    frame.pending_subdirs = subdirs;
    Ok(frame)
}

pub(crate) fn analyze_disk_with_policy(
    request: &AnalyzeRequest,
    profile: &TargetProfile,
    policy: &SafetyPolicy,
) -> Result<AnalyzeReport> {
    let abs_root = resolve_analyze_root(&request.root)?;
    check_analyze_boundary(&abs_root, profile, policy)?;

    let root_meta = fs::symlink_metadata(&abs_root)?;
    if is_link_or_reparse_at(&abs_root, &root_meta, profile)? {
        return Err(PlatformError::SymlinkOrReparsePoint(
            abs_root.display().to_string(),
        ));
    }

    if root_meta.is_file() {
        let bytes = root_meta.len();
        let top_entries = if request.top_n > 0 && bytes >= request.min_bytes {
            vec![DiskUsageNode {
                path: abs_root.clone(),
                bytes,
                file_count: 1,
                dir_count: 0,
                is_dir: false,
            }]
        } else {
            Vec::new()
        };
        return Ok(AnalyzeReport {
            schema_version: CURRENT_SCHEMA_VERSION,
            root: abs_root,
            total_bytes: bytes,
            total_files: 1,
            skipped_entries: 0,
            top_entries,
        });
    }

    if !root_meta.is_dir() {
        return Ok(AnalyzeReport {
            schema_version: CURRENT_SCHEMA_VERSION,
            root: abs_root,
            total_bytes: 0,
            total_files: 0,
            skipped_entries: 0,
            top_entries: Vec::new(),
        });
    }

    let root_dev = device_id(&root_meta);
    let mut visited_dirs = HashSet::new();
    if let Some(id) = dir_identity(&root_meta) {
        visited_dirs.insert(id);
    }

    let mut collected = Vec::new();
    let mut skipped_entries = 0u64;
    let root_frame = build_analyze_frame(
        abs_root.clone(),
        0,
        root_dev,
        request,
        profile,
        policy,
        &mut visited_dirs,
        &mut collected,
        &mut skipped_entries,
    )?;

    let mut frames = vec![root_frame];
    let mut total_bytes = 0u64;
    let mut total_files = 0u64;

    while let Some(top) = frames.last_mut() {
        if let Some(subdir) = top.pending_subdirs.pop() {
            let child_depth = top.depth + 1;
            match build_analyze_frame(
                subdir,
                child_depth,
                root_dev,
                request,
                profile,
                policy,
                &mut visited_dirs,
                &mut collected,
                &mut skipped_entries,
            ) {
                Ok(child_frame) => frames.push(child_frame),
                Err(_) => {
                    skipped_entries = skipped_entries.saturating_add(1);
                }
            }
        } else {
            let done = frames.pop().expect("frame stack non-empty");
            if let Some(parent) = frames.last_mut() {
                parent.bytes = parent.bytes.saturating_add(done.bytes);
                parent.file_count = parent.file_count.saturating_add(done.file_count);
                parent.dir_count = parent.dir_count.saturating_add(done.dir_count);
                if done.depth <= request.max_depth && done.bytes >= request.min_bytes {
                    collected.push(DiskUsageNode {
                        path: done.path,
                        bytes: done.bytes,
                        file_count: done.file_count,
                        dir_count: done.dir_count,
                        is_dir: true,
                    });
                }
            } else {
                total_bytes = done.bytes;
                total_files = done.file_count;
            }
        }
    }

    collected.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    collected.truncate(request.top_n);

    Ok(AnalyzeReport {
        schema_version: CURRENT_SCHEMA_VERSION,
        root: abs_root,
        total_bytes,
        total_files,
        skipped_entries,
        top_entries: collected,
    })
}
