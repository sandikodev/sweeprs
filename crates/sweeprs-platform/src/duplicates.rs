//! Boundary-safe duplicate file scanner for the desktop GUI (`Duplicate Finder`).
//!
//! Strictly avoids following symlinks/NTFS reparse points, stays on a single
//! Unix filesystem (`st_dev`), and validates every root and candidate against
//! [`SafetyPolicy`] before reading or staging duplicates into quarantine.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sweeprs_core::{SafetyPolicy, TargetProfile};

use crate::{inspect_path_safety, PlatformError, Result};

/// Maximum depth allowed when walking duplicate search roots.
const MAX_HARD_DEPTH: usize = 32;
/// Partial header size hashed before reading full file contents.
const PARTIAL_HASH_BYTES: usize = 4096;
/// Streaming read chunk size for SHA-256 computation.
const STREAM_CHUNK_BYTES: usize = 65_536;

/// Request configuring a read-only duplicate scan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateScanRequest {
    pub roots: Vec<PathBuf>,
    pub match_by_name: bool,
    pub match_by_size: bool,
    pub match_by_content: bool,
    pub ignore_zero_byte: bool,
    pub ignore_hidden: bool,
    pub min_bytes: u64,
    pub max_depth: usize,
}

impl Default for DuplicateScanRequest {
    fn default() -> Self {
        Self {
            roots: Vec::new(),
            match_by_name: false,
            match_by_size: true,
            match_by_content: true,
            ignore_zero_byte: true,
            ignore_hidden: true,
            min_bytes: 1,
            max_depth: 12,
        }
    }
}

/// Single file belonging to a detected [`DuplicateGroup`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateFileEntry {
    pub path: PathBuf,
    pub name: String,
    pub size_bytes: u64,
    pub modified_unix: u64,
}

/// Cluster of files matching the active duplicate criteria.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub key_label: String,
    pub size_bytes: u64,
    pub sha256: Option<String>,
    pub files: Vec<DuplicateFileEntry>,
}

impl DuplicateGroup {
    /// Reclaimable bytes if one copy is retained and the remaining duplicates are quarantined.
    #[must_use]
    pub fn wasted_bytes(&self) -> u64 {
        let count = self.files.len();
        if count <= 1 {
            return 0;
        }
        self.size_bytes.saturating_mul((count - 1) as u64)
    }
}

/// Read-only duplicate scan summary returned to desktop frontends.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateReport {
    pub scanned_files: u64,
    pub skipped_entries: u64,
    pub groups: Vec<DuplicateGroup>,
    pub total_wasted_bytes: u64,
}

/// Scans `request.roots` read-only for duplicate files honoring `profile` and `policy` boundaries.
///
/// # Errors
///
/// Returns [`crate::PlatformError`] if no criteria are active or a root fails safety validation.
pub fn scan_duplicates(
    request: &DuplicateScanRequest,
    profile: &TargetProfile,
    policy: &SafetyPolicy,
    allow_wsl_host_bridge: bool,
) -> Result<DuplicateReport> {
    if !request.match_by_name && !request.match_by_size && !request.match_by_content {
        return Err(PlatformError::InvalidPath(
            "enable at least one match criterion (name, size, or content)".to_string(),
        ));
    }
    if request.roots.is_empty() {
        return Err(PlatformError::InvalidPath(
            "select at least one root directory to scan for duplicates".to_string(),
        ));
    }

    let mut entries = Vec::new();
    let mut skipped_entries = 0u64;
    let mut seen_paths = HashSet::new();
    let depth_limit = request.max_depth.min(MAX_HARD_DEPTH);

    for raw_root in &request.roots {
        let safety = inspect_path_safety(raw_root, profile, allow_wsl_host_bridge)?;
        if !safety.exists {
            skipped_entries += 1;
            continue;
        }
        if safety.is_symlink_or_reparse || safety.has_link_ancestor {
            return Err(PlatformError::SymlinkOrReparsePoint(format!(
                "refusing symlink or reparse root in duplicate scan: {}",
                raw_root.display()
            )));
        }
        let root_meta = fs::symlink_metadata(raw_root)?;
        let root_dev = device_id(&root_meta);

        collect_walk(
            raw_root,
            0,
            depth_limit,
            root_dev,
            request,
            profile,
            policy,
            &mut seen_paths,
            &mut entries,
            &mut skipped_entries,
        );
    }

    let scanned_files = entries.len() as u64;
    let groups = build_duplicate_groups(entries, request, &mut skipped_entries);
    let total_wasted_bytes = groups
        .iter()
        .map(DuplicateGroup::wasted_bytes)
        .fold(0u64, u64::saturating_add);

    Ok(DuplicateReport {
        scanned_files,
        skipped_entries,
        groups,
        total_wasted_bytes,
    })
}

#[allow(clippy::too_many_arguments)]
fn collect_walk(
    dir: &Path,
    depth: usize,
    depth_limit: usize,
    root_dev: Option<u64>,
    request: &DuplicateScanRequest,
    profile: &TargetProfile,
    policy: &SafetyPolicy,
    seen_paths: &mut HashSet<PathBuf>,
    out: &mut Vec<DuplicateFileEntry>,
    skipped_entries: &mut u64,
) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        *skipped_entries += 1;
        return;
    };

    for entry in read_dir.flatten() {
        let path = entry.path();
        let file_name = entry.file_name().to_string_lossy().into_owned();
        if request.ignore_hidden && file_name.starts_with('.') {
            *skipped_entries += 1;
            continue;
        }
        if policy.is_protected_path(&path, profile) {
            *skipped_entries += 1;
            continue;
        }

        let Ok(meta) = fs::symlink_metadata(&path) else {
            *skipped_entries += 1;
            continue;
        };

        if is_link_or_reparse(&meta) {
            *skipped_entries += 1;
            continue;
        }
        if let (Some(expected_dev), Some(actual_dev)) = (root_dev, device_id(&meta)) {
            if actual_dev != expected_dev {
                *skipped_entries += 1;
                continue;
            }
        }

        if meta.is_dir() {
            if depth < depth_limit {
                collect_walk(
                    &path,
                    depth + 1,
                    depth_limit,
                    root_dev,
                    request,
                    profile,
                    policy,
                    seen_paths,
                    out,
                    skipped_entries,
                );
            }
            continue;
        }

        if !meta.is_file() {
            continue;
        }

        let size_bytes = meta.len();
        if (request.ignore_zero_byte && size_bytes == 0) || size_bytes < request.min_bytes {
            continue;
        }
        if !seen_paths.insert(path.clone()) {
            continue;
        }

        let modified_unix = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());

        out.push(DuplicateFileEntry {
            path,
            name: file_name,
            size_bytes,
            modified_unix,
        });
    }
}

fn build_duplicate_groups(
    entries: Vec<DuplicateFileEntry>,
    request: &DuplicateScanRequest,
    skipped_entries: &mut u64,
) -> Vec<DuplicateGroup> {
    // Stage 1: Cheap metadata pre-grouping by (size?, name?).
    let effective_size = request.match_by_size || request.match_by_content;
    let mut pre_buckets: BTreeMap<(Option<u64>, Option<String>), Vec<DuplicateFileEntry>> =
        BTreeMap::new();
    for entry in entries {
        let key = (
            effective_size.then_some(entry.size_bytes),
            request.match_by_name.then(|| entry.name.clone()),
        );
        pre_buckets.entry(key).or_default().push(entry);
    }

    let mut groups = Vec::new();
    for ((size_opt, name_opt), bucket) in pre_buckets {
        if bucket.len() < 2 {
            continue;
        }

        if !request.match_by_content {
            let mut files = bucket;
            files.sort_by(|a, b| a.path.cmp(&b.path));
            let size_bytes = size_opt.unwrap_or_else(|| files.first().map_or(0, |f| f.size_bytes));
            let key_label = match name_opt {
                Some(name) => name,
                None => format!("{size_bytes} bytes"),
            };
            groups.push(DuplicateGroup {
                key_label,
                size_bytes,
                sha256: None,
                files,
            });
            continue;
        }

        // Stage 2: Partial 4KB hash before full SHA-256 to skip non-matching payloads cleanly.
        let mut partial_buckets: BTreeMap<[u8; 32], Vec<DuplicateFileEntry>> = BTreeMap::new();
        for entry in bucket {
            match partial_sha256(&entry.path) {
                Ok(digest) => partial_buckets.entry(digest).or_default().push(entry),
                Err(_) => *skipped_entries += 1,
            }
        }

        for (_, p_bucket) in partial_buckets {
            if p_bucket.len() < 2 {
                continue;
            }
            let mut full_buckets: BTreeMap<String, Vec<DuplicateFileEntry>> = BTreeMap::new();
            for entry in p_bucket {
                match full_sha256_hex(&entry.path) {
                    Ok(digest) => full_buckets.entry(digest).or_default().push(entry),
                    Err(_) => *skipped_entries += 1,
                }
            }

            for (digest, mut files) in full_buckets {
                if files.len() < 2 {
                    continue;
                }
                files.sort_by(|a, b| a.path.cmp(&b.path));
                let size_bytes =
                    size_opt.unwrap_or_else(|| files.first().map_or(0, |f| f.size_bytes));
                let key_label = match &name_opt {
                    Some(name) => name.clone(),
                    None => files
                        .first()
                        .map_or_else(|| format!("sha256:{}", &digest[..12]), |f| f.name.clone()),
                };
                groups.push(DuplicateGroup {
                    key_label,
                    size_bytes,
                    sha256: Some(digest),
                    files,
                });
            }
        }
    }

    groups.sort_by(|a, b| {
        b.wasted_bytes()
            .cmp(&a.wasted_bytes())
            .then_with(|| a.key_label.cmp(&b.key_label))
    });
    groups
}

fn partial_sha256(path: &Path) -> io::Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut buf = vec![0u8; PARTIAL_HASH_BYTES];
    let n = file.read(&mut buf)?;
    let mut hasher = Sha256::new();
    hasher.update(&buf[..n]);
    Ok(hasher.finalize().into())
}

fn full_sha256_hex(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    Ok(out)
}

#[cfg(unix)]
fn device_id(meta: &fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(meta.dev())
}

#[cfg(not(unix))]
fn device_id(_meta: &fs::Metadata) -> Option<u64> {
    None
}

fn is_link_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use sweeprs_core::{BoundaryPosture, PrivilegeLevel};

    use super::*;

    static DUP_SEQ: AtomicUsize = AtomicUsize::new(0);

    fn temp_sandbox(label: &str) -> PathBuf {
        let seq = DUP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "sweeprs-dup-test-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::canonicalize(&dir).unwrap_or(dir)
    }

    fn sandbox_profile(root: &Path) -> TargetProfile {
        TargetProfile {
            target_id: "linux".to_string(),
            family_tags: vec!["debian".to_string()],
            abi: "gnu".to_string(),
            init_system: None,
            is_immutable: false,
            privilege: PrivilegeLevel::ScopedSandbox,
            boundary: BoundaryPosture::ScopedSandbox,
            arch: "x86_64".to_string(),
            home_dir: root.to_path_buf(),
            temp_dir: root.to_path_buf(),
            cache_dir: root.to_path_buf(),
            confined_roots: vec![root.to_path_buf()],
            denied_prefixes: Vec::new(),
            attributes: BTreeMap::new(),
        }
    }

    #[test]
    fn duplicate_scan_groups_exact_content_and_skips_same_size_mismatches() {
        let root = temp_sandbox("content");
        let work = root.join("files");
        fs::create_dir_all(work.join("sub")).unwrap();

        fs::write(work.join("copy_a.bin"), b"identical-payload-123456").unwrap();
        fs::write(work.join("sub/copy_b.bin"), b"identical-payload-123456").unwrap();
        fs::write(
            work.join("different_same_len.bin"),
            b"zzzzzzzzz-payload-123456",
        )
        .unwrap();
        fs::write(work.join(".hidden.bin"), b"identical-payload-123456").unwrap();
        fs::write(work.join("empty1.txt"), b"").unwrap();
        fs::write(work.join("empty2.txt"), b"").unwrap();

        let profile = sandbox_profile(&root);
        let policy = SafetyPolicy::default_for(&profile);

        let report = scan_duplicates(
            &DuplicateScanRequest {
                roots: vec![work.clone()],
                ..DuplicateScanRequest::default()
            },
            &profile,
            &policy,
            false,
        )
        .unwrap();

        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].files.len(), 2);
        assert_eq!(report.groups[0].size_bytes, 24);
        assert_eq!(report.total_wasted_bytes, 24);
        assert!(report.groups[0].sha256.is_some());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn duplicate_scan_respects_ignore_zero_byte_and_name_mode() {
        let root = temp_sandbox("zero-name");
        let work = root.join("docs");
        fs::create_dir_all(work.join("a")).unwrap();
        fs::create_dir_all(work.join("b")).unwrap();

        fs::write(work.join("a/note.txt"), b"alpha").unwrap();
        fs::write(work.join("b/note.txt"), b"omega").unwrap();

        let profile = sandbox_profile(&root);
        let policy = SafetyPolicy::default_for(&profile);

        let report = scan_duplicates(
            &DuplicateScanRequest {
                roots: vec![work],
                match_by_name: true,
                match_by_size: true,
                match_by_content: false,
                ignore_zero_byte: true,
                ignore_hidden: true,
                min_bytes: 1,
                max_depth: 5,
            },
            &profile,
            &policy,
            false,
        )
        .unwrap();

        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].key_label, "note.txt");
        assert!(report.groups[0].sha256.is_none());

        let _ = fs::remove_dir_all(&root);
    }
}
