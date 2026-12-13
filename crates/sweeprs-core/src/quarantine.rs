//! Recoverable quarantine staging, atomic JSON manifest persistence, restore, and purge.

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{CoreError, Result};
use crate::model::{QuarantineEntry, CURRENT_SCHEMA_VERSION};
use crate::policy::check_symlink_safety;

static ENTRY_SEQ: AtomicU64 = AtomicU64::new(1);

/// Manages recoverable staging directories and JSON metadata manifests for quarantined items.
#[derive(Clone, Debug)]
pub struct QuarantineManager {
    root_dir: PathBuf,
    max_total_bytes: Option<u64>,
}

impl QuarantineManager {
    /// Initializes an unbounded [`QuarantineManager`] rooted at `root`, creating `manifests/`
    /// and `staging/` subdirectories if they do not exist.
    pub fn new(root: impl Into<PathBuf>) -> Result<Self> {
        Self::init(root.into(), None)
    }

    /// Initializes a [`QuarantineManager`] enforcing a `max_total_bytes` staging budget.
    pub fn new_with_budget(root: impl Into<PathBuf>, max_total_bytes: u64) -> Result<Self> {
        Self::init(root.into(), Some(max_total_bytes))
    }

    fn init(root_dir: PathBuf, max_total_bytes: Option<u64>) -> Result<Self> {
        if root_dir.as_os_str().is_empty() {
            return Err(CoreError::InvalidArgument(
                "quarantine root cannot be empty".to_string(),
            ));
        }

        let manager = Self {
            root_dir,
            max_total_bytes,
        };
        fs::create_dir_all(manager.manifests_dir())?;
        fs::create_dir_all(manager.staging_dir())?;
        Ok(manager)
    }

    /// Returns the quarantine root directory.
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Returns the configured byte budget, if any.
    pub fn max_total_bytes(&self) -> Option<u64> {
        self.max_total_bytes
    }

    /// Returns the sum of `bytes` across all currently staged quarantine manifests.
    pub fn total_staged_bytes(&self) -> Result<u64> {
        let entries = self.list(None)?;
        Ok(entries
            .into_iter()
            .map(|e| e.bytes)
            .fold(0u64, u64::saturating_add))
    }

    /// Moves `original_path` into quarantine staging and writes an atomic JSON manifest entry.
    pub fn stage(
        &self,
        original_path: &Path,
        rule_id: &str,
        bytes: u64,
    ) -> Result<QuarantineEntry> {
        self.stage_with(original_path, rule_id, bytes, |src, dst| {
            move_path_no_follow(src, dst)?;
            Ok(bytes)
        })
    }

    /// Moves `original_path` into quarantine staging using a custom `stage_fn` callback
    /// and writes an atomic JSON manifest entry.
    pub fn stage_with<F>(
        &self,
        original_path: &Path,
        rule_id: &str,
        estimated_bytes: u64,
        stage_fn: F,
    ) -> Result<QuarantineEntry>
    where
        F: FnOnce(&Path, &Path) -> Result<u64>,
    {
        if rule_id.trim().is_empty() {
            return Err(CoreError::InvalidArgument(
                "rule_id cannot be empty when staging quarantine entry".to_string(),
            ));
        }

        check_symlink_safety(original_path)?;
        let meta = fs::symlink_metadata(original_path)?;
        if meta.file_type().is_symlink() {
            return Err(CoreError::UnsafePath {
                path: original_path.display().to_string(),
                reason: "cannot quarantine a symbolic link".to_string(),
            });
        }

        let current_bytes = if self.max_total_bytes.is_some() {
            let current = self.total_staged_bytes()?;
            self.check_budget(current, estimated_bytes)?;
            Some(current)
        } else {
            None
        };

        fs::create_dir_all(self.manifests_dir())?;
        fs::create_dir_all(self.staging_dir())?;

        let now_secs = unix_timestamp_secs();
        let seq = ENTRY_SEQ.fetch_add(1, Ordering::Relaxed);
        let entry_id = format!("q-{}-{now_secs}-{seq:04}", std::process::id());
        let staged_path = self.staging_dir().join(&entry_id);

        let moved_bytes = stage_fn(original_path, &staged_path)?;
        let bytes = if moved_bytes > 0 {
            moved_bytes
        } else {
            estimated_bytes
        };

        if let Some(current) = current_bytes {
            if let Err(err) = self.check_budget(current, bytes) {
                let _ = rollback_staged_payload(&staged_path, original_path);
                return Err(err);
            }
        }

        let entry = QuarantineEntry {
            schema_version: CURRENT_SCHEMA_VERSION,
            entry_id: entry_id.clone(),
            original_path: original_path.to_path_buf(),
            staged_path: staged_path.clone(),
            rule_id: rule_id.to_string(),
            bytes,
            quarantined_at_unix: now_secs,
        };

        if let Err(err) = self.write_manifest(&entry) {
            // Best-effort rollback so staged data is not orphaned without a manifest.
            let _ = rollback_staged_payload(&staged_path, original_path);
            return Err(err);
        }

        Ok(entry)
    }

    fn check_budget(&self, current_bytes: u64, incoming_bytes: u64) -> Result<()> {
        if let Some(limit) = self.max_total_bytes {
            if current_bytes.saturating_add(incoming_bytes) > limit {
                return Err(CoreError::Quarantine(format!(
                    "quarantine budget exceeded: current {current_bytes} + incoming {incoming_bytes} > limit {limit}"
                )));
            }
        }
        Ok(())
    }

    /// Lists all persisted [`QuarantineEntry`] records, optionally filtered by `rule_id`.
    pub fn list(&self, rule_id: Option<&str>) -> Result<Vec<QuarantineEntry>> {
        let manifests_dir = self.manifests_dir();
        if !manifests_dir.exists() {
            return Ok(Vec::new());
        }

        let mut entries = Vec::new();
        for dir_entry in fs::read_dir(&manifests_dir)? {
            let dir_entry = dir_entry?;
            let path = dir_entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let raw = fs::read_to_string(&path)?;
            let parsed: QuarantineEntry = serde_json::from_str(&raw)?;
            if let Some(filter) = rule_id {
                if parsed.rule_id != filter {
                    continue;
                }
            }
            entries.push(parsed);
        }

        entries.sort_by(|a, b| {
            a.quarantined_at_unix
                .cmp(&b.quarantined_at_unix)
                .then_with(|| a.entry_id.cmp(&b.entry_id))
        });

        Ok(entries)
    }

    /// Loads a single [`QuarantineEntry`] manifest by `entry_id`.
    pub fn get(&self, entry_id: &str) -> Result<QuarantineEntry> {
        validate_entry_id(entry_id)?;
        let path = self.manifest_path(entry_id);
        match fs::read_to_string(&path) {
            Ok(raw) => Ok(serde_json::from_str(&raw)?),
            Err(err) if err.kind() == ErrorKind::NotFound => {
                Err(CoreError::QuarantineEntryNotFound(entry_id.to_string()))
            }
            Err(err) => Err(CoreError::Io(err)),
        }
    }

    /// Restores a staged quarantine entry back to its `original_path` and removes its manifest.
    ///
    /// Directory-tree entries staged from filtered directories (for example `/tmp`) are merged
    /// back into the existing directory without removing unrelated files. When `overwrite` is
    /// `false`, colliding leaf files or incompatible object types return
    /// [`CoreError::QuarantineConflict`].
    pub fn restore(&self, entry_id: &str, overwrite: bool) -> Result<QuarantineEntry> {
        let entry = self.get(entry_id)?;
        check_symlink_safety(&entry.original_path)?;

        let staged_meta = match fs::symlink_metadata(&entry.staged_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(CoreError::Quarantine(format!(
                    "staged payload missing for entry '{}' at '{}'",
                    entry.entry_id,
                    entry.staged_path.display()
                )));
            }
            Err(err) => return Err(CoreError::Io(err)),
        };

        if staged_meta.file_type().is_symlink() {
            return Err(CoreError::UnsafePath {
                path: entry.staged_path.display().to_string(),
                reason: "staged payload is a symbolic link".to_string(),
            });
        }

        match fs::symlink_metadata(&entry.original_path) {
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if let Some(parent) = entry.original_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                move_path_no_follow(&entry.staged_path, &entry.original_path)?;
            }
            Ok(orig_meta) => {
                if orig_meta.file_type().is_symlink() {
                    return Err(CoreError::UnsafePath {
                        path: entry.original_path.display().to_string(),
                        reason: "restore destination is a symbolic link".to_string(),
                    });
                }

                if staged_meta.is_dir() && orig_meta.is_dir() {
                    if !overwrite {
                        check_merge_conflicts(&entry.staged_path, &entry.original_path)?;
                    }
                    move_merge_dir_no_follow(&entry.staged_path, &entry.original_path, overwrite)?;
                } else {
                    if !overwrite {
                        return Err(CoreError::QuarantineConflict(
                            entry.original_path.display().to_string(),
                        ));
                    }
                    remove_existing_no_follow(&entry.original_path)?;
                    if let Some(parent) = entry.original_path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    move_path_no_follow(&entry.staged_path, &entry.original_path)?;
                }
            }
            Err(err) => return Err(CoreError::Io(err)),
        }

        self.remove_manifest(&entry.entry_id)?;
        Ok(entry)
    }

    /// Permanently deletes a staged quarantine entry and its manifest.
    pub fn purge(&self, entry_id: &str) -> Result<QuarantineEntry> {
        let entry = self.get(entry_id)?;

        match fs::symlink_metadata(&entry.staged_path) {
            Ok(_) => remove_existing_no_follow(&entry.staged_path)?,
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(CoreError::Io(err)),
        }

        self.remove_manifest(&entry.entry_id)?;
        Ok(entry)
    }

    /// Permanently deletes all staged quarantine entries, returning total bytes purged.
    pub fn purge_all(&self) -> Result<u64> {
        let entries = self.list(None)?;
        let mut purged_bytes = 0u64;
        for entry in entries {
            let purged = self.purge(&entry.entry_id)?;
            purged_bytes = purged_bytes.saturating_add(purged.bytes);
        }
        Ok(purged_bytes)
    }

    /// Purges all entries whose age (`now - quarantined_at_unix`) is at least `max_age_secs`.
    pub fn prune_expired(&self, max_age_secs: u64) -> Result<Vec<QuarantineEntry>> {
        let now = unix_timestamp_secs();
        let entries = self.list(None)?;
        let mut pruned = Vec::new();

        for entry in entries {
            let age = now.saturating_sub(entry.quarantined_at_unix);
            if age >= max_age_secs {
                pruned.push(self.purge(&entry.entry_id)?);
            }
        }

        Ok(pruned)
    }

    fn manifests_dir(&self) -> PathBuf {
        self.root_dir.join("manifests")
    }

    fn staging_dir(&self) -> PathBuf {
        self.root_dir.join("staging")
    }

    fn manifest_path(&self, entry_id: &str) -> PathBuf {
        self.manifests_dir().join(format!("{entry_id}.json"))
    }

    fn remove_manifest(&self, entry_id: &str) -> Result<()> {
        let manifest = self.manifest_path(entry_id);
        match fs::remove_file(&manifest) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(CoreError::Io(err)),
        }
    }

    fn write_manifest(&self, entry: &QuarantineEntry) -> Result<()> {
        let json = serde_json::to_string_pretty(entry)?;
        let final_path = self.manifest_path(&entry.entry_id);
        let tmp_path = self
            .manifests_dir()
            .join(format!(".{}.json.tmp", entry.entry_id));

        let write_result = (|| -> std::io::Result<()> {
            let mut file = fs::File::create(&tmp_path)?;
            file.write_all(json.as_bytes())?;
            file.sync_all()?;
            fs::rename(&tmp_path, &final_path)?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(CoreError::Io(err));
        }

        Ok(())
    }
}

fn validate_entry_id(entry_id: &str) -> Result<()> {
    if entry_id.is_empty()
        || !entry_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(CoreError::InvalidArgument(format!(
            "invalid quarantine entry_id '{entry_id}'"
        )));
    }
    Ok(())
}

fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn rollback_staged_payload(staged_path: &Path, original_path: &Path) -> Result<()> {
    let Ok(staged_meta) = fs::symlink_metadata(staged_path) else {
        return Ok(());
    };
    let orig_is_dir = fs::symlink_metadata(original_path)
        .map(|m| m.is_dir())
        .unwrap_or(false);
    if staged_meta.is_dir() && orig_is_dir {
        move_merge_dir_no_follow(staged_path, original_path, true)
    } else {
        move_path_no_follow(staged_path, original_path)
    }
}

fn check_merge_conflicts(src_dir: &Path, dst_dir: &Path) -> Result<()> {
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let src_child = entry.path();
        let dst_child = dst_dir.join(entry.file_name());

        let src_meta = fs::symlink_metadata(&src_child)?;
        if src_meta.file_type().is_symlink() {
            return Err(CoreError::UnsafePath {
                path: src_child.display().to_string(),
                reason: "staged payload contains a symbolic link".to_string(),
            });
        }

        match fs::symlink_metadata(&dst_child) {
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Ok(dst_meta) => {
                if dst_meta.file_type().is_symlink() {
                    return Err(CoreError::UnsafePath {
                        path: dst_child.display().to_string(),
                        reason: "restore destination is a symbolic link".to_string(),
                    });
                }
                if src_meta.is_dir() && dst_meta.is_dir() {
                    check_merge_conflicts(&src_child, &dst_child)?;
                } else {
                    return Err(CoreError::QuarantineConflict(
                        dst_child.display().to_string(),
                    ));
                }
            }
            Err(err) => return Err(CoreError::Io(err)),
        }
    }
    Ok(())
}

fn move_merge_dir_no_follow(src_dir: &Path, dst_dir: &Path, overwrite: bool) -> Result<()> {
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let src_child = entry.path();
        let dst_child = dst_dir.join(entry.file_name());

        let src_meta = fs::symlink_metadata(&src_child)?;
        if src_meta.file_type().is_symlink() {
            return Err(CoreError::UnsafePath {
                path: src_child.display().to_string(),
                reason: "staged payload contains a symbolic link".to_string(),
            });
        }

        match fs::symlink_metadata(&dst_child) {
            Err(err) if err.kind() == ErrorKind::NotFound => {
                move_path_no_follow(&src_child, &dst_child)?;
            }
            Ok(dst_meta) => {
                if dst_meta.file_type().is_symlink() {
                    return Err(CoreError::UnsafePath {
                        path: dst_child.display().to_string(),
                        reason: "restore destination is a symbolic link".to_string(),
                    });
                }
                if src_meta.is_dir() && dst_meta.is_dir() {
                    move_merge_dir_no_follow(&src_child, &dst_child, overwrite)?;
                } else if overwrite {
                    remove_existing_no_follow(&dst_child)?;
                    move_path_no_follow(&src_child, &dst_child)?;
                } else {
                    return Err(CoreError::QuarantineConflict(
                        dst_child.display().to_string(),
                    ));
                }
            }
            Err(err) => return Err(CoreError::Io(err)),
        }
    }

    fs::remove_dir(src_dir)?;
    Ok(())
}

fn is_cross_device_error(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(18)
    }
    #[cfg(not(unix))]
    {
        err.raw_os_error() == Some(17)
    }
}

pub(crate) fn move_path_no_follow(src: &Path, dst: &Path) -> Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(err) if is_cross_device_error(&err) => {
            copy_no_follow(src, dst)?;
            remove_existing_no_follow(src)?;
            Ok(())
        }
        Err(err) => Err(CoreError::Io(err)),
    }
}

fn copy_no_follow(src: &Path, dst: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        return Err(CoreError::UnsafePath {
            path: src.display().to_string(),
            reason: "refusing to copy symbolic link".to_string(),
        });
    }

    if meta.is_file() {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(src, dst)?;
        return Ok(());
    }

    if meta.is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let child_src = entry.path();
            let child_meta = fs::symlink_metadata(&child_src)?;
            if child_meta.file_type().is_symlink() {
                continue;
            }
            let child_dst = dst.join(entry.file_name());
            copy_no_follow(&child_src, &child_dst)?;
        }
        return Ok(());
    }

    Err(CoreError::Quarantine(format!(
        "unsupported filesystem object type at '{}'",
        src.display()
    )))
}

fn remove_existing_no_follow(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || meta.is_file() {
        fs::remove_file(path)?;
        return Ok(());
    }
    if meta.is_dir() {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            remove_existing_no_follow(&entry.path())?;
        }
        fs::remove_dir(path)?;
        return Ok(());
    }
    fs::remove_file(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    static Q_TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn temp_workspace(label: &str) -> PathBuf {
        let id = Q_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "sweeprs-quarantine-test-{label}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn stage_list_and_restore_directory_roundtrip() {
        let root = temp_workspace("roundtrip");
        let manager = QuarantineManager::new(root.join(".sweeprs-quarantine")).unwrap();

        let target_dir = root.join("cache_dir");
        fs::create_dir_all(target_dir.join("nested")).unwrap();
        fs::write(target_dir.join("a.bin"), b"hello").unwrap();
        fs::write(target_dir.join("nested/b.bin"), b"world!").unwrap();

        let entry = manager
            .stage(&target_dir, "common.test.cache", 11)
            .expect("stage should succeed");
        assert!(!target_dir.exists());
        assert!(entry.staged_path.exists());
        assert_eq!(entry.bytes, 11);
        assert_eq!(manager.total_staged_bytes().unwrap(), 11);

        let listed = manager.list(Some("common.test.cache")).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].entry_id, entry.entry_id);

        let restored = manager.restore(&entry.entry_id, false).unwrap();
        assert_eq!(restored.original_path, target_dir);
        assert!(target_dir.join("a.bin").exists());
        assert_eq!(
            fs::read(target_dir.join("nested/b.bin")).unwrap(),
            b"world!"
        );
        assert!(manager.list(None).unwrap().is_empty());
        assert_eq!(manager.total_staged_bytes().unwrap(), 0);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn restore_merges_staged_directory_into_existing_directory() {
        let root = temp_workspace("merge-restore");
        let manager = QuarantineManager::new(root.join(".sweeprs-quarantine")).unwrap();

        let shared_tmp = root.join("tmp_root");
        fs::create_dir_all(shared_tmp.join("sub")).unwrap();
        fs::write(shared_tmp.join("keep.txt"), b"preserved").unwrap();
        fs::write(shared_tmp.join("sub/clean.log"), b"staged-log").unwrap();

        // Simulate a filtered stage that moved only sub/clean.log while leaving shared_tmp intact.
        let entry = manager
            .stage_with(&shared_tmp, "common.test.filtered", 10, |src, dst| {
                fs::create_dir_all(dst.join("sub"))?;
                fs::rename(src.join("sub/clean.log"), dst.join("sub/clean.log"))?;
                Ok(10)
            })
            .unwrap();

        assert!(shared_tmp.join("keep.txt").exists());
        assert!(!shared_tmp.join("sub/clean.log").exists());

        manager.restore(&entry.entry_id, false).unwrap();
        assert_eq!(fs::read(shared_tmp.join("keep.txt")).unwrap(), b"preserved");
        assert_eq!(
            fs::read(shared_tmp.join("sub/clean.log")).unwrap(),
            b"staged-log"
        );
        assert!(!entry.staged_path.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn restore_respects_conflict_unless_overwrite_enabled() {
        let root = temp_workspace("conflict");
        let manager = QuarantineManager::new(root.join(".sweeprs-quarantine")).unwrap();

        let file_path = root.join("artifact.log");
        fs::write(&file_path, b"original").unwrap();

        let entry = manager.stage(&file_path, "common.test.log", 8).unwrap();
        fs::write(&file_path, b"new-content").unwrap();

        let err = manager.restore(&entry.entry_id, false).unwrap_err();
        assert!(matches!(err, CoreError::QuarantineConflict(_)));

        manager.restore(&entry.entry_id, true).unwrap();
        assert_eq!(fs::read(&file_path).unwrap(), b"original");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn budget_and_prune_expired_are_enforced() {
        let root = temp_workspace("budget-prune");
        let manager =
            QuarantineManager::new_with_budget(root.join(".sweeprs-quarantine"), 20).unwrap();

        let f1 = root.join("one.tmp");
        let f2 = root.join("two.tmp");
        fs::write(&f1, vec![1u8; 12]).unwrap();
        fs::write(&f2, vec![2u8; 12]).unwrap();

        let e1 = manager.stage(&f1, "common.test.one", 12).unwrap();
        assert_eq!(manager.total_staged_bytes().unwrap(), 12);

        let err = manager.stage(&f2, "common.test.two", 12).unwrap_err();
        assert!(matches!(err, CoreError::Quarantine(_)));
        assert!(f2.exists());

        // Fresh entry should survive a long max-age prune.
        assert!(manager.prune_expired(3600).unwrap().is_empty());
        assert!(manager.get(&e1.entry_id).is_ok());

        // Zero-age prune removes everything.
        let pruned = manager.prune_expired(0).unwrap();
        assert_eq!(pruned.len(), 1);
        assert_eq!(pruned[0].entry_id, e1.entry_id);
        assert!(manager.list(None).unwrap().is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn purge_removes_staged_payload_and_manifest() {
        let root = temp_workspace("purge");
        let manager = QuarantineManager::new(root.join(".sweeprs-quarantine")).unwrap();

        let file_path = root.join("old.tmp");
        fs::write(&file_path, b"temp-bytes").unwrap();

        let entry = manager.stage(&file_path, "common.test.temp", 10).unwrap();
        let purged = manager.purge(&entry.entry_id).unwrap();
        assert_eq!(purged.entry_id, entry.entry_id);
        assert!(!entry.staged_path.exists());
        assert!(matches!(
            manager.get(&entry.entry_id),
            Err(CoreError::QuarantineEntryNotFound(_))
        ));

        let _ = fs::remove_dir_all(&root);
    }
}
