//! Safety policies, protected-path boundaries, and symlink guards.

use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};
use crate::model::{
    default_schema_version, BoundaryPosture, CleanupCandidate, ExecutionMode, RiskTier, TargetKind,
    TargetProfile, CURRENT_SCHEMA_VERSION,
};

/// Conservative default per-run byte cap (10 GiB).
pub const DEFAULT_MAX_BYTES_PER_RUN: u64 = 10 * 1024 * 1024 * 1024;

/// Default minimum free space headroom preserved on the quarantine volume (64 MiB).
pub const DEFAULT_MIN_FREE_HEADROOM_BYTES: u64 = 64 * 1024 * 1024;

const fn default_min_free_headroom_bytes() -> u64 {
    DEFAULT_MIN_FREE_HEADROOM_BYTES
}

/// Vendor-free operator configuration DTO for selectively overriding [`SafetyPolicy`]
/// and quarantine defaults from declarative config files.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyOverride {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub max_risk_tier: Option<RiskTier>,
    #[serde(default)]
    pub max_bytes_per_run: Option<u64>,
    #[serde(default)]
    pub min_free_headroom_bytes: Option<u64>,
    #[serde(default)]
    pub allow_permanent_delete: Option<bool>,
    #[serde(default)]
    pub allow_host_bridge: Option<bool>,
    #[serde(default)]
    pub allow_privileged_override: Option<bool>,
    #[serde(default)]
    pub enforce_confined_roots: Option<bool>,
    #[serde(default)]
    pub enforce_immutable_protection: Option<bool>,
    #[serde(default)]
    pub extra_protected_prefixes: Vec<PathBuf>,
    #[serde(default)]
    pub quarantine_dir: Option<PathBuf>,
    #[serde(default)]
    pub quarantine_max_total_bytes: Option<u64>,
}

impl Default for PolicyOverride {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            max_risk_tier: None,
            max_bytes_per_run: None,
            min_free_headroom_bytes: None,
            allow_permanent_delete: None,
            allow_host_bridge: None,
            allow_privileged_override: None,
            enforce_confined_roots: None,
            enforce_immutable_protection: None,
            extra_protected_prefixes: Vec::new(),
            quarantine_dir: None,
            quarantine_max_total_bytes: None,
        }
    }
}

/// Policy rules governing which cleanup targets and execution modes are permitted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyPolicy {
    pub max_risk_tier: RiskTier,
    pub max_bytes_per_run: u64,
    #[serde(default = "default_min_free_headroom_bytes")]
    pub min_free_headroom_bytes: u64,
    pub require_quarantine_for_destructive: bool,
    pub allow_permanent_delete: bool,
    pub allow_symlinks: bool,
    pub allow_privileged_override: bool,
    pub allow_host_bridge: bool,
    pub enforce_immutable_protection: bool,
    pub enforce_confined_roots: bool,
    pub protected_prefixes: Vec<PathBuf>,
}

impl SafetyPolicy {
    /// Constructs conservative default guardrails tailored to the detected [`TargetProfile`].
    pub fn default_for(profile: &TargetProfile) -> Self {
        let is_privileged_override = profile.boundary == BoundaryPosture::PrivilegedOverride;
        let max_risk_tier = if is_privileged_override {
            RiskTier::Safe
        } else {
            RiskTier::Caution
        };

        Self {
            max_risk_tier,
            max_bytes_per_run: DEFAULT_MAX_BYTES_PER_RUN,
            min_free_headroom_bytes: DEFAULT_MIN_FREE_HEADROOM_BYTES,
            require_quarantine_for_destructive: true,
            allow_permanent_delete: !is_privileged_override,
            allow_symlinks: false,
            allow_privileged_override: false,
            allow_host_bridge: false,
            enforce_immutable_protection: true,
            enforce_confined_roots: true,
            protected_prefixes: default_protected_prefixes(profile),
        }
    }

    /// Returns a new [`SafetyPolicy`] with any present fields in `ov` applied and
    /// non-empty `extra_protected_prefixes` appended.
    #[must_use]
    pub fn with_override(&self, ov: &PolicyOverride) -> Self {
        let mut policy = self.clone();

        if let Some(max_risk_tier) = ov.max_risk_tier {
            policy.max_risk_tier = max_risk_tier;
        }
        if let Some(max_bytes_per_run) = ov.max_bytes_per_run {
            policy.max_bytes_per_run = max_bytes_per_run;
        }
        if let Some(min_free_headroom_bytes) = ov.min_free_headroom_bytes {
            policy.min_free_headroom_bytes = min_free_headroom_bytes;
        }
        if let Some(allow_permanent_delete) = ov.allow_permanent_delete {
            policy.allow_permanent_delete = allow_permanent_delete;
        }
        if let Some(allow_host_bridge) = ov.allow_host_bridge {
            policy.allow_host_bridge = allow_host_bridge;
        }
        if let Some(allow_privileged_override) = ov.allow_privileged_override {
            policy.allow_privileged_override = allow_privileged_override;
        }
        if let Some(enforce_confined_roots) = ov.enforce_confined_roots {
            policy.enforce_confined_roots = enforce_confined_roots;
        }
        if let Some(enforce_immutable_protection) = ov.enforce_immutable_protection {
            policy.enforce_immutable_protection = enforce_immutable_protection;
        }

        for prefix in &ov.extra_protected_prefixes {
            if !path_is_effectively_empty(prefix) && !policy.protected_prefixes.contains(prefix) {
                policy.protected_prefixes.push(prefix.clone());
            }
        }

        policy
    }

    /// Returns `true` if `path` matches an exact protected root, a policy protected prefix,
    /// or a profile `denied_prefixes` entry.
    pub fn is_protected_path(&self, path: &Path, profile: &TargetProfile) -> bool {
        if is_exact_protected_root(path, profile) {
            return true;
        }

        if path_is_effectively_empty(path) {
            return true;
        }

        self.protected_prefixes
            .iter()
            .chain(profile.denied_prefixes.iter())
            .any(|prefix| prefix_matches(path, prefix))
    }

    /// Validates a [`CleanupCandidate`] for mutation against this policy and [`TargetProfile`].
    ///
    /// Advisory-only candidates and [`TargetKind::MaintenanceAdvisory`] are rejected here so
    /// mutation paths cannot bypass advisory gates.
    pub fn validate_candidate(
        &self,
        candidate: &CleanupCandidate,
        profile: &TargetProfile,
    ) -> Result<()> {
        self.validate_candidate_inner(candidate, profile, false)
    }

    /// Validates a [`CleanupCandidate`] during analyze-only discovery, permitting advisory
    /// candidates while still enforcing path, boundary, and risk-tier guardrails.
    pub(crate) fn validate_candidate_for_scan(
        &self,
        candidate: &CleanupCandidate,
        profile: &TargetProfile,
    ) -> Result<()> {
        self.validate_candidate_inner(candidate, profile, true)
    }

    fn validate_candidate_inner(
        &self,
        candidate: &CleanupCandidate,
        profile: &TargetProfile,
        allow_advisory: bool,
    ) -> Result<()> {
        if candidate.risk_tier > self.max_risk_tier {
            return Err(CoreError::PolicyViolation(format!(
                "candidate '{}' risk tier '{}' exceeds policy maximum '{}'",
                candidate.id, candidate.risk_tier, self.max_risk_tier
            )));
        }

        if !allow_advisory
            && (candidate.advisory_only || candidate.target_kind == TargetKind::MaintenanceAdvisory)
        {
            return Err(CoreError::PolicyViolation(format!(
                "candidate '{}' is advisory-only and cannot be mutated",
                candidate.id
            )));
        }

        if !allow_advisory
            && profile
                .attributes
                .get("execution_capability")
                .map(String::as_str)
                == Some("read_only_guest_inspect")
        {
            return Err(CoreError::PolicyViolation(format!(
                "candidate '{}' belongs to a read-only guest target and cannot be mutated",
                candidate.id
            )));
        }

        if has_parent_dir_component(&candidate.path) {
            return Err(CoreError::UnsafePath {
                path: candidate.path.display().to_string(),
                reason: "parent directory traversal ('..') is forbidden".to_string(),
            });
        }

        if !is_absolute_path(&candidate.path) {
            return Err(CoreError::UnsafePath {
                path: candidate.path.display().to_string(),
                reason: "candidate path must be absolute".to_string(),
            });
        }

        if profile.boundary == BoundaryPosture::PrivilegedOverride
            && !self.allow_privileged_override
            && (candidate.risk_tier > RiskTier::Safe
                || !is_under_user_roots(&candidate.path, profile))
        {
            return Err(CoreError::PolicyViolation(format!(
                "privileged override boundary blocks '{}' unless allow_privileged_override is enabled",
                candidate.path.display()
            )));
        }

        if profile.boundary == BoundaryPosture::IsolatedGuest
            && !self.allow_host_bridge
            && is_declared_host_bridge_path(&candidate.path, profile)
        {
            return Err(CoreError::PolicyViolation(format!(
                "guest host-bridge access to '{}' is blocked by policy (allow_host_bridge = false)",
                candidate.path.display()
            )));
        }

        if self.enforce_confined_roots {
            if !profile.confined_roots.is_empty() {
                if !is_under_any_root(&candidate.path, &profile.confined_roots) {
                    return Err(CoreError::PolicyViolation(format!(
                        "path '{}' escapes confined_roots boundaries",
                        candidate.path.display()
                    )));
                }
            } else if profile.boundary == BoundaryPosture::ScopedSandbox
                && !is_under_user_roots(&candidate.path, profile)
            {
                return Err(CoreError::PolicyViolation(format!(
                    "path '{}' escapes scoped sandbox boundaries",
                    candidate.path.display()
                )));
            }
        }

        if profile.is_immutable
            && self.enforce_immutable_protection
            && is_immutable_system_path(&candidate.path)
        {
            return Err(CoreError::PolicyViolation(format!(
                "immutable target boundary forbids modifying '{}'",
                candidate.path.display()
            )));
        }

        if self.is_protected_path(&candidate.path, profile) {
            return Err(CoreError::PolicyViolation(format!(
                "path '{}' is protected by safety policy",
                candidate.path.display()
            )));
        }

        // Host symlink checks are meaningless for read-only guest targets:
        // the path lives behind a runtime boundary, not on this host's
        // filesystem (host metadata may be missing or unreadable, e.g. a
        // guest home under a host-protected root).
        let read_only_guest = profile
            .attributes
            .get("execution_capability")
            .map(String::as_str)
            == Some("read_only_guest_inspect");
        if !self.allow_symlinks && candidate.path.is_absolute() && !read_only_guest {
            check_symlink_safety(&candidate.path)?;
            check_scoped_ancestors_no_symlinks(&candidate.path, profile)?;
        }

        Ok(())
    }

    /// Validates whether `mode` is permissible for `candidate` under this policy.
    pub fn validate_execution_mode(
        &self,
        candidate: &CleanupCandidate,
        mode: ExecutionMode,
    ) -> Result<()> {
        match mode {
            ExecutionMode::AnalyzeOnly | ExecutionMode::Quarantine => Ok(()),
            ExecutionMode::PermanentDelete => {
                if !self.allow_permanent_delete {
                    return Err(CoreError::PolicyViolation(format!(
                        "permanent_delete is disabled by safety policy for candidate '{}'",
                        candidate.id
                    )));
                }
                if self.require_quarantine_for_destructive
                    && (candidate.risk_tier == RiskTier::Destructive || !candidate.reversible)
                {
                    return Err(CoreError::PolicyViolation(format!(
                        "candidate '{}' requires quarantine staging before permanent deletion",
                        candidate.id
                    )));
                }
                Ok(())
            }
        }
    }
}

/// Checks whether `path` is protected by default baseline rules for `profile`.
pub fn is_protected_path(path: &Path, profile: &TargetProfile) -> bool {
    SafetyPolicy::default_for(profile).is_protected_path(path, profile)
}

/// Verifies that `path` is absolute, contains no `..` traversal components, and is not a
/// symbolic link using non-following metadata inspection.
pub fn check_symlink_safety(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Err(CoreError::UnsafePath {
            path: String::new(),
            reason: "empty path".to_string(),
        });
    }

    if has_parent_dir_component(path) {
        return Err(CoreError::UnsafePath {
            path: path.display().to_string(),
            reason: "parent directory traversal ('..') is forbidden".to_string(),
        });
    }

    if !is_absolute_path(path) {
        return Err(CoreError::UnsafePath {
            path: path.display().to_string(),
            reason: "path must be absolute".to_string(),
        });
    }

    inspect_single_path_no_follow(path)
}

fn inspect_single_path_no_follow(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::UnsafePath {
                    path: path.display().to_string(),
                    reason: "target is a symbolic link".to_string(),
                });
            }
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CoreError::Io(err)),
    }
}

fn check_scoped_ancestors_no_symlinks(path: &Path, profile: &TargetProfile) -> Result<()> {
    let mut roots: Vec<&Path> = vec![
        profile.home_dir.as_path(),
        profile.temp_dir.as_path(),
        profile.cache_dir.as_path(),
    ];
    for root in &profile.confined_roots {
        roots.push(root.as_path());
    }

    let norm_path = normalize_lexical(path);
    for root in roots {
        if root.as_os_str().is_empty() || !root.is_absolute() {
            continue;
        }
        let norm_root = normalize_lexical(root);
        if norm_path.starts_with(&norm_root) && norm_path != norm_root {
            let Ok(rel) = norm_path.strip_prefix(&norm_root) else {
                continue;
            };
            let mut cur = norm_root;
            for comp in rel.components() {
                cur.push(comp.as_os_str());
                inspect_single_path_no_follow(&cur)?;
            }
        }
    }

    Ok(())
}

fn default_protected_prefixes(profile: &TargetProfile) -> Vec<PathBuf> {
    let mut prefixes = profile.denied_prefixes.clone();

    if !profile.home_dir.as_os_str().is_empty() {
        prefixes.push(profile.home_dir.join(".ssh"));
        prefixes.push(profile.home_dir.join(".gnupg"));
    }

    if !is_drive_or_backslash_path(&profile.home_dir) {
        // Skip a system prefix that IS the profile home itself (e.g. a
        // container/WSL guest whose user home is `/root`): protecting it
        // would block the guest user's own caches, while `~/.ssh` above
        // remains protected. Other users' homes stay protected.
        let home_norm = normalize_lexical(&profile.home_dir);
        prefixes.extend(
            [
                "/bin", "/sbin", "/usr", "/etc", "/lib", "/lib64", "/boot", "/dev", "/proc",
                "/sys", "/run", "/root",
            ]
            .into_iter()
            .map(PathBuf::from)
            .filter(|prefix| normalize_lexical(prefix) != home_norm),
        );

        if profile.is_immutable {
            prefixes.extend([
                PathBuf::from("/ostree"),
                PathBuf::from("/nix"),
                PathBuf::from("/nix/store"),
                PathBuf::from("/sysroot"),
            ]);
        }
    }

    prefixes
}

fn is_exact_protected_root(path: &Path, profile: &TargetProfile) -> bool {
    if is_drive_or_backslash_path(path) {
        let norm = normalize_drive_str(path);
        let bytes = norm.as_bytes();
        if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return true;
        }
        let mut exact_roots = vec![
            normalize_drive_str(&profile.home_dir),
            normalize_drive_str(&profile.temp_dir),
            normalize_drive_str(&profile.cache_dir),
        ];
        for root in &profile.confined_roots {
            exact_roots.push(normalize_drive_str(root));
        }
        return exact_roots
            .iter()
            .any(|root| !root.is_empty() && norm == *root);
    }

    let norm = normalize_lexical(path);
    let mut exact_roots = vec![
        PathBuf::from("/"),
        PathBuf::from("/home"),
        PathBuf::from("/Users"),
        PathBuf::from("/var"),
        PathBuf::from("/tmp"),
        PathBuf::from("/var/tmp"),
        PathBuf::from("/mnt"),
        PathBuf::from("/opt"),
        PathBuf::from("/data"),
        normalize_lexical(&profile.home_dir),
        normalize_lexical(&profile.temp_dir),
        normalize_lexical(&profile.cache_dir),
    ];
    for root in &profile.confined_roots {
        exact_roots.push(normalize_lexical(root));
    }

    exact_roots
        .iter()
        .any(|root| !root.as_os_str().is_empty() && norm == *root)
}

fn is_immutable_system_path(path: &Path) -> bool {
    let norm = normalize_lexical(path);
    [
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/ostree",
        "/nix/store",
        "/sysroot",
    ]
    .iter()
    .any(|prefix| norm.starts_with(prefix))
}

fn is_declared_host_bridge_path(path: &Path, profile: &TargetProfile) -> bool {
    let Some(raw) = profile.attributes.get("host_bridge_prefixes") else {
        return false;
    };
    raw.split([',', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .any(|prefix| prefix_matches(path, Path::new(prefix)))
}

fn is_under_user_roots(path: &Path, profile: &TargetProfile) -> bool {
    is_under_any_root(
        path,
        &[
            profile.home_dir.clone(),
            profile.temp_dir.clone(),
            profile.cache_dir.clone(),
        ],
    )
}

fn is_under_any_root(path: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|root| {
        if path_is_effectively_empty(root) {
            return false;
        }
        if is_drive_or_backslash_path(path) || is_drive_or_backslash_path(root) {
            let norm_path = normalize_drive_str(path);
            let norm_root = normalize_drive_str(root);
            norm_path != norm_root && drive_prefix_matches(&norm_path, &norm_root)
        } else {
            let norm_path = normalize_lexical(path);
            let norm_root = normalize_lexical(root);
            norm_path != norm_root && norm_path.starts_with(&norm_root)
        }
    })
}

fn has_parent_dir_component(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    if raw.split(['/', '\\']).any(|seg| seg == "..") {
        return true;
    }
    path.components().any(|c| matches!(c, Component::ParentDir))
}

fn is_absolute_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    let bytes = s.as_bytes();
    let has_drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    let has_unc = s.starts_with(r"\\");
    let has_posix_root = s.starts_with('/');
    has_drive || has_unc || has_posix_root || path.is_absolute()
}

fn is_drive_or_backslash_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    let bytes = s.as_bytes();
    (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':') || s.contains('\\')
}

fn path_is_effectively_empty(path: &Path) -> bool {
    if is_drive_or_backslash_path(path) {
        normalize_drive_str(path).is_empty()
    } else {
        normalize_lexical(path).as_os_str().is_empty()
    }
}

fn prefix_matches(path: &Path, prefix: &Path) -> bool {
    if is_drive_or_backslash_path(path) || is_drive_or_backslash_path(prefix) {
        let norm_path = normalize_drive_str(path);
        let norm_prefix = normalize_drive_str(prefix);
        return drive_prefix_matches(&norm_path, &norm_prefix);
    }

    let norm_path = normalize_lexical(path);
    let norm_prefix = normalize_lexical(prefix);
    !norm_prefix.as_os_str().is_empty() && norm_path.starts_with(&norm_prefix)
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn normalize_drive_str(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let parts: Vec<&str> = raw
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect();
    parts.join("/").to_ascii_lowercase()
}

fn drive_prefix_matches(norm_path: &str, norm_prefix: &str) -> bool {
    if norm_prefix.is_empty() {
        return false;
    }
    if norm_path == norm_prefix {
        return true;
    }
    norm_path
        .strip_prefix(norm_prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::model::PrivilegeLevel;

    #[cfg(unix)]
    use std::sync::atomic::{AtomicU64, Ordering};

    #[cfg(unix)]
    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unix_host_profile(home: PathBuf, temp: PathBuf) -> TargetProfile {
        TargetProfile {
            target_id: "unix_host".to_string(),
            family_tags: vec!["tag_alpha".to_string()],
            abi: "sys_abi".to_string(),
            init_system: Some("svc_init".to_string()),
            is_immutable: false,
            privilege: PrivilegeLevel::User,
            boundary: BoundaryPosture::DirectHost,
            arch: "x86_64".to_string(),
            cache_dir: home.join(".cache"),
            home_dir: home,
            temp_dir: temp,
            confined_roots: Vec::new(),
            denied_prefixes: Vec::new(),
            attributes: BTreeMap::new(),
        }
    }

    fn candidate(path: PathBuf, risk_tier: RiskTier, target_kind: TargetKind) -> CleanupCandidate {
        CleanupCandidate {
            id: "cand-1".to_string(),
            rule_id: "test.rule".to_string(),
            path,
            estimated_bytes: 1024,
            file_count: 2,
            risk_tier,
            target_kind,
            reason: "test".to_string(),
            reversible: true,
            advisory_only: false,
            filter: Default::default(),
        }
    }

    #[cfg(unix)]
    fn unique_temp_dir(label: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "sweeprs-policy-test-{label}-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn protected_paths_block_system_and_exact_roots() {
        let profile = unix_host_profile(PathBuf::from("/home/dev"), PathBuf::from("/tmp"));
        let policy = SafetyPolicy::default_for(&profile);

        assert!(policy.is_protected_path(Path::new("/"), &profile));
        assert!(policy.is_protected_path(Path::new("/etc"), &profile));
        assert!(policy.is_protected_path(Path::new("/etc/passwd"), &profile));
        assert!(policy.is_protected_path(Path::new("/usr/bin"), &profile));
        assert!(policy.is_protected_path(Path::new("/home/dev"), &profile));
        assert!(policy.is_protected_path(Path::new("/home/dev/.ssh/id_ed25519"), &profile));
        assert!(!policy.is_protected_path(Path::new("/home/dev/.cache/pkg"), &profile));
        assert!(!is_protected_path(
            Path::new("/tmp/my-build-cache"),
            &profile
        ));
    }

    #[test]
    fn protected_prefixes_do_not_include_own_home_root() {
        // Guest/container profile whose home IS `/root`: its own caches stay
        // analyzable while credentials under it remain protected.
        let mut profile = unix_host_profile(PathBuf::from("/root"), PathBuf::from("/tmp"));
        profile.attributes.insert(
            "execution_capability".to_string(),
            "read_only_guest_inspect".to_string(),
        );
        let policy = SafetyPolicy::default_for(&profile);
        assert!(!policy.is_protected_path(Path::new("/root/.cache/pip"), &profile));
        assert!(policy.is_protected_path(Path::new("/root/.ssh/id_ed25519"), &profile));
        assert!(policy.is_protected_path(Path::new("/etc/passwd"), &profile));
        // Scan validation must not consult host symlink metadata for guest
        // paths (host `/root` may be unreadable to the scanning user).
        let cand = candidate(
            PathBuf::from("/root/.cache/pip"),
            RiskTier::Safe,
            TargetKind::Cache,
        );
        assert!(policy.validate_candidate_for_scan(&cand, &profile).is_ok());
    }

    #[test]
    fn read_only_guest_profile_allows_scan_but_blocks_mutation() {
        let mut profile = unix_host_profile(PathBuf::from("/home/dev"), PathBuf::from("/tmp"));
        profile.attributes.insert(
            "execution_capability".to_string(),
            "read_only_guest_inspect".to_string(),
        );
        let policy = SafetyPolicy::default_for(&profile);
        let cand = candidate(
            PathBuf::from("/home/dev/.cache/app"),
            RiskTier::Safe,
            TargetKind::Cache,
        );
        assert!(policy.validate_candidate_for_scan(&cand, &profile).is_ok());
        assert!(matches!(
            policy.validate_candidate(&cand, &profile),
            Err(CoreError::PolicyViolation(_))
        ));
    }

    #[test]
    fn guest_target_blocks_declared_host_bridge_unless_allowed() {
        let mut profile = unix_host_profile(PathBuf::from("/home/dev"), PathBuf::from("/tmp"));
        profile.target_id = "guest_target".to_string();
        profile.boundary = BoundaryPosture::IsolatedGuest;
        profile
            .attributes
            .insert("host_bridge_prefixes".to_string(), "/mnt/host".to_string());

        let mut policy = SafetyPolicy::default_for(&profile);
        let host_cand = candidate(
            PathBuf::from("/mnt/host/Users/dev/Temp"),
            RiskTier::Safe,
            TargetKind::Temp,
        );
        assert!(matches!(
            policy.validate_candidate(&host_cand, &profile),
            Err(CoreError::PolicyViolation(_))
        ));

        policy.allow_host_bridge = true;
        assert!(policy.validate_candidate(&host_cand, &profile).is_ok());
    }

    #[test]
    fn denied_prefixes_and_confined_roots_are_enforced() {
        let mut profile = unix_host_profile(
            PathBuf::from("/sandbox/home"),
            PathBuf::from("/sandbox/tmp"),
        );
        profile.target_id = "sandbox_target".to_string();
        profile.boundary = BoundaryPosture::ScopedSandbox;
        profile.confined_roots = vec![
            PathBuf::from("/sandbox/home"),
            PathBuf::from("/sandbox/tmp"),
        ];
        profile.denied_prefixes = vec![PathBuf::from("/sandbox/home/private")];

        let mut policy = SafetyPolicy::default_for(&profile);

        let escaped = candidate(
            PathBuf::from("/var/cache/app"),
            RiskTier::Safe,
            TargetKind::Cache,
        );
        assert!(matches!(
            policy.validate_candidate(&escaped, &profile),
            Err(CoreError::PolicyViolation(_))
        ));

        let denied = candidate(
            PathBuf::from("/sandbox/home/private/notes"),
            RiskTier::Safe,
            TargetKind::Cache,
        );
        assert!(matches!(
            policy.validate_candidate(&denied, &profile),
            Err(CoreError::PolicyViolation(_))
        ));

        let inside = candidate(
            PathBuf::from("/sandbox/home/.cache/app"),
            RiskTier::Safe,
            TargetKind::Cache,
        );
        assert!(policy.validate_candidate(&inside, &profile).is_ok());

        policy.enforce_confined_roots = false;
        assert!(policy.validate_candidate(&escaped, &profile).is_ok());
    }

    #[test]
    fn drive_letter_denied_prefixes_are_enforced_case_insensitively() {
        let mut profile = unix_host_profile(
            PathBuf::from(r"C:\Users\alex"),
            PathBuf::from(r"C:\Users\alex\AppData\Local\Temp"),
        );
        profile.target_id = "drive_target".to_string();
        profile.cache_dir = PathBuf::from(r"C:\Users\alex\AppData\Local");
        profile.denied_prefixes = vec![
            PathBuf::from(r"C:\SystemRoot"),
            PathBuf::from(r"C:\Programs"),
        ];

        let policy = SafetyPolicy::default_for(&profile);
        assert!(policy.is_protected_path(Path::new(r"C:\SystemRoot\Sys32"), &profile));
        assert!(policy.is_protected_path(Path::new(r"c:\systemroot\sys32\drivers"), &profile));
        assert!(policy.is_protected_path(Path::new(r"C:"), &profile));
        assert!(!policy.is_protected_path(
            Path::new(r"C:\Users\alex\AppData\Local\pkg\Cache"),
            &profile
        ));
    }

    #[test]
    fn advisory_and_excess_risk_are_rejected_for_mutation() {
        let profile = unix_host_profile(PathBuf::from("/home/dev"), PathBuf::from("/tmp"));
        let policy = SafetyPolicy::default_for(&profile);

        let advisory = candidate(
            PathBuf::from("/home/dev/.cache/disk-image"),
            RiskTier::Safe,
            TargetKind::MaintenanceAdvisory,
        );
        assert!(matches!(
            policy.validate_candidate(&advisory, &profile),
            Err(CoreError::PolicyViolation(_))
        ));
        assert!(policy
            .validate_candidate_for_scan(&advisory, &profile)
            .is_ok());

        let destructive = candidate(
            PathBuf::from("/home/dev/.cache/huge"),
            RiskTier::Destructive,
            TargetKind::Cache,
        );
        assert!(matches!(
            policy.validate_candidate(&destructive, &profile),
            Err(CoreError::PolicyViolation(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn check_symlink_safety_rejects_symlinks_and_parent_hops() {
        let dir = unique_temp_dir("symlink");
        let real_target = dir.join("real_dir");
        std::fs::create_dir_all(&real_target).unwrap();

        let link_path = dir.join("evil_link");
        std::os::unix::fs::symlink(&real_target, &link_path).unwrap();

        assert!(check_symlink_safety(&real_target).is_ok());
        assert!(matches!(
            check_symlink_safety(&link_path),
            Err(CoreError::UnsafePath { .. })
        ));
        assert!(matches!(
            check_symlink_safety(&dir.join("real_dir/../real_dir")),
            Err(CoreError::UnsafePath { .. })
        ));

        let profile = unix_host_profile(dir.clone(), dir.clone());
        let policy = SafetyPolicy::default_for(&profile);
        let nested_via_link = candidate(link_path.join("child"), RiskTier::Safe, TargetKind::Cache);
        assert!(matches!(
            policy.validate_candidate(&nested_via_link, &profile),
            Err(CoreError::UnsafePath { .. })
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn policy_override_applies_some_fields_and_appends_extra_protected_prefixes() {
        let profile = unix_host_profile(PathBuf::from("/home/dev"), PathBuf::from("/tmp"));
        let base = SafetyPolicy::default_for(&profile);

        let ov: PolicyOverride = serde_json::from_str(
            r#"{
                "max_risk_tier": "moderate",
                "max_bytes_per_run": 4096,
                "min_free_headroom_bytes": 1024,
                "allow_permanent_delete": false,
                "allow_host_bridge": true,
                "allow_privileged_override": true,
                "enforce_confined_roots": false,
                "enforce_immutable_protection": false,
                "extra_protected_prefixes": ["/opt/vault", "", "/opt/vault"],
                "quarantine_dir": "/var/quarantine",
                "quarantine_max_total_bytes": 8192
            }"#,
        )
        .unwrap();

        assert_eq!(ov.schema_version, CURRENT_SCHEMA_VERSION);
        assert_eq!(ov.quarantine_dir, Some(PathBuf::from("/var/quarantine")));
        assert_eq!(ov.quarantine_max_total_bytes, Some(8192));

        let overridden = base.with_override(&ov);
        assert_eq!(overridden.max_risk_tier, RiskTier::Moderate);
        assert_eq!(overridden.max_bytes_per_run, 4096);
        assert_eq!(overridden.min_free_headroom_bytes, 1024);
        assert!(!overridden.allow_permanent_delete);
        assert!(overridden.allow_host_bridge);
        assert!(overridden.allow_privileged_override);
        assert!(!overridden.enforce_confined_roots);
        assert!(!overridden.enforce_immutable_protection);
        assert!(overridden.is_protected_path(Path::new("/opt/vault/secrets.db"), &profile));
        assert_eq!(
            overridden
                .protected_prefixes
                .iter()
                .filter(|p| *p == &PathBuf::from("/opt/vault"))
                .count(),
            1
        );

        let empty_ov = PolicyOverride::default();
        assert_eq!(empty_ov.schema_version, CURRENT_SCHEMA_VERSION);
        assert_eq!(base.with_override(&empty_ov), base);
    }
}
