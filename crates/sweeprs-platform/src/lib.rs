//! Cross-platform OS profile detection, boundary enforcement, and symlink/reparse-safe
//! filesystem operations for `sweeprs`.
//!
//! `sweeprs-platform` implements `sweeprs_core::PlatformAdapter` via
//! [`HostPlatformAdapter`] backed by [`PlatformDetector`] and dedicated,
//! unit-testable platform modules:
//! - [`linux`] — `/etc/os-release`, `gnu`/`musl`, init systems, immutable & container checks
//! - [`macos`] — `~/Library/{Caches,Logs}`, Homebrew hints, TCC & APFS/Time Machine advisories
//! - [`android`] — Termux `$PREFIX`/`$HOME` sandbox & advisory `su` detection
//! - [`windows_native`] — Windows env placeholders, NTFS reparse guards, VHDX compaction advisory
//! - [`windows_wsl`] — WSL1/WSL2 `/proc/version` probing & `/mnt/<drive>` boundary isolation

pub mod android;
pub mod config;
pub mod duplicates;
pub mod inspector;
pub mod linux;
pub mod macos;
pub mod runtime;
pub mod targets;
#[cfg(unix)]
pub mod unix_fs;
pub mod windows_native;
pub mod windows_wsl;

pub use duplicates::{
    scan_duplicates, DuplicateFileEntry, DuplicateGroup, DuplicateReport, DuplicateScanRequest,
};
pub use inspector::{
    detect_running_browsers, inspect_startup_and_apps, toggle_xdg_autostart_entry,
    InstalledAppEntry, RunningProgram, StartupCategory, StartupEntry, SystemInspectionSnapshot,
};
pub use targets::{
    discover_live_targets, discover_targets_with_runner, CommandOutput, OsTargetCommandRunner,
    TargetCapability, TargetCommandRunner, VirtualTarget, VirtualTargetKind,
};

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

use sweeprs_core::{
    AnalyzeReport, AnalyzeRequest, BoundaryPosture, CleanupFilter, CoreError, DiskUsageNode,
    LockGuard, PlatformAdapter, RuleDefinition, SafetyPolicy, TargetKind, TargetProfile,
    CURRENT_SCHEMA_VERSION,
};
use thiserror::Error;

/// Errors raised by platform probing, template expansion, or filesystem guards.
#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("boundary policy violation: {0}")]
    BoundaryViolation(String),

    #[error("refusing symlink, junction, or reparse point: {0}")]
    SymlinkOrReparsePoint(String),

    #[error("invalid or unsafe path: {0}")]
    InvalidPath(String),

    #[error("unsupported platform operation: {0}")]
    Unsupported(String),
}

/// Crate-local result alias for [`PlatformError`].
pub type Result<T> = std::result::Result<T, PlatformError>;

impl From<PlatformError> for io::Error {
    fn from(err: PlatformError) -> Self {
        let kind = match &err {
            PlatformError::Io(inner) => inner.kind(),
            PlatformError::BoundaryViolation(_) | PlatformError::SymlinkOrReparsePoint(_) => {
                io::ErrorKind::PermissionDenied
            }
            PlatformError::InvalidPath(_) => io::ErrorKind::InvalidInput,
            PlatformError::Unsupported(_) => io::ErrorKind::Unsupported,
        };
        io::Error::new(kind, err.to_string())
    }
}

pub(crate) fn to_core_error(err: PlatformError) -> CoreError {
    match err {
        PlatformError::Io(inner) => CoreError::Io(inner),
        PlatformError::BoundaryViolation(msg) => CoreError::PolicyViolation(msg),
        PlatformError::SymlinkOrReparsePoint(path) => CoreError::UnsafePath {
            path,
            reason: "symlink, junction, or reparse point is forbidden".to_string(),
        },
        PlatformError::InvalidPath(msg) => CoreError::UnsafePath {
            path: String::new(),
            reason: msg,
        },
        PlatformError::Unsupported(msg) => CoreError::Platform(msg),
    }
}

/// Severity level for [`PlatformWarning`] advisories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarningSeverity {
    Info,
    Advisory,
    Warning,
}

/// Structured platform or boundary warning surfaced to callers and agents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformWarning {
    pub code: String,
    pub severity: WarningSeverity,
    pub message: String,
    pub guidance: Option<String>,
}

/// Result of inspecting a target path's link, reparse-point, and boundary safety.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathSafetyReport {
    pub path: PathBuf,
    pub exists: bool,
    pub is_dir: bool,
    pub is_symlink_or_reparse: bool,
    pub has_link_ancestor: bool,
}

/// Recursive byte and file-count measurement for a candidate path.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PathMeasurement {
    pub estimated_bytes: u64,
    pub file_count: u64,
    pub skipped_entries: u64,
}

/// Collected filesystem entries matching a [`CleanupFilter`] under a root path.
///
/// Shared as the single source of truth across `measure_path`, `quarantine_path`,
/// and `delete_path` to guarantee scan/apply symmetry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilteredEntries {
    pub root_is_file: bool,
    pub matched_files: Vec<PathBuf>,
    pub estimated_bytes: u64,
    pub file_count: u64,
    pub skipped_entries: u64,
}

/// Configurable OS and sandbox detector for live and synthetic environments.
#[derive(Debug, Clone)]
pub struct PlatformDetector {
    env_overrides: Option<HashMap<String, String>>,
    allow_wsl_host_bridge: bool,
}

impl Default for PlatformDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl PlatformDetector {
    /// Creates a [`PlatformDetector`] probing the live host environment with
    /// conservative default isolation (`allow_wsl_host_bridge = false`).
    pub fn new() -> Self {
        Self {
            env_overrides: None,
            allow_wsl_host_bridge: false,
        }
    }

    /// Creates a [`PlatformDetector`] backed by a synthetic environment map
    /// (useful for deterministic unit and integration testing).
    pub fn with_env(env: HashMap<String, String>) -> Self {
        Self {
            env_overrides: Some(env),
            allow_wsl_host_bridge: false,
        }
    }

    /// Sets whether `/mnt/<drive>` host mounts are permitted when running
    /// inside [`BoundaryPosture::IsolatedGuest`]. Defaults to `false`.
    pub fn with_wsl_host_bridge(mut self, allow: bool) -> Self {
        self.allow_wsl_host_bridge = allow;
        self
    }

    fn current_env(&self) -> HashMap<String, String> {
        match &self.env_overrides {
            Some(map) => map.clone(),
            None => std::env::vars().collect(),
        }
    }

    /// Auto-detects the runtime [`TargetProfile`] for the current host or sandbox.
    pub fn detect_profile(&self) -> Result<TargetProfile> {
        let env = self.current_env();

        #[cfg(target_os = "windows")]
        {
            Ok(windows_native::detect_profile(&env))
        }

        #[cfg(target_os = "macos")]
        {
            Ok(macos::detect_profile(&env))
        }

        #[cfg(target_os = "android")]
        {
            let (profile, _detection) = android::detect_profile(&env);
            return Ok(profile);
        }

        #[cfg(target_os = "linux")]
        {
            if android::is_termux_env(&env) {
                let (profile, _detection) = android::detect_profile(&env);
                return Ok(profile);
            }
            let wsl = windows_wsl::probe_live_wsl(&env);
            if wsl.is_wsl {
                return Ok(windows_wsl::detect_profile(&env, &wsl));
            }
            Ok(linux::detect_profile(&env))
        }

        #[cfg(not(any(
            target_os = "windows",
            target_os = "macos",
            target_os = "android",
            target_os = "linux"
        )))]
        {
            let (home_dir, temp_dir, cache_dir) = linux::resolve_linux_dirs(&env);
            Ok(TargetProfile {
                target_id: "linux".to_string(),
                family_tags: Vec::new(),
                abi: "unknown".to_string(),
                init_system: Some("unknown".to_string()),
                is_immutable: false,
                privilege: sweeprs_core::PrivilegeLevel::User,
                boundary: BoundaryPosture::DirectHost,
                arch: std::env::consts::ARCH.to_string(),
                home_dir,
                temp_dir,
                cache_dir,
                confined_roots: Vec::new(),
                denied_prefixes: Vec::new(),
                attributes: std::collections::BTreeMap::new(),
            })
        }
    }

    /// Collects advisory and boundary warnings appropriate for `profile`.
    pub fn warnings_for(&self, profile: &TargetProfile) -> Vec<PlatformWarning> {
        let env = self.current_env();
        match profile.target_id.as_str() {
            "linux" => linux::linux_warnings(profile),
            "mac_os" => {
                let paths = macos::resolve_macos_paths(&env);
                macos::macos_boundary_warnings(&paths, None)
            }
            "android" => {
                let su_paths = android::probe_live_su_indicators();
                let detection = android::detect_termux_from_env(&env, &su_paths);
                android::android_warnings(&detection, profile)
            }
            "windows_native" => {
                let paths = windows_native::detect_windows_paths_from_env(&env);
                windows_native::windows_native_warnings(&paths)
            }
            "windows_wsl" => windows_wsl::wsl_warnings(profile, self.allow_wsl_host_bridge),
            _ => Vec::new(),
        }
    }
}

/// Primary [`sweeprs_core::PlatformAdapter`] implementation for live hosts and
/// sandboxes (Linux, macOS, Android Termux, Windows Native, Windows WSL, and
/// virtual target overrides).
#[derive(Debug, Clone)]
pub struct HostPlatformAdapter {
    detector: PlatformDetector,
    allow_wsl_host_bridge: bool,
    target_spec: Option<targets::VirtualTargetSpec>,
}

impl Default for HostPlatformAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl HostPlatformAdapter {
    /// Creates a [`HostPlatformAdapter`] with default [`PlatformDetector`] settings.
    pub fn new() -> Self {
        Self {
            detector: PlatformDetector::new(),
            allow_wsl_host_bridge: false,
            target_spec: None,
        }
    }

    /// Creates a [`HostPlatformAdapter`] backed by a custom [`PlatformDetector`].
    pub fn with_detector(detector: PlatformDetector) -> Self {
        let allow_wsl_host_bridge = detector.allow_wsl_host_bridge;
        Self {
            detector,
            allow_wsl_host_bridge,
            target_spec: None,
        }
    }

    /// Creates a [`HostPlatformAdapter`] scoped to a virtual target specification
    /// (`host`, `path:<dir>`, `docker:<name>`, `podman:<name>`, or `wsl:<distro>`).
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError`] if `spec` is empty, malformed, unsupported, or
    /// points to a missing, symlinked, or protected directory.
    pub fn for_target_spec(spec: &str) -> Result<Self> {
        let parsed = targets::parse_target_spec(spec)?;
        Ok(Self {
            detector: PlatformDetector::new(),
            allow_wsl_host_bridge: false,
            target_spec: Some(parsed),
        })
    }

    /// Creates a [`HostPlatformAdapter`] scoped to a virtual target specification
    /// with a synthetic environment map for deterministic testing.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError`] if `spec` fails validation.
    pub fn for_target_spec_with_env(spec: &str, env: HashMap<String, String>) -> Result<Self> {
        let parsed = targets::parse_target_spec(spec)?;
        Ok(Self {
            detector: PlatformDetector::with_env(env),
            allow_wsl_host_bridge: false,
            target_spec: Some(parsed),
        })
    }

    /// Sets whether `/mnt/<drive>` host mounts are permitted when operating
    /// inside [`BoundaryPosture::IsolatedGuest`].
    pub fn with_wsl_host_bridge(mut self, allow: bool) -> Self {
        self.allow_wsl_host_bridge = allow;
        self.detector = self.detector.with_wsl_host_bridge(allow);
        self
    }

    /// Returns a reference to the underlying [`PlatformDetector`].
    pub fn detector(&self) -> &PlatformDetector {
        &self.detector
    }

    /// Detects the active [`TargetProfile`].
    pub fn detect_profile(&self) -> Result<TargetProfile> {
        match &self.target_spec {
            Some(spec) => {
                let env = self.detector.current_env();
                targets::build_profile_for_spec(spec, &self.detector, &env)
            }
            None => self.detector.detect_profile(),
        }
    }

    /// Emits platform-specific boundary and advisory warnings for `profile`.
    pub fn warnings_for(&self, profile: &TargetProfile) -> Vec<PlatformWarning> {
        let mut warnings = self.detector.warnings_for(profile);
        warnings.extend(targets::virtual_target_warnings(
            profile,
            self.allow_wsl_host_bridge,
        ));
        warnings
    }

    /// Authorizes `path` against all platform-specific boundaries and symlink /
    /// reparse-point guards in coordination with `policy`.
    pub fn authorize_candidate_path(
        &self,
        path: &Path,
        profile: &TargetProfile,
        policy: &SafetyPolicy,
    ) -> Result<()> {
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

        enforce_profile_boundary(
            path,
            profile,
            policy.allow_host_bridge,
            policy.enforce_confined_roots,
            policy.enforce_immutable_protection,
        )?;

        if !policy.allow_symlinks {
            if has_symlink_or_reparse_ancestor(path)? {
                return Err(PlatformError::SymlinkOrReparsePoint(
                    path.display().to_string(),
                ));
            }
            match fs::symlink_metadata(path) {
                Ok(meta) if metadata_is_link_or_reparse(&meta) => {
                    return Err(PlatformError::SymlinkOrReparsePoint(
                        path.display().to_string(),
                    ));
                }
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(PlatformError::Io(err)),
            }
        }

        if profile.target_id == "windows_native" {
            match windows_native::is_reparse_point_or_symlink(path) {
                Ok(true) => {
                    return Err(PlatformError::SymlinkOrReparsePoint(
                        path.display().to_string(),
                    ));
                }
                Ok(false) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(PlatformError::Io(err)),
            }
        }

        Ok(())
    }

    /// Expands a single rule path template against `profile`, enforcing platform
    /// boundary rules (immutable roots, macOS TCC, Termux sandbox, WSL `/mnt/*`).
    pub fn expand_template(&self, template: &str, profile: &TargetProfile) -> Result<PathBuf> {
        let env = self.detector.current_env();
        if profile
            .attributes
            .get("virtual_target_kind")
            .map(String::as_str)
            == Some("scoped_directory")
            && profile.target_id == "windows_native"
        {
            let paths = windows_native::WindowsEnvPaths {
                home_dir: profile.home_dir.clone(),
                temp_dir: profile.temp_dir.clone(),
                local_app_data: profile.cache_dir.clone(),
                app_data: Some(profile.cache_dir.clone()),
                system_root: PathBuf::from(r"C:\Windows"),
            };
            return windows_native::expand_windows_placeholders(template, &paths);
        }
        match profile.target_id.as_str() {
            "linux" => linux::expand_linux_placeholder(template, profile),
            "mac_os" => macos::expand_macos_placeholder(template, profile, &env),
            "android" => android::expand_android_placeholder(template, profile),
            "windows_native" => {
                let paths = windows_native::detect_windows_paths_from_env(&env);
                windows_native::expand_windows_placeholders(template, &paths)
            }
            "windows_wsl" => {
                windows_wsl::expand_wsl_placeholders(template, profile, self.allow_wsl_host_bridge)
            }
            other => Err(PlatformError::Unsupported(format!(
                "unsupported target_id '{other}'"
            ))),
        }
    }

    /// Resolves all existing, boundary-safe candidate paths for `rule`,
    /// expanding `*` and `?` segment wildcards safely without following
    /// symlinks or NTFS reparse points.
    pub fn resolve_rule_paths(
        &self,
        profile: &TargetProfile,
        rule: &RuleDefinition,
        include_hidden: bool,
    ) -> Result<Vec<PathBuf>> {
        let mut resolved = Vec::new();
        let mut seen = HashSet::new();

        for template in &rule.paths {
            let expanded = match self.expand_template(template, profile) {
                Ok(p) => p,
                Err(_) => continue,
            };

            let candidates = if has_glob_wildcard(&expanded) {
                match expand_glob_segments(&expanded, include_hidden) {
                    Ok(paths) => paths,
                    Err(_) => continue,
                }
            } else {
                vec![expanded]
            };

            for candidate in candidates {
                self.push_safe_candidate(&candidate, profile, &mut seen, &mut resolved);
            }
        }

        if rule.target_kind == TargetKind::MaintenanceAdvisory
            && (profile.target_id == "windows_native"
                || (profile.target_id == "windows_wsl" && self.allow_wsl_host_bridge))
        {
            let env = self.detector.current_env();
            let win_paths = windows_native::detect_windows_paths_from_env(&env);
            let local_app_data = if profile.target_id == "windows_wsl" {
                windows_drive_to_wsl_mount(&win_paths.local_app_data)
                    .unwrap_or(win_paths.local_app_data)
            } else {
                win_paths.local_app_data
            };
            for vhdx in windows_native::discover_vhdx_candidates(&local_app_data) {
                self.push_safe_candidate(&vhdx, profile, &mut seen, &mut resolved);
            }
        }

        Ok(resolved)
    }

    fn push_safe_candidate(
        &self,
        candidate: &Path,
        profile: &TargetProfile,
        seen: &mut HashSet<PathBuf>,
        resolved: &mut Vec<PathBuf>,
    ) {
        if let Ok(report) = inspect_path_safety(candidate, profile, self.allow_wsl_host_bridge) {
            if report.exists
                && !report.is_symlink_or_reparse
                && !report.has_link_ancestor
                && seen.insert(candidate.to_path_buf())
            {
                resolved.push(candidate.to_path_buf());
            }
        }
    }

    /// Measures disk footprint (`estimated_bytes`, `file_count`) under `path`
    /// honoring `filter` without traversing symlinks, junctions, or crossing
    /// mount points.
    pub fn measure_candidate_path(
        &self,
        path: &Path,
        filter: &CleanupFilter,
    ) -> Result<PathMeasurement> {
        measure_path(path, filter)
    }

    /// Moves entries matching `filter` under `src` into `staged_dest` safely
    /// for quarantine without following symlinks or NTFS reparse points.
    /// Returns bytes staged.
    pub fn quarantine_candidate_path(
        &self,
        src: &Path,
        staged_dest: &Path,
        filter: &CleanupFilter,
        profile: &TargetProfile,
    ) -> Result<u64> {
        safe_quarantine_move(
            src,
            staged_dest,
            filter,
            profile,
            self.allow_wsl_host_bridge,
        )
    }

    /// Permanently deletes entries matching `filter` under `path` safely
    /// without following symlinks, junctions, or crossing filesystem mount
    /// boundaries. Returns bytes removed.
    pub fn delete_candidate_path(
        &self,
        path: &Path,
        filter: &CleanupFilter,
        profile: &TargetProfile,
    ) -> Result<u64> {
        safe_delete_path(path, filter, profile, self.allow_wsl_host_bridge)
    }

    /// Performs a read-only, boundary-safe disk usage analysis under `request.root`,
    /// refusing symlink/reparse roots, staying on the same Unix filesystem (`st_dev`),
    /// and ranking entries descending by byte size.
    pub fn analyze_disk_usage(
        &self,
        request: &AnalyzeRequest,
        profile: &TargetProfile,
        policy: &SafetyPolicy,
    ) -> Result<AnalyzeReport> {
        if targets::is_virtual_guest_profile(profile) {
            return targets::analyze_virtual_guest_with_runner(
                &OsTargetCommandRunner,
                request,
                profile,
                policy,
            );
        }
        analyze_disk_with_policy(request, profile, policy)
    }
}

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

impl PlatformAdapter for HostPlatformAdapter {
    fn detect_profile(&self) -> sweeprs_core::Result<TargetProfile> {
        HostPlatformAdapter::detect_profile(self).map_err(to_core_error)
    }

    fn authorize_path(
        &self,
        path: &Path,
        profile: &TargetProfile,
        policy: &SafetyPolicy,
    ) -> sweeprs_core::Result<()> {
        self.authorize_candidate_path(path, profile, policy)
            .map_err(to_core_error)
    }

    fn resolve_paths(
        &self,
        profile: &TargetProfile,
        rule: &RuleDefinition,
        include_hidden: bool,
    ) -> sweeprs_core::Result<Vec<PathBuf>> {
        self.resolve_rule_paths(profile, rule, include_hidden)
            .map_err(to_core_error)
    }

    fn measure_path(
        &self,
        path: &Path,
        filter: &CleanupFilter,
    ) -> sweeprs_core::Result<(u64, u64)> {
        let stats = self
            .measure_candidate_path(path, filter)
            .map_err(to_core_error)?;
        Ok((stats.estimated_bytes, stats.file_count))
    }

    fn quarantine_path(
        &self,
        src: &Path,
        staged_dest: &Path,
        filter: &CleanupFilter,
        profile: &TargetProfile,
    ) -> sweeprs_core::Result<u64> {
        self.quarantine_candidate_path(src, staged_dest, filter, profile)
            .map_err(to_core_error)
    }

    fn delete_path(
        &self,
        path: &Path,
        filter: &CleanupFilter,
        profile: &TargetProfile,
    ) -> sweeprs_core::Result<u64> {
        self.delete_candidate_path(path, filter, profile)
            .map_err(to_core_error)
    }

    fn available_space(&self, path: &Path) -> sweeprs_core::Result<Option<u64>> {
        #[cfg(unix)]
        {
            unix_fs::available_space(path).map_err(to_core_error)
        }
        #[cfg(windows)]
        {
            windows_native::available_space(path).map_err(to_core_error)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = path;
            Ok(None)
        }
    }

    fn acquire_lock(&self, lock_path: &Path) -> sweeprs_core::Result<Option<LockGuard>> {
        #[cfg(unix)]
        {
            unix_fs::acquire_lock(lock_path)
                .map(Some)
                .map_err(to_core_error)
        }
        #[cfg(windows)]
        {
            windows_native::acquire_lock(lock_path)
                .map(Some)
                .map_err(to_core_error)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = lock_path;
            Ok(None)
        }
    }

    fn analyze_disk(
        &self,
        request: &AnalyzeRequest,
        profile: &TargetProfile,
        policy: &SafetyPolicy,
    ) -> sweeprs_core::Result<AnalyzeReport> {
        self.analyze_disk_usage(request, profile, policy)
            .map_err(to_core_error)
    }
}

fn windows_drive_to_wsl_mount(path: &Path) -> Option<PathBuf> {
    let raw = path.to_string_lossy();
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let rest = raw[2..].replace('\\', "/");
        let trimmed = rest.trim_start_matches('/');
        if trimmed.is_empty() {
            Some(PathBuf::from(format!("/mnt/{drive}")))
        } else {
            Some(PathBuf::from(format!("/mnt/{drive}/{trimmed}")))
        }
    } else {
        None
    }
}

/// Expands common Unix/XDG tokens (`${HOME}`, `$HOME`, `~`, `${XDG_CACHE_HOME}`,
/// `$XDG_CACHE_HOME`, `${TMPDIR}`, `$TMPDIR`) and rejects `..` traversal.
pub(crate) fn expand_common_unix_tokens(
    template: &str,
    profile: &TargetProfile,
) -> Result<PathBuf> {
    let trimmed = template.trim();
    if trimmed.is_empty() {
        return Err(PlatformError::InvalidPath(
            "empty path template".to_string(),
        ));
    }

    let home = profile.home_dir.to_string_lossy();
    let cache = profile.cache_dir.to_string_lossy();
    let temp = profile.temp_dir.to_string_lossy();

    let mut out = if let Some(rest) = trimmed.strip_prefix("~/") {
        format!("{home}/{rest}")
    } else if trimmed == "~" {
        home.to_string()
    } else {
        trimmed.to_string()
    };

    for (token, value) in [
        ("${HOME}", home.as_ref()),
        ("$HOME", home.as_ref()),
        ("${XDG_CACHE_HOME}", cache.as_ref()),
        ("$XDG_CACHE_HOME", cache.as_ref()),
        ("${TMPDIR}", temp.as_ref()),
        ("$TMPDIR", temp.as_ref()),
        ("${TEMP}", temp.as_ref()),
        ("$TEMP", temp.as_ref()),
    ] {
        if out.contains(token) {
            out = out.replace(token, value);
        }
    }

    let candidate = PathBuf::from(&out);
    if has_parent_dir_component(&candidate) {
        return Err(PlatformError::InvalidPath(format!(
            "refusing parent directory traversal (`..`) in path: {out}"
        )));
    }

    Ok(candidate)
}

fn has_glob_wildcard(path: &Path) -> bool {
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

fn has_parent_dir_component(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    if raw.split(['/', '\\']).any(|seg| seg == "..") {
        return true;
    }
    path.components().any(|c| matches!(c, Component::ParentDir))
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

fn enforce_profile_boundary(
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

fn metadata_is_link_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if windows_native::is_reparse_point_attributes(meta.file_attributes()) {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

fn has_symlink_or_reparse_ancestor(path: &Path) -> Result<bool> {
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

fn is_hidden_file_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.starts_with('.'))
}

fn is_excluded_by_globs(root: &Path, path: &Path, is_dir: bool, exclude_globs: &[String]) -> bool {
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

fn meets_min_age(meta: &fs::Metadata, min_age_hours: Option<u64>, now: SystemTime) -> bool {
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

#[cfg(unix)]
fn device_id(meta: &fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(meta.dev())
}

#[cfg(not(unix))]
fn device_id(_meta: &fs::Metadata) -> Option<u64> {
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

fn is_within_or_equal_any_root(path: &Path, roots: &[PathBuf]) -> bool {
    let norm_path = normalize_lexical(path);
    roots.iter().any(|root| {
        if root.as_os_str().is_empty() {
            return false;
        }
        let norm_root = normalize_lexical(root);
        !norm_root.as_os_str().is_empty() && norm_path.starts_with(&norm_root)
    })
}

fn is_declared_host_bridge_path(path: &Path, profile: &TargetProfile) -> bool {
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

fn check_analyze_boundary(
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

fn analyze_disk_with_policy(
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

/// Single-source-of-truth filesystem traversal collecting every file under `root`
/// that satisfies `filter` (`include_hidden`, `exclude_globs`, `min_age_hours`),
/// refusing symlinks/reparse points and skipping Unix cross-mount entries.
pub fn collect_matching_entries(root: &Path, filter: &CleanupFilter) -> Result<FilteredEntries> {
    let root_meta = fs::symlink_metadata(root)?;
    if metadata_is_link_or_reparse(&root_meta) {
        return Err(PlatformError::SymlinkOrReparsePoint(
            root.display().to_string(),
        ));
    }

    let now = SystemTime::now();
    let mut result = FilteredEntries::default();

    if root_meta.is_file() {
        result.root_is_file = true;
        if !is_excluded_by_globs(root, root, false, &filter.exclude_globs)
            && meets_min_age(&root_meta, filter.min_age_hours, now)
        {
            result.estimated_bytes = root_meta.len();
            result.file_count = 1;
            result.matched_files.push(root.to_path_buf());
        } else {
            result.skipped_entries = 1;
        }
        return Ok(result);
    }

    if !root_meta.is_dir() {
        return Ok(result);
    }

    let root_dev = device_id(&root_meta);
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => {
                result.skipped_entries = result.skipped_entries.saturating_add(1);
                continue;
            }
        };

        let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        children.sort();

        for entry_path in children {
            if !filter.include_hidden && is_hidden_file_name(&entry_path) {
                result.skipped_entries = result.skipped_entries.saturating_add(1);
                continue;
            }

            let Ok(meta) = fs::symlink_metadata(&entry_path) else {
                result.skipped_entries = result.skipped_entries.saturating_add(1);
                continue;
            };
            if metadata_is_link_or_reparse(&meta) {
                result.skipped_entries = result.skipped_entries.saturating_add(1);
                continue;
            }
            if let (Some(expected_dev), Some(actual_dev)) = (root_dev, device_id(&meta)) {
                if actual_dev != expected_dev {
                    result.skipped_entries = result.skipped_entries.saturating_add(1);
                    continue;
                }
            }

            if is_excluded_by_globs(root, &entry_path, meta.is_dir(), &filter.exclude_globs) {
                result.skipped_entries = result.skipped_entries.saturating_add(1);
                continue;
            }

            if meta.is_dir() {
                stack.push(entry_path);
            } else if meta.is_file() {
                if meets_min_age(&meta, filter.min_age_hours, now) {
                    result.estimated_bytes = result.estimated_bytes.saturating_add(meta.len());
                    result.file_count = result.file_count.saturating_add(1);
                    result.matched_files.push(entry_path);
                } else {
                    result.skipped_entries = result.skipped_entries.saturating_add(1);
                }
            } else {
                result.skipped_entries = result.skipped_entries.saturating_add(1);
            }
        }
    }

    Ok(result)
}

/// Measures bytes and file count under `path` using [`collect_matching_entries`].
pub fn measure_path(path: &Path, filter: &CleanupFilter) -> Result<PathMeasurement> {
    let collected = collect_matching_entries(path, filter)?;
    Ok(PathMeasurement {
        estimated_bytes: collected.estimated_bytes,
        file_count: collected.file_count,
        skipped_entries: collected.skipped_entries,
    })
}

fn validate_mutation_target(
    path: &Path,
    profile: &TargetProfile,
    allow_wsl_host_bridge: bool,
) -> Result<PathSafetyReport> {
    let report = inspect_path_safety(path, profile, allow_wsl_host_bridge)?;
    if !report.exists {
        return Err(PlatformError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("path no longer exists: {}", path.display()),
        )));
    }
    if report.is_symlink_or_reparse || report.has_link_ancestor {
        return Err(PlatformError::SymlinkOrReparsePoint(
            path.display().to_string(),
        ));
    }
    Ok(report)
}

fn is_cross_device_error(err: &io::Error) -> bool {
    #[cfg(unix)]
    if err.raw_os_error() == Some(18) {
        return true;
    }
    #[cfg(windows)]
    if err.raw_os_error() == Some(17) {
        return true;
    }
    let _ = err;
    false
}

fn is_shared_temp_or_root_dir(path: &Path, profile: &TargetProfile) -> bool {
    let norm = normalize_lexical(path);
    norm == Path::new("/tmp")
        || norm == Path::new("/var/tmp")
        || (!profile.temp_dir.as_os_str().is_empty()
            && norm == normalize_lexical(&profile.temp_dir))
        || (!profile.home_dir.as_os_str().is_empty()
            && norm == normalize_lexical(&profile.home_dir))
        || (!profile.cache_dir.as_os_str().is_empty()
            && norm == normalize_lexical(&profile.cache_dir))
}

fn can_mutate_whole_directory(
    dir: &Path,
    filter: &CleanupFilter,
    profile: &TargetProfile,
    skipped_entries: u64,
) -> bool {
    !is_shared_temp_or_root_dir(dir, profile)
        && filter.exclude_globs.is_empty()
        && matches!(filter.min_age_hours, None | Some(0))
        && filter.include_hidden
        && skipped_entries == 0
}

fn move_single_file_no_follow(src: &Path, dst: &Path) -> Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(err) if is_cross_device_error(&err) => {
            fs::copy(src, dst)?;
            fs::remove_file(src)?;
            Ok(())
        }
        Err(err) => Err(PlatformError::Io(err)),
    }
}

fn prune_empty_subdirs(root: &Path, touched_dirs: HashSet<PathBuf>) {
    let mut dirs: Vec<PathBuf> = touched_dirs.into_iter().collect();
    dirs.sort_by(|a, b| {
        b.components()
            .count()
            .cmp(&a.components().count())
            .then_with(|| b.cmp(a))
    });

    for start in dirs {
        let mut cur = start;
        while cur != root && cur.starts_with(root) {
            if fs::remove_dir(&cur).is_err() {
                break;
            }
            let Some(parent) = cur.parent() else {
                break;
            };
            cur = parent.to_path_buf();
        }
    }
}

/// Safely moves entries under `src` matching `filter` into `staged_dest` for
/// quarantine. Never overwrites an existing destination, never traverses
/// symlinks or NTFS reparse points, and preserves unmatched entries when
/// `filter` narrows scope or `src` is a shared temp directory.
pub fn safe_quarantine_move(
    src: &Path,
    staged_dest: &Path,
    filter: &CleanupFilter,
    profile: &TargetProfile,
    allow_wsl_host_bridge: bool,
) -> Result<u64> {
    let report = validate_mutation_target(src, profile, allow_wsl_host_bridge)?;
    if staged_dest.exists() {
        return Err(PlatformError::InvalidPath(format!(
            "quarantine destination already exists: {}",
            staged_dest.display()
        )));
    }

    let filtered = collect_matching_entries(src, filter)?;

    if !report.is_dir {
        if filtered.matched_files.is_empty() {
            return Ok(0);
        }
        if let Some(parent) = staged_dest.parent() {
            fs::create_dir_all(parent)?;
        }
        move_single_file_no_follow(src, staged_dest)?;
        return Ok(filtered.estimated_bytes);
    }

    if can_mutate_whole_directory(src, filter, profile, filtered.skipped_entries) {
        if let Some(parent) = staged_dest.parent() {
            fs::create_dir_all(parent)?;
        }
        return match fs::rename(src, staged_dest) {
            Ok(()) => Ok(filtered.estimated_bytes),
            Err(err) if is_cross_device_error(&err) => {
                copy_no_follow_recursive(src, staged_dest)?;
                let root_meta = fs::symlink_metadata(src)?;
                let deleted_bytes = delete_dir_contents_no_follow(src, device_id(&root_meta))?;
                Ok(deleted_bytes.max(filtered.estimated_bytes))
            }
            Err(err) => Err(PlatformError::Io(err)),
        };
    }

    fs::create_dir_all(staged_dest)?;
    if filtered.matched_files.is_empty() {
        return Ok(0);
    }

    let root_meta = fs::symlink_metadata(src)?;
    let root_dev = device_id(&root_meta);
    let mut moved_bytes = 0u64;
    let mut touched_dirs = HashSet::new();

    for file_path in &filtered.matched_files {
        let meta = match fs::symlink_metadata(file_path) {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(PlatformError::Io(err)),
        };
        if metadata_is_link_or_reparse(&meta) {
            return Err(PlatformError::SymlinkOrReparsePoint(
                file_path.display().to_string(),
            ));
        }
        if !meta.is_file() {
            continue;
        }
        if let (Some(expected_dev), Some(actual_dev)) = (root_dev, device_id(&meta)) {
            if actual_dev != expected_dev {
                return Err(PlatformError::BoundaryViolation(format!(
                    "refusing cross-mount quarantine at {}",
                    file_path.display()
                )));
            }
        }

        let rel = file_path
            .strip_prefix(src)
            .map_err(|e| PlatformError::InvalidPath(e.to_string()))?;
        let dest_file = staged_dest.join(rel);
        if let Some(parent) = dest_file.parent() {
            fs::create_dir_all(parent)?;
        }
        let len = meta.len();
        move_single_file_no_follow(file_path, &dest_file)?;
        moved_bytes = moved_bytes.saturating_add(len);

        if let Some(parent) = file_path.parent() {
            if parent != src {
                touched_dirs.insert(parent.to_path_buf());
            }
        }
    }

    prune_empty_subdirs(src, touched_dirs);
    Ok(moved_bytes)
}

fn copy_no_follow_recursive(src: &Path, dst: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(src)?;
    if metadata_is_link_or_reparse(&meta) {
        return Err(PlatformError::SymlinkOrReparsePoint(
            src.display().to_string(),
        ));
    }
    if meta.is_file() {
        fs::copy(src, dst)?;
        return Ok(());
    }
    if meta.is_dir() {
        let root_dev = device_id(&meta);
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let child_src = entry.path();
            let child_meta = fs::symlink_metadata(&child_src)?;
            if metadata_is_link_or_reparse(&child_meta) {
                return Err(PlatformError::SymlinkOrReparsePoint(
                    child_src.display().to_string(),
                ));
            }
            if let (Some(expected_dev), Some(actual_dev)) = (root_dev, device_id(&child_meta)) {
                if actual_dev != expected_dev {
                    return Err(PlatformError::BoundaryViolation(format!(
                        "refusing cross-mount copy at {}",
                        child_src.display()
                    )));
                }
            }
            let child_dst = dst.join(entry.file_name());
            if child_meta.is_dir() {
                copy_no_follow_recursive(&child_src, &child_dst)?;
            } else if child_meta.is_file() {
                fs::copy(&child_src, &child_dst)?;
            }
        }
    }
    Ok(())
}

/// Safely deletes entries under `path` matching `filter` without following
/// symlinks, NTFS junctions, or crossing Unix mount boundaries. Returns total
/// bytes unlinked.
pub fn safe_delete_path(
    path: &Path,
    filter: &CleanupFilter,
    profile: &TargetProfile,
    allow_wsl_host_bridge: bool,
) -> Result<u64> {
    let report = validate_mutation_target(path, profile, allow_wsl_host_bridge)?;
    let filtered = collect_matching_entries(path, filter)?;

    if !report.is_dir {
        if filtered.matched_files.is_empty() {
            return Ok(0);
        }
        #[cfg(unix)]
        {
            return unix_fs::delete_file_nofollow(path).map_err(|err| map_eloop_err(err, path));
        }
        #[cfg(not(unix))]
        {
            let root_meta = fs::symlink_metadata(path)?;
            if metadata_is_link_or_reparse(&root_meta) {
                return Err(PlatformError::SymlinkOrReparsePoint(
                    path.display().to_string(),
                ));
            }
            let len = root_meta.len();
            fs::remove_file(path)?;
            return Ok(len);
        }
    }

    let root_meta = fs::symlink_metadata(path)?;
    let root_dev = device_id(&root_meta);

    if can_mutate_whole_directory(path, filter, profile, filtered.skipped_entries) {
        return delete_dir_contents_no_follow(path, root_dev);
    }

    if filtered.matched_files.is_empty() {
        return Ok(0);
    }

    #[cfg(unix)]
    {
        unix_fs::delete_filtered_files_nofollow(path, &filtered.matched_files, root_dev)
            .map_err(|err| map_eloop_err(err, path))
    }

    #[cfg(not(unix))]
    {
        let mut reclaimed = 0u64;
        let mut touched_dirs = HashSet::new();

        for file_path in &filtered.matched_files {
            let meta = match fs::symlink_metadata(file_path) {
                Ok(m) => m,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(PlatformError::Io(err)),
            };
            if metadata_is_link_or_reparse(&meta) {
                return Err(PlatformError::SymlinkOrReparsePoint(
                    file_path.display().to_string(),
                ));
            }
            if !meta.is_file() {
                continue;
            }
            if let (Some(expected_dev), Some(actual_dev)) = (root_dev, device_id(&meta)) {
                if actual_dev != expected_dev {
                    return Err(PlatformError::BoundaryViolation(format!(
                        "refusing cross-mount deletion at {}",
                        file_path.display()
                    )));
                }
            }

            let len = meta.len();
            fs::remove_file(file_path)?;
            reclaimed = reclaimed.saturating_add(len);

            if let Some(parent) = file_path.parent() {
                if parent != path {
                    touched_dirs.insert(parent.to_path_buf());
                }
            }
        }

        prune_empty_subdirs(path, touched_dirs);
        Ok(reclaimed)
    }
}

#[cfg(unix)]
fn map_eloop_err(err: PlatformError, path: &Path) -> PlatformError {
    match &err {
        PlatformError::Io(io_err) if io_err.raw_os_error() == Some(libc::ELOOP) => {
            PlatformError::SymlinkOrReparsePoint(path.display().to_string())
        }
        _ => err,
    }
}

fn delete_dir_contents_no_follow(dir: &Path, root_dev: Option<u64>) -> Result<u64> {
    #[cfg(unix)]
    {
        unix_fs::delete_dir_nofollow(dir, root_dev).map_err(|err| map_eloop_err(err, dir))
    }

    #[cfg(not(unix))]
    {
        let mut reclaimed: u64 = 0;

        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let child = entry.path();
            let meta = fs::symlink_metadata(&child)?;
            if metadata_is_link_or_reparse(&meta) {
                return Err(PlatformError::SymlinkOrReparsePoint(
                    child.display().to_string(),
                ));
            }
            if let (Some(expected_dev), Some(actual_dev)) = (root_dev, device_id(&meta)) {
                if actual_dev != expected_dev {
                    return Err(PlatformError::BoundaryViolation(format!(
                        "refusing cross-mount deletion at {}",
                        child.display()
                    )));
                }
            }

            if meta.is_dir() {
                reclaimed =
                    reclaimed.saturating_add(delete_dir_contents_no_follow(&child, root_dev)?);
            } else {
                reclaimed = reclaimed.saturating_add(meta.len());
                fs::remove_file(&child)?;
            }
        }

        fs::remove_dir(dir)?;
        Ok(reclaimed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, Ordering};
    #[cfg(unix)]
    use sweeprs_core::QuarantineManager;
    use sweeprs_core::{PrivilegeLevel, RiskTier};

    static PLATFORM_TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn unique_temp_dir(label: &str) -> PathBuf {
        let id = PLATFORM_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "sweeprs-platform-test-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::canonicalize(&dir).unwrap_or(dir)
    }

    fn linux_profile(home: PathBuf, temp: PathBuf) -> TargetProfile {
        TargetProfile {
            target_id: "linux".to_string(),
            family_tags: vec!["ubuntu".to_string(), "debian".to_string()],
            abi: "gnu".to_string(),
            init_system: Some("systemd".to_string()),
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

    #[cfg_attr(not(unix), allow(dead_code))]
    fn sample_rule(id: &str, paths: Vec<String>, target_kind: TargetKind) -> RuleDefinition {
        RuleDefinition {
            id: id.to_string(),
            title: id.to_string(),
            description: "test rule".to_string(),
            target_ids: Vec::new(),
            family_tags: Vec::new(),
            abi_allowlist: Vec::new(),
            requires_privilege: PrivilegeLevel::User,
            sandbox_compatible: true,
            risk_tier: RiskTier::Safe,
            target_kind,
            paths,
            exclude_globs: Vec::new(),
            min_age_hours: None,
            reversible: true,
            advisory_only: target_kind == TargetKind::MaintenanceAdvisory,
            maintainers: Vec::new(),
            verification_notes: "unit test".to_string(),
        }
    }

    #[test]
    fn glob_matcher_handles_wildcards_and_double_star() {
        assert!(matches_glob("*.lock", "cargo.lock"));
        assert!(!matches_glob("*.lock", "cargo.toml"));
        assert!(matches_glob(
            "**/node_modules/**",
            "/tmp/proj/node_modules/pkg/a.js"
        ));
        assert!(matches_glob("file-?.txt", "file-1.txt"));
        assert!(!matches_glob("file-?.txt", "file-12.txt"));
    }

    #[test]
    fn detector_with_synthetic_env_emits_profile_and_warnings() {
        let mut env = HashMap::new();
        env.insert("HOME".to_string(), "/home/tester".to_string());
        env.insert("TMPDIR".to_string(), "/tmp".to_string());

        let detector = PlatformDetector::with_env(env);
        let profile = detector.detect_profile().unwrap();
        assert!(!profile.arch.is_empty());
        assert!(!profile.target_id.is_empty());
    }

    #[test]
    fn symlink_and_protected_roots_are_rejected() {
        let profile = linux_profile(PathBuf::from("/home/tester"), PathBuf::from("/tmp"));

        assert!(inspect_path_safety(Path::new("/"), &profile, false).is_err());
        assert!(inspect_path_safety(Path::new("/usr"), &profile, false).is_err());
        assert!(inspect_path_safety(Path::new("/tmp/../etc/passwd"), &profile, false).is_err());
    }

    #[test]
    fn authorize_path_enforces_wsl_bridge_termux_macos_immutable_and_windows_guards() {
        let adapter = HostPlatformAdapter::new();

        // WSL /mnt/<drive> vs policy.allow_host_bridge (Unix-style WSL guest paths)
        #[cfg(unix)]
        {
            let mut wsl_profile = linux_profile(PathBuf::from("/home/dev"), PathBuf::from("/tmp"));
            wsl_profile.target_id = "windows_wsl".to_string();
            wsl_profile.boundary = BoundaryPosture::IsolatedGuest;
            let mut wsl_policy = SafetyPolicy::default_for(&wsl_profile);
            assert!(adapter
                .authorize_path(
                    Path::new("/mnt/c/Users/dev/Temp"),
                    &wsl_profile,
                    &wsl_policy
                )
                .is_err());
            wsl_policy.allow_host_bridge = true;
            assert!(adapter
                .authorize_path(
                    Path::new("/mnt/c/Users/dev/Temp"),
                    &wsl_profile,
                    &wsl_policy
                )
                .is_ok());
        }

        // Android Termux $PREFIX / $HOME
        let mut env = HashMap::new();
        env.insert("TERMUX_VERSION".to_string(), "0.118.1".to_string());
        let (android_profile, _) = android::build_profile_from_env(&env, &[], false, "aarch64");
        let android_policy = SafetyPolicy::default_for(&android_profile);
        assert!(adapter
            .authorize_path(
                Path::new("/data/data/com.termux/files/home/.cache/pip"),
                &android_profile,
                &android_policy,
            )
            .is_ok());
        assert!(adapter
            .authorize_path(
                Path::new("/data/data/com.other.app/cache"),
                &android_profile,
                &android_policy,
            )
            .is_err());

        // macOS TCC & SIP
        let mut mac_env = HashMap::new();
        mac_env.insert("HOME".to_string(), "/Users/dev".to_string());
        let mac_profile = macos::build_profile_from_env(&mac_env, false, "aarch64");
        let mac_policy = SafetyPolicy::default_for(&mac_profile);
        assert!(adapter
            .authorize_path(
                Path::new("/Users/dev/Library/Mail/V10"),
                &mac_profile,
                &mac_policy,
            )
            .is_err());
        assert!(adapter
            .authorize_path(
                Path::new("/System/Library/Caches"),
                &mac_profile,
                &mac_policy,
            )
            .is_err());

        // Immutable Linux
        let mut imm_profile = linux_profile(PathBuf::from("/home/dev"), PathBuf::from("/tmp"));
        imm_profile.is_immutable = true;
        let imm_policy = SafetyPolicy::default_for(&imm_profile);
        assert!(adapter
            .authorize_path(Path::new("/nix/store/abc"), &imm_profile, &imm_policy)
            .is_err());

        // Windows protected paths
        let win_profile = windows_native::build_profile_from_env(&HashMap::new(), false, "x86_64");
        let win_policy = SafetyPolicy::default_for(&win_profile);
        assert!(adapter
            .authorize_path(
                Path::new(r"C:\Windows\System32\drivers"),
                &win_profile,
                &win_policy,
            )
            .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn unix_symlink_refused_during_measure_and_delete() {
        use std::os::unix::fs::symlink;

        let base = unique_temp_dir("symlink");
        let real_target = base.join("real_dir");
        fs::create_dir_all(&real_target).unwrap();
        fs::write(real_target.join("secret.txt"), b"do-not-touch").unwrap();

        let link_path = base.join("evil_link");
        symlink(&real_target, &link_path).unwrap();

        let profile = linux_profile(base.clone(), base.clone());
        let filter = CleanupFilter {
            include_hidden: true,
            ..CleanupFilter::default()
        };

        assert!(measure_path(&link_path, &filter).is_err());
        assert!(safe_delete_path(&link_path, &filter, &profile, false).is_err());
        assert!(real_target.join("secret.txt").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn resolve_paths_expands_star_glob_without_following_symlinks() {
        use std::os::unix::fs::symlink;

        let base = unique_temp_dir("glob-resolve");
        let home = base.join("home");
        let proj_a = home.join("projects/alpha/target");
        let proj_b = home.join("projects/beta/target");
        let hidden_proj = home.join("projects/.secret/target");
        let outside = base.join("outside/target");
        fs::create_dir_all(&proj_a).unwrap();
        fs::create_dir_all(&proj_b).unwrap();
        fs::create_dir_all(&hidden_proj).unwrap();
        fs::create_dir_all(&outside).unwrap();

        // Symlink project directory must NOT be traversed by `*` expansion.
        symlink(base.join("outside"), home.join("projects/linked")).unwrap();

        let mut env = HashMap::new();
        env.insert("HOME".to_string(), home.to_string_lossy().into_owned());
        env.insert(
            "TMPDIR".to_string(),
            base.join("tmp").to_string_lossy().into_owned(),
        );
        let adapter = HostPlatformAdapter::with_detector(PlatformDetector::with_env(env));
        let profile = linux_profile(home.clone(), base.join("tmp"));

        let rule = sample_rule(
            "common.dev.rust-target",
            vec!["${HOME}/projects/*/target".to_string()],
            TargetKind::BuildArtifact,
        );

        let resolved_no_hidden = adapter.resolve_paths(&profile, &rule, false).unwrap();
        assert_eq!(resolved_no_hidden, vec![proj_a.clone(), proj_b.clone()]);

        let resolved_with_hidden = adapter.resolve_paths(&profile, &rule, true).unwrap();
        assert_eq!(resolved_with_hidden, vec![hidden_proj, proj_a, proj_b]);

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn resolve_paths_discovers_vhdx_candidates_for_maintenance_advisory() {
        let base = unique_temp_dir("vhdx-resolve");
        let local_app_data = base.join("AppData/Local");
        let distro_vhdx = local_app_data.join("Packages/Ubuntu2404/LocalState/ext4.vhdx");
        let docker_vhdx = local_app_data.join("Docker/wsl/disk/docker_data.vhdx");
        fs::create_dir_all(distro_vhdx.parent().unwrap()).unwrap();
        fs::create_dir_all(docker_vhdx.parent().unwrap()).unwrap();
        fs::write(&distro_vhdx, b"vhdx-distro").unwrap();
        fs::write(&docker_vhdx, b"vhdx-docker").unwrap();

        let mut env = HashMap::new();
        env.insert(
            "USERPROFILE".to_string(),
            base.to_string_lossy().into_owned(),
        );
        env.insert(
            "LOCALAPPDATA".to_string(),
            local_app_data.to_string_lossy().into_owned(),
        );
        let adapter = HostPlatformAdapter::with_detector(PlatformDetector::with_env(env.clone()));
        let profile = windows_native::build_profile_from_env(&env, false, "x86_64");

        let rule = sample_rule(
            "windows.wsl.vhd-compact",
            vec!["%LOCALAPPDATA%/Packages/*/LocalState/ext4.vhdx".to_string()],
            TargetKind::MaintenanceAdvisory,
        );

        let resolved = adapter.resolve_paths(&profile, &rule, false).unwrap();
        assert!(resolved.contains(&distro_vhdx));
        assert!(resolved.contains(&docker_vhdx));
        assert_eq!(resolved.len(), 2);

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn exclude_globs_and_min_age_are_enforced_identically_in_measure_quarantine_and_delete() {
        let base = unique_temp_dir("symmetry");
        let shared_tmp = base.join("shared_tmp");
        let nested = shared_tmp.join("sub");
        let excluded_dir = shared_tmp.join("selfcheck");
        fs::create_dir_all(&nested).unwrap();
        fs::create_dir_all(&excluded_dir).unwrap();

        let matched_file = nested.join("old.cache");
        let lock_file = shared_tmp.join("active.lock");
        let selfcheck_file = excluded_dir.join("state.json");
        let hidden_file = shared_tmp.join(".hidden_state");
        let fresh_file = shared_tmp.join("fresh.cache");

        fs::write(&matched_file, vec![1u8; 40]).unwrap();
        fs::write(&lock_file, vec![2u8; 100]).unwrap();
        fs::write(&selfcheck_file, vec![3u8; 50]).unwrap();
        fs::write(&hidden_file, vec![4u8; 25]).unwrap();
        fs::write(&fresh_file, vec![5u8; 80]).unwrap();

        // Backdate `old.cache`, `active.lock`, `selfcheck/state.json`, and `.hidden_state` by 2 hours;
        // leave `fresh.cache` at current mtime so `min_age_hours = Some(1)` skips it.
        let two_hours_ago = SystemTime::now() - Duration::from_secs(7200);
        for p in [&matched_file, &lock_file, &selfcheck_file, &hidden_file] {
            let file = fs::File::options().write(true).open(p).unwrap();
            file.set_modified(two_hours_ago).unwrap();
        }

        let filter = CleanupFilter {
            exclude_globs: vec!["*.lock".to_string(), "selfcheck/**".to_string()],
            min_age_hours: Some(1),
            include_hidden: false,
        };

        let profile = linux_profile(base.join("home"), shared_tmp.clone());
        let adapter = HostPlatformAdapter::new();

        // 1. Measure sees ONLY old.cache (40 bytes, 1 file).
        let (bytes, count) = adapter.measure_path(&shared_tmp, &filter).unwrap();
        assert_eq!(bytes, 40);
        assert_eq!(count, 1);

        // 2. Quarantine stages ONLY old.cache (preserving relative subpath), leaving shared_tmp and all
        //    excluded/young/hidden files intact, and QuarantineManager::restore brings it back.
        let q_mgr = QuarantineManager::new(base.join("quarantine")).unwrap();
        let entry = q_mgr
            .stage_with(&shared_tmp, "common.test.symmetry", bytes, |src, dst| {
                adapter.quarantine_path(src, dst, &filter, &profile)
            })
            .unwrap();
        assert_eq!(entry.bytes, 40);
        assert!(shared_tmp.exists());
        assert!(!matched_file.exists());
        assert!(lock_file.exists());
        assert!(selfcheck_file.exists());
        assert!(hidden_file.exists());
        assert!(fresh_file.exists());
        assert!(entry.staged_path.join("sub/old.cache").exists());

        q_mgr.restore(&entry.entry_id, false).unwrap();
        assert_eq!(fs::read(&matched_file).unwrap().len(), 40);

        // 3. Delete removes ONLY old.cache (40 bytes), leaving shared_tmp and all
        //    excluded/young/hidden files intact!
        let deleted_bytes = adapter.delete_path(&shared_tmp, &filter, &profile).unwrap();
        assert_eq!(deleted_bytes, 40);
        assert!(shared_tmp.exists());
        assert!(!matched_file.exists());
        assert!(lock_file.exists());
        assert!(selfcheck_file.exists());
        assert!(hidden_file.exists());
        assert!(fresh_file.exists());

        let _ = fs::remove_dir_all(&base);
    }

    struct LcgPrng(u64);

    impl LcgPrng {
        fn next_u64(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0
        }

        fn gen_segment(&mut self, min_len: usize, max_len: usize) -> String {
            const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_-.";
            let span = (max_len - min_len + 1) as u64;
            let len = min_len + (self.next_u64() % span) as usize;
            let mut out = String::with_capacity(len);
            for _ in 0..len {
                let idx = (self.next_u64() as usize) % ALPHABET.len();
                let ch = ALPHABET[idx] as char;
                out.push(ch);
            }
            if out == "." || out == ".." {
                out.push('a');
            }
            out
        }
    }

    #[test]
    fn property_matches_glob_and_path_traversal_safety_400_iterations() {
        let mut rng = LcgPrng(0x5EED_CAFE_BABE_1234);
        let profile = linux_profile(PathBuf::from("/home/tester"), PathBuf::from("/tmp"));

        for iter in 0..400usize {
            let a = rng.gen_segment(1, 10);
            let b = rng.gen_segment(1, 10);
            let c = rng.gen_segment(1, 10);
            let combined = format!("{a}/{b}/{c}");

            // Reflexivity, wildcard prefix/suffix/infix, and '?' single-char invariants.
            assert!(
                matches_glob(&combined, &combined),
                "iter {iter}: literal mismatch for {combined}"
            );
            assert!(
                matches_glob("*", &combined),
                "iter {iter}: '*' should match {combined}"
            );
            assert!(
                matches_glob("**", &combined),
                "iter {iter}: '**' should match {combined}"
            );
            assert!(
                matches_glob(&format!("{a}/*"), &combined),
                "iter {iter}: prefix glob failed for {combined}"
            );
            assert!(
                matches_glob(&format!("*{c}"), &combined),
                "iter {iter}: suffix glob failed for {combined}"
            );
            assert!(
                matches_glob(&format!("{a}/**/{c}"), &combined),
                "iter {iter}: double-star infix failed for {combined}"
            );
            assert!(
                matches_glob(&combined.replace('/', "\\"), &combined),
                "iter {iter}: separator normalization failed for {combined}"
            );

            let one_char = &a[..1];
            let two_chars = format!("{one_char}z");
            assert!(matches_glob("?", one_char));
            assert!(!matches_glob("?", ""));
            assert!(!matches_glob("?", &two_chars));

            // Clean segments must not be flagged as parent traversal.
            let clean_unix = PathBuf::from(format!("/tmp/{a}/{b}/{c}"));
            assert!(
                !has_parent_dir_component(&clean_unix),
                "iter {iter}: false positive traversal on {}",
                clean_unix.display()
            );

            // Injected '..' traversal (both POSIX '/' and Windows '\') must always be rejected.
            let posix_traversal = PathBuf::from(format!("/tmp/{a}/../{b}/{c}"));
            let win_traversal = PathBuf::from(format!(r"C:\Temp\{a}\..\{b}"));
            let template_traversal = format!("${{HOME}}/{a}/../{b}");

            assert!(has_parent_dir_component(&posix_traversal));
            assert!(has_parent_dir_component(&win_traversal));
            assert!(inspect_path_safety(&posix_traversal, &profile, false).is_err());
            assert!(expand_glob_segments(&posix_traversal, true).is_err());
            assert!(expand_common_unix_tokens(&template_traversal, &profile).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_statvfs_reports_available_space() {
        let base = unique_temp_dir("statvfs");
        let adapter = HostPlatformAdapter::new();

        let adapter_space = adapter.available_space(&base).unwrap();
        let direct_space = unix_fs::available_space(&base).unwrap();
        assert!(adapter_space.is_some_and(|bytes| bytes > 0));
        assert!(direct_space.is_some_and(|bytes| bytes > 0));

        let missing = base.join("does-not-exist");
        assert!(unix_fs::available_space(&missing).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn unix_flock_handles_contention_and_release_on_drop() {
        let base = unique_temp_dir("flock");
        let lock_path = base.join(".sweeprs.lock");
        let adapter = HostPlatformAdapter::new();

        let guard1 = adapter
            .acquire_lock(&lock_path)
            .unwrap()
            .expect("unix adapter should return LockGuard");

        // Second concurrent lock acquisition must fail with WouldBlock.
        let contended = adapter.acquire_lock(&lock_path);
        assert!(matches!(
            contended,
            Err(CoreError::Io(ref err)) if err.kind() == io::ErrorKind::WouldBlock
        ));

        // Releasing guard1 unlocks and allows subsequent acquisition.
        drop(guard1);
        let guard2 = adapter
            .acquire_lock(&lock_path)
            .unwrap()
            .expect("lock should succeed after guard1 drop");
        drop(guard2);

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn unix_nofollow_refuses_symlinks_with_eloop() {
        use std::os::unix::fs::symlink;

        let base = unique_temp_dir("eloop");
        let real_dir = base.join("real_dir");
        let real_file = base.join("real_file.txt");
        fs::create_dir_all(&real_dir).unwrap();
        fs::write(real_dir.join("keep.txt"), b"keep").unwrap();
        fs::write(&real_file, b"keep-file").unwrap();

        let dir_link = base.join("dir_link");
        let file_link = base.join("file_link");
        symlink(&real_dir, &dir_link).unwrap();
        symlink(&real_file, &file_link).unwrap();

        // Kernel O_NOFOLLOW via libc::open rejects directory symlinks with ELOOP.
        let open_err = unix_fs::open_dir_nofollow(&dir_link).unwrap_err();
        assert!(
            matches!(open_err, PlatformError::Io(ref io_err) if io_err.raw_os_error() == Some(libc::ELOOP)),
            "expected ELOOP from open_dir_nofollow, got {open_err:?}"
        );

        let base_fd = unix_fs::open_dir_nofollow(&base).unwrap();

        // Kernel O_NOFOLLOW via libc::openat rejects child directory symlinks with ELOOP.
        let openat_err = unix_fs::open_child_dir_nofollow(&base_fd, "dir_link").unwrap_err();
        assert!(
            matches!(openat_err, PlatformError::Io(ref io_err) if io_err.raw_os_error() == Some(libc::ELOOP)),
            "expected ELOOP from open_child_dir_nofollow, got {openat_err:?}"
        );

        // unlink_child_nofollow refuses symlinks with ELOOP and leaves target intact.
        let unlink_err = unix_fs::unlink_child_nofollow(&base_fd, "file_link", false).unwrap_err();
        assert!(
            matches!(unlink_err, PlatformError::Io(ref io_err) if io_err.raw_os_error() == Some(libc::ELOOP)),
            "expected ELOOP from unlink_child_nofollow, got {unlink_err:?}"
        );
        assert!(real_file.exists());

        // Recursive deletion via delete_dir_nofollow refuses nested symlinks without following them.
        let nested_container = base.join("nested_container");
        fs::create_dir_all(&nested_container).unwrap();
        symlink(&real_dir, nested_container.join("evil_sub_link")).unwrap();
        assert!(unix_fs::delete_dir_nofollow(&nested_container, None).is_err());
        assert!(real_dir.join("keep.txt").exists());

        drop(base_fd);
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn analyze_disk_ranks_top_n_respects_min_bytes_max_depth_and_hidden() {
        let base = unique_temp_dir("analyze-rank");
        let alpha = base.join("alpha");
        let deep = alpha.join("deep");
        let beta = base.join("beta");
        let tie_a = base.join("tie_a");
        let tie_b = base.join("tie_b");
        let hidden = base.join(".hidden_dir");
        fs::create_dir_all(&deep).unwrap();
        fs::create_dir_all(&beta).unwrap();
        fs::create_dir_all(&tie_a).unwrap();
        fs::create_dir_all(&tie_b).unwrap();
        fs::create_dir_all(&hidden).unwrap();

        fs::write(base.join("top_file.bin"), vec![1u8; 500]).unwrap();
        fs::write(alpha.join("a.bin"), vec![2u8; 200]).unwrap();
        fs::write(deep.join("d.bin"), vec![3u8; 250]).unwrap();
        fs::write(beta.join("b.bin"), vec![4u8; 100]).unwrap();
        fs::write(tie_a.join("t1.bin"), vec![5u8; 300]).unwrap();
        fs::write(tie_b.join("t2.bin"), vec![6u8; 300]).unwrap();
        fs::write(hidden.join("h.bin"), vec![7u8; 999]).unwrap();

        let adapter = HostPlatformAdapter::new();
        let profile = linux_profile(base.clone(), base.clone());
        let policy = SafetyPolicy::default_for(&profile);

        // With include_hidden = false, hidden dir is skipped and excluded from totals.
        let report = adapter
            .analyze_disk(
                &AnalyzeRequest {
                    root: base.clone(),
                    max_depth: 1,
                    top_n: 4,
                    min_bytes: 250,
                    include_hidden: false,
                },
                &profile,
                &policy,
            )
            .unwrap();

        assert_eq!(report.schema_version, CURRENT_SCHEMA_VERSION);
        assert_eq!(report.root, base);
        assert_eq!(report.total_bytes, 500 + 200 + 250 + 100 + 300 + 300);
        assert_eq!(report.total_files, 6);
        assert_eq!(report.skipped_entries, 1);
        assert_eq!(report.top_entries.len(), 4);

        assert_eq!(report.top_entries[0].path, base.join("top_file.bin"));
        assert_eq!(report.top_entries[0].bytes, 500);
        assert!(!report.top_entries[0].is_dir);
        assert_eq!(report.top_entries[0].file_count, 1);
        assert_eq!(report.top_entries[0].dir_count, 0);

        // alpha aggregates deep/d.bin (200 + 250 = 450, 2 files, 1 subdir) even with max_depth=1.
        assert_eq!(report.top_entries[1].path, alpha);
        assert_eq!(report.top_entries[1].bytes, 450);
        assert!(report.top_entries[1].is_dir);
        assert_eq!(report.top_entries[1].file_count, 2);
        assert_eq!(report.top_entries[1].dir_count, 1);

        // Equal byte sizes tie-break ascending by path (`tie_a` before `tie_b`).
        assert_eq!(report.top_entries[2].path, tie_a);
        assert_eq!(report.top_entries[2].bytes, 300);
        assert_eq!(report.top_entries[3].path, tie_b);
        assert_eq!(report.top_entries[3].bytes, 300);

        // With include_hidden = true and max_depth = 2, `.hidden_dir` becomes #1 and `deep` appears.
        let report_hidden = adapter
            .analyze_disk(
                &AnalyzeRequest {
                    root: base.clone(),
                    max_depth: 2,
                    top_n: 20,
                    min_bytes: 0,
                    include_hidden: true,
                },
                &profile,
                &policy,
            )
            .unwrap();
        assert_eq!(report_hidden.top_entries[0].path, hidden);
        assert_eq!(report_hidden.top_entries[0].bytes, 999);
        assert!(report_hidden.top_entries.iter().any(|n| n.path == deep));

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn analyze_disk_refuses_symlink_root_and_skips_nested_symlinks() {
        use std::os::unix::fs::symlink;

        let base = unique_temp_dir("analyze-symlink");
        let outside = base.join("outside");
        let scan_root = base.join("scan_root");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&scan_root).unwrap();

        fs::write(outside.join("secret.bin"), vec![9u8; 4096]).unwrap();
        fs::write(scan_root.join("local.bin"), vec![1u8; 128]).unwrap();

        let root_link = base.join("root_link");
        symlink(&scan_root, &root_link).unwrap();
        symlink(&outside, scan_root.join("escape_dir")).unwrap();
        symlink(outside.join("secret.bin"), scan_root.join("escape_file")).unwrap();

        let adapter = HostPlatformAdapter::new();
        let profile = linux_profile(base.clone(), base.clone());
        let policy = SafetyPolicy::default_for(&profile);

        let link_err = adapter
            .analyze_disk(
                &AnalyzeRequest {
                    root: root_link,
                    ..AnalyzeRequest::default()
                },
                &profile,
                &policy,
            )
            .unwrap_err();
        assert!(matches!(link_err, CoreError::UnsafePath { .. }));

        let report = adapter
            .analyze_disk(
                &AnalyzeRequest {
                    root: scan_root.clone(),
                    ..AnalyzeRequest::default()
                },
                &profile,
                &policy,
            )
            .unwrap();
        assert_eq!(report.total_bytes, 128);
        assert_eq!(report.total_files, 1);
        assert_eq!(report.skipped_entries, 2);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn analyze_disk_blocks_wsl_mnt_c_unless_allow_host_bridge_and_skips_macos_tcc() {
        let adapter = HostPlatformAdapter::new();

        // WSL `/mnt/c` blocked unless `allow_host_bridge = true`.
        let mut wsl_profile = linux_profile(PathBuf::from("/home/dev"), PathBuf::from("/tmp"));
        wsl_profile.target_id = "windows_wsl".to_string();
        wsl_profile.boundary = BoundaryPosture::IsolatedGuest;
        let mut wsl_policy = SafetyPolicy::default_for(&wsl_profile);

        #[cfg(unix)]
        {
            let blocked_err = adapter
                .analyze_disk(
                    &AnalyzeRequest {
                        root: PathBuf::from("/mnt/c/Users/dev"),
                        ..AnalyzeRequest::default()
                    },
                    &wsl_profile,
                    &wsl_policy,
                )
                .unwrap_err();
            assert!(matches!(blocked_err, CoreError::PolicyViolation(_)));

            wsl_policy.allow_host_bridge = true;
            let allowed_res = adapter.analyze_disk(
                &AnalyzeRequest {
                    root: PathBuf::from("/mnt/c/Users/dev"),
                    ..AnalyzeRequest::default()
                },
                &wsl_profile,
                &wsl_policy,
            );
            // On a Linux test host `/mnt/c/Users/dev` does not exist, so it passes policy and hits I/O NotFound.
            assert!(!matches!(allowed_res, Err(CoreError::PolicyViolation(_))));
        }

        // Also verify real directory gated by `host_bridge_prefixes` on `IsolatedGuest`.
        let base = unique_temp_dir("wsl-bridge-live");
        let bridge_dir = base.join("host_mount");
        fs::create_dir_all(&bridge_dir).unwrap();
        fs::write(bridge_dir.join("payload.bin"), vec![1u8; 64]).unwrap();
        wsl_profile.attributes.insert(
            "host_bridge_prefixes".to_string(),
            bridge_dir.to_string_lossy().into_owned(),
        );
        wsl_policy.allow_host_bridge = false;
        let err = adapter
            .analyze_disk(
                &AnalyzeRequest {
                    root: bridge_dir.clone(),
                    ..AnalyzeRequest::default()
                },
                &wsl_profile,
                &wsl_policy,
            )
            .unwrap_err();
        assert!(matches!(err, CoreError::PolicyViolation(_)));

        wsl_policy.allow_host_bridge = true;
        let ok_report = adapter
            .analyze_disk(
                &AnalyzeRequest {
                    root: bridge_dir.clone(),
                    ..AnalyzeRequest::default()
                },
                &wsl_profile,
                &wsl_policy,
            )
            .unwrap();
        assert_eq!(ok_report.total_bytes, 64);

        // macOS TCC children are skipped cleanly when analyzing $HOME, and direct TCC root is blocked.
        let mac_home = base.join("mac_home");
        let safe_cache = mac_home.join("Library/Caches/app");
        let tcc_mail = mac_home.join("Library/Mail/V10");
        fs::create_dir_all(&safe_cache).unwrap();
        fs::create_dir_all(&tcc_mail).unwrap();
        fs::write(safe_cache.join("cache.bin"), vec![2u8; 120]).unwrap();
        fs::write(tcc_mail.join("mail.db"), vec![3u8; 900]).unwrap();

        let mut mac_env = HashMap::new();
        mac_env.insert("HOME".to_string(), mac_home.to_string_lossy().into_owned());
        let mac_profile = macos::build_profile_from_env(&mac_env, false, "aarch64");
        let mac_policy = SafetyPolicy::default_for(&mac_profile);

        let mac_tcc_root_err = adapter
            .analyze_disk(
                &AnalyzeRequest {
                    root: tcc_mail,
                    ..AnalyzeRequest::default()
                },
                &mac_profile,
                &mac_policy,
            )
            .unwrap_err();
        assert!(matches!(mac_tcc_root_err, CoreError::PolicyViolation(_)));

        let mac_report = adapter
            .analyze_disk(
                &AnalyzeRequest {
                    root: mac_home,
                    ..AnalyzeRequest::default()
                },
                &mac_profile,
                &mac_policy,
            )
            .unwrap();
        assert_eq!(mac_report.total_bytes, 120);
        assert_eq!(mac_report.total_files, 1);
        assert_eq!(mac_report.skipped_entries, 1);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn default_system_policy_paths_cover_user_and_system_locations() {
        let linux_prof = linux_profile(PathBuf::from("/home/dev"), PathBuf::from("/tmp"));
        let mut env = HashMap::new();
        env.insert(
            "XDG_CONFIG_HOME".to_string(),
            "/home/dev/.xdg-cfg".to_string(),
        );
        let linux_paths = default_system_policy_paths_with_env(&linux_prof, &env);
        assert_eq!(
            linux_paths,
            vec![
                PathBuf::from("/home/dev/.xdg-cfg/sweeprs/policy.toml"),
                PathBuf::from("/home/dev/.xdg-cfg/sweeprs/policy.json"),
                PathBuf::from("/home/dev/.config/sweeprs/policy.toml"),
                PathBuf::from("/home/dev/.config/sweeprs/policy.json"),
                PathBuf::from("/etc/sweeprs/policy.toml"),
                PathBuf::from("/etc/sweeprs/policy.json"),
            ]
        );

        let mut win_prof = linux_prof.clone();
        win_prof.target_id = "windows_native".to_string();
        let mut win_env = HashMap::new();
        win_env.insert(
            "AppData".to_string(),
            r"C:\Users\dev\AppData\Roaming".to_string(),
        );
        win_env.insert("ProgramData".to_string(), r"C:\ProgramData".to_string());
        let win_paths = default_system_policy_paths_with_env(&win_prof, &win_env);
        assert!(win_paths.contains(
            &PathBuf::from(r"C:\Users\dev\AppData\Roaming")
                .join("sweeprs")
                .join("policy.toml")
        ));
        assert!(win_paths.contains(
            &PathBuf::from(r"C:\ProgramData")
                .join("sweeprs")
                .join("policy.json")
        ));
    }
}
