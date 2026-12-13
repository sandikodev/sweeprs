//! Linux host and container environment detection, `/etc/os-release` parsing,
//! `libc` probing (`gnu` vs `musl`), init-system detection, and immutable OS checks.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use sweeprs_core::{BoundaryPosture, PrivilegeLevel, TargetProfile};

use crate::{PlatformError, PlatformWarning, Result, WarningSeverity};

/// Protected system roots on immutable Linux distributions (Fedora Silverblue,
/// Kinoite, NixOS, SteamOS) that must never be mutated by cleanup rules.
pub const IMMUTABLE_PROTECTED_ROOTS: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/ostree",
    "/nix/store",
    "/sysroot",
];

/// Parsed representation of `/etc/os-release` (or `/usr/lib/os-release`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OsRelease {
    pub id: Option<String>,
    pub id_like: Vec<String>,
    pub name: Option<String>,
    pub variant_id: Option<String>,
    pub version_id: Option<String>,
}

/// Snapshot of Linux filesystem and process markers used for deterministic,
/// testable profile probing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinuxProbeSnapshot {
    pub os_release_raw: Option<String>,
    pub lib_entries: Vec<String>,
    pub ldd_hint: Option<String>,
    pub has_systemd_run: bool,
    pub has_openrc_run: bool,
    pub has_runit_marker: bool,
    pub pid1_comm: Option<String>,
    pub has_ostree_booted: bool,
    pub has_etc_nixos: bool,
    pub has_nix_store: bool,
    pub has_steamos_readonly: bool,
    pub has_dockerenv: bool,
    pub has_containerenv: bool,
    pub proc_1_cgroup: Option<String>,
    pub proc_self_status: Option<String>,
}

/// Parses an `/etc/os-release` formatted string into [`OsRelease`].
///
/// Supports comments (`#`), blank lines, single- and double-quoted values,
/// escaped quotes/backslashes, and space-delimited `ID_LIKE` lists.
pub fn parse_os_release(content: &str) -> OsRelease {
    let mut out = OsRelease::default();

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        let val = unquote_os_release_value(raw_val.trim());

        match key {
            "ID" if !val.is_empty() => {
                out.id = Some(val.to_ascii_lowercase());
            }
            "ID_LIKE" if !val.is_empty() => {
                out.id_like = val
                    .split_whitespace()
                    .map(|item| item.to_ascii_lowercase())
                    .filter(|item| !item.is_empty())
                    .collect();
            }
            "NAME" if !val.is_empty() => {
                out.name = Some(val);
            }
            "VARIANT_ID" if !val.is_empty() => {
                out.variant_id = Some(val.to_ascii_lowercase());
            }
            "VERSION_ID" if !val.is_empty() => {
                out.version_id = Some(val);
            }
            _ => {}
        }
    }

    out
}

fn unquote_os_release_value(raw: &str) -> String {
    if raw.len() >= 2
        && ((raw.starts_with('"') && raw.ends_with('"'))
            || (raw.starts_with('\'') && raw.ends_with('\'')))
    {
        let inner = &raw[1..raw.len() - 1];
        let mut unescaped = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(next_ch) = chars.next() {
                    unescaped.push(next_ch);
                }
            } else {
                unescaped.push(ch);
            }
        }
        unescaped
    } else {
        raw.to_string()
    }
}

/// Determines the Linux `libc` ABI (`"gnu"`, `"musl"`, or `"unknown"`) from
/// dynamic loader filenames, optional `ldd` output, compile-time target
/// environment, and `/etc/os-release` hints.
pub fn detect_libc_from_hints(
    target_env_musl: bool,
    target_env_gnu: bool,
    lib_entries: &[String],
    ldd_output: Option<&str>,
    os_release: Option<&OsRelease>,
) -> &'static str {
    let has_musl_loader = lib_entries.iter().any(|entry| {
        let name = entry.rsplit('/').next().unwrap_or(entry);
        name.starts_with("ld-musl-") && name.contains(".so")
    });
    if has_musl_loader {
        return "musl";
    }

    if let Some(ldd) = ldd_output {
        let lower = ldd.to_ascii_lowercase();
        if lower.contains("musl") {
            return "musl";
        }
        if lower.contains("glibc") || lower.contains("gnu libc") || lower.contains("gnu c library")
        {
            return "gnu";
        }
    }

    let has_gnu_loader = lib_entries.iter().any(|entry| {
        let name = entry.rsplit('/').next().unwrap_or(entry);
        name.starts_with("ld-linux") || name == "libc.so.6"
    });
    if has_gnu_loader {
        return "gnu";
    }

    if target_env_musl {
        return "musl";
    }
    if target_env_gnu {
        return "gnu";
    }

    if let Some(release) = os_release {
        if let Some(id) = release.id.as_deref() {
            if matches!(id, "alpine" | "postmarketos") {
                return "musl";
            }
            if matches!(
                id,
                "debian" | "ubuntu" | "arch" | "fedora" | "rhel" | "centos" | "rocky" | "almalinux"
            ) {
                return "gnu";
            }
        }
        if release
            .id_like
            .iter()
            .any(|family| matches!(family.as_str(), "debian" | "arch" | "fedora" | "rhel"))
        {
            return "gnu";
        }
    }

    "unknown"
}

/// Detects the active Linux init system from runtime markers and `/proc/1/comm`.
pub fn detect_init_system_from_markers(
    has_systemd_run: bool,
    has_openrc_run: bool,
    has_runit_marker: bool,
    pid1_comm: Option<&str>,
) -> Option<String> {
    if has_systemd_run {
        return Some("systemd".to_string());
    }
    if has_openrc_run {
        return Some("openrc".to_string());
    }
    if has_runit_marker {
        return Some("runit".to_string());
    }

    if let Some(comm) = pid1_comm {
        let trimmed = comm.trim().to_ascii_lowercase();
        if trimmed.contains("systemd") {
            return Some("systemd".to_string());
        }
        if trimmed.contains("openrc") {
            return Some("openrc".to_string());
        }
        if trimmed.contains("runit") {
            return Some("runit".to_string());
        }
    }

    Some("unknown".to_string())
}

/// Detects immutable / atomic Linux distributions (Fedora Silverblue/Kinoite,
/// NixOS, SteamOS, ostree-booted systems).
pub fn is_immutable_from_markers(
    has_ostree_booted: bool,
    has_etc_nixos: bool,
    has_nix_store: bool,
    has_steamos_readonly: bool,
    os_release: Option<&OsRelease>,
) -> bool {
    if has_ostree_booted || has_etc_nixos || has_steamos_readonly {
        return true;
    }

    if let Some(release) = os_release {
        if release.id.as_deref() == Some("nixos") && has_nix_store {
            return true;
        }
        if release.id.as_deref() == Some("steamos") {
            return true;
        }
        if let Some(variant) = release.variant_id.as_deref() {
            if matches!(
                variant,
                "silverblue" | "kinoite" | "sericea" | "onyx" | "iot" | "coreos" | "atomic"
            ) {
                return true;
            }
        }
    }

    false
}

/// Detects whether the current Linux process is running inside a container.
pub fn is_container_from_markers(
    has_dockerenv: bool,
    has_containerenv: bool,
    container_env_var: Option<&str>,
    proc_1_cgroup: Option<&str>,
) -> bool {
    if has_dockerenv || has_containerenv {
        return true;
    }

    if let Some(val) = container_env_var {
        let lower = val.trim().to_ascii_lowercase();
        if !lower.is_empty()
            && matches!(
                lower.as_str(),
                "docker" | "podman" | "oci" | "lxc" | "systemd-nspawn" | "containerd" | "crio"
            )
        {
            return true;
        }
    }

    if let Some(cgroup) = proc_1_cgroup {
        let lower = cgroup.to_ascii_lowercase();
        if lower.contains("docker")
            || lower.contains("podman")
            || lower.contains("libpod")
            || lower.contains("containerd")
            || lower.contains("kubepods")
            || lower.contains("/lxc/")
        {
            return true;
        }
    }

    false
}

/// Parses effective UID from `/proc/self/status` (`Uid:\t<real>\t<eff>\t...`).
pub fn parse_proc_self_status_euid(content: &str) -> Option<u32> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut parts = rest.split_whitespace();
            let _real = parts.next()?;
            let effective = parts.next()?;
            return effective.parse::<u32>().ok();
        }
    }
    None
}

/// Infers Linux privilege level from `/proc/self/status` and environment hints.
pub fn detect_privilege_from_inputs(
    proc_self_status: Option<&str>,
    env: &HashMap<String, String>,
) -> PrivilegeLevel {
    if let Some(status) = proc_self_status {
        if parse_proc_self_status_euid(status) == Some(0) {
            return PrivilegeLevel::Root;
        }
    }
    if env.get("EUID").map(String::as_str) == Some("0")
        || env.get("UID").map(String::as_str) == Some("0")
    {
        return PrivilegeLevel::Root;
    }
    PrivilegeLevel::User
}

/// Resolves `(home_dir, temp_dir, cache_dir)` from a Linux environment map.
pub fn resolve_linux_dirs(env: &HashMap<String, String>) -> (PathBuf, PathBuf, PathBuf) {
    let home_dir = env
        .get("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"));

    let temp_dir = env
        .get("TMPDIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"));

    let cache_dir = env
        .get("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir.join(".cache"));

    (home_dir, temp_dir, cache_dir)
}

fn collect_family_tags(os_release: Option<&OsRelease>) -> Vec<String> {
    let mut tags = Vec::new();
    let Some(release) = os_release else {
        return tags;
    };
    if let Some(id) = &release.id {
        tags.push(id.clone());
    }
    for like in &release.id_like {
        if !tags
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(like))
        {
            tags.push(like.clone());
        }
    }
    tags
}

/// Builds a Linux [`TargetProfile`] from synthetic probe inputs and environment variables.
pub fn build_profile_from_snapshot(
    snapshot: &LinuxProbeSnapshot,
    env: &HashMap<String, String>,
    arch: &str,
) -> TargetProfile {
    let os_release = snapshot.os_release_raw.as_deref().map(parse_os_release);
    let abi = detect_libc_from_hints(
        cfg!(target_env = "musl"),
        cfg!(target_env = "gnu"),
        &snapshot.lib_entries,
        snapshot.ldd_hint.as_deref(),
        os_release.as_ref(),
    )
    .to_string();
    let init_system = detect_init_system_from_markers(
        snapshot.has_systemd_run,
        snapshot.has_openrc_run,
        snapshot.has_runit_marker,
        snapshot.pid1_comm.as_deref(),
    );
    let is_immutable = is_immutable_from_markers(
        snapshot.has_ostree_booted,
        snapshot.has_etc_nixos,
        snapshot.has_nix_store,
        snapshot.has_steamos_readonly,
        os_release.as_ref(),
    );
    let is_container = is_container_from_markers(
        snapshot.has_dockerenv,
        snapshot.has_containerenv,
        env.get("container").map(String::as_str),
        snapshot.proc_1_cgroup.as_deref(),
    );
    let boundary = if is_container {
        BoundaryPosture::Container
    } else {
        BoundaryPosture::DirectHost
    };
    let privilege = detect_privilege_from_inputs(snapshot.proc_self_status.as_deref(), env);
    let (home_dir, temp_dir, cache_dir) = resolve_linux_dirs(env);
    let denied_prefixes = if is_immutable {
        IMMUTABLE_PROTECTED_ROOTS
            .iter()
            .map(PathBuf::from)
            .collect()
    } else {
        Vec::new()
    };

    TargetProfile {
        target_id: "linux".to_string(),
        family_tags: collect_family_tags(os_release.as_ref()),
        abi,
        init_system,
        is_immutable,
        privilege,
        boundary,
        arch: arch.to_string(),
        home_dir,
        temp_dir,
        cache_dir,
        confined_roots: Vec::new(),
        denied_prefixes,
        attributes: BTreeMap::new(),
    }
}

/// Probes the live Linux host filesystem and environment.
pub fn probe_live_snapshot() -> LinuxProbeSnapshot {
    let os_release_raw = fs::read_to_string("/etc/os-release")
        .or_else(|_| fs::read_to_string("/usr/lib/os-release"))
        .ok();

    let mut lib_entries = Vec::new();
    for dir in [
        "/lib",
        "/lib64",
        "/usr/lib",
        "/lib/x86_64-linux-gnu",
        "/lib/aarch64-linux-gnu",
    ] {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    if name.starts_with("ld-musl-")
                        || name.starts_with("ld-linux")
                        || name == "libc.so.6"
                    {
                        lib_entries.push(entry.path().to_string_lossy().into_owned());
                    }
                }
            }
        }
    }

    LinuxProbeSnapshot {
        os_release_raw,
        lib_entries,
        ldd_hint: None,
        has_systemd_run: Path::new("/run/systemd/system").exists(),
        has_openrc_run: Path::new("/run/openrc").exists(),
        has_runit_marker: Path::new("/etc/runit").exists() || Path::new("/run/runit").exists(),
        pid1_comm: fs::read_to_string("/proc/1/comm").ok(),
        has_ostree_booted: Path::new("/run/ostree-booted").exists(),
        has_etc_nixos: Path::new("/etc/NIXOS").exists(),
        has_nix_store: Path::new("/nix/store").exists(),
        has_steamos_readonly: Path::new("/etc/steamos-readonly").exists(),
        has_dockerenv: Path::new("/.dockerenv").exists(),
        has_containerenv: Path::new("/run/.containerenv").exists(),
        proc_1_cgroup: fs::read_to_string("/proc/1/cgroup").ok(),
        proc_self_status: fs::read_to_string("/proc/self/status").ok(),
    }
}

/// Detects the live Linux [`TargetProfile`].
pub fn detect_profile(env: &HashMap<String, String>) -> TargetProfile {
    let snapshot = probe_live_snapshot();
    build_profile_from_snapshot(&snapshot, env, std::env::consts::ARCH)
}

/// Checks whether `path` falls inside an immutable Linux system root.
pub fn is_immutable_protected_path(path: &Path) -> bool {
    IMMUTABLE_PROTECTED_ROOTS
        .iter()
        .any(|root| path == Path::new(root) || path.starts_with(Path::new(root)))
}

/// Expands Linux rule path templates (`$HOME`, `${HOME}`, `$XDG_CACHE_HOME`,
/// `${XDG_CACHE_HOME}`, `$TMPDIR`, `${TMPDIR}`, `~`).
pub fn expand_linux_placeholder(template: &str, profile: &TargetProfile) -> Result<PathBuf> {
    let expanded = crate::expand_common_unix_tokens(template, profile)?;
    if profile.is_immutable && is_immutable_protected_path(&expanded) {
        return Err(PlatformError::BoundaryViolation(format!(
            "refusing immutable system path: {}",
            expanded.display()
        )));
    }
    Ok(expanded)
}

/// Structured advisory describing an available native Linux maintenance tool
/// discovered read-only on `PATH`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaintenanceToolAdvisory {
    pub tool_name: &'static str,
    pub binary_path: PathBuf,
    pub advisory_command: &'static str,
    pub description: &'static str,
    pub requires_root: bool,
}

impl MaintenanceToolAdvisory {
    /// Converts this tool discovery into a [`PlatformWarning`] advisory.
    pub fn to_platform_warning(&self) -> PlatformWarning {
        PlatformWarning {
            code: format!("linux_maintenance_{}", self.tool_name.replace('-', "_")),
            severity: WarningSeverity::Advisory,
            message: format!(
                "Detected native maintenance tool '{}' at {}: {}",
                self.tool_name,
                self.binary_path.display(),
                self.description
            ),
            guidance: Some(format!(
                "Advisory only (not executed automatically). Run manually if desired: `{}`",
                self.advisory_command
            )),
        }
    }
}

struct MaintenanceToolSpec {
    tool_name: &'static str,
    advisory_command: &'static str,
    description: &'static str,
    requires_root: bool,
}

const KNOWN_MAINTENANCE_TOOLS: &[MaintenanceToolSpec] = &[
    MaintenanceToolSpec {
        tool_name: "journalctl",
        advisory_command: "journalctl --vacuum-time=14d",
        description: "systemd journal logs can be rotated/vacuumed via journalctl",
        requires_root: true,
    },
    MaintenanceToolSpec {
        tool_name: "pacman",
        advisory_command: "pacman -Sc",
        description: "Arch package cache cleanup is managed safely via pacman/paccache",
        requires_root: true,
    },
    MaintenanceToolSpec {
        tool_name: "apt-get",
        advisory_command: "apt-get clean && apt-get autoremove",
        description: "APT package archive cleanup is managed safely via apt-get",
        requires_root: true,
    },
    MaintenanceToolSpec {
        tool_name: "dnf",
        advisory_command: "dnf clean all",
        description: "DNF metadata and package cache cleanup is managed via dnf",
        requires_root: true,
    },
    MaintenanceToolSpec {
        tool_name: "apk",
        advisory_command: "apk cache clean",
        description: "Alpine APK cache cleanup is managed via apk",
        requires_root: true,
    },
    MaintenanceToolSpec {
        tool_name: "nix-collect-garbage",
        advisory_command: "nix-collect-garbage -d",
        description: "Nix store garbage collection and old generations pruning",
        requires_root: false,
    },
];

/// Read-only probe discovering safe distro maintenance tools (`journalctl`,
/// `pacman`, `apt-get`, `dnf`, `apk`, `nix-collect-garbage`) without executing
/// any shell or package-manager commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeMaintenanceProbe {
    search_dirs: Vec<PathBuf>,
}

impl NativeMaintenanceProbe {
    /// Creates a probe searching the supplied directory list in order.
    pub fn with_search_dirs(search_dirs: Vec<PathBuf>) -> Self {
        Self { search_dirs }
    }

    /// Creates a probe from the `PATH` variable in `env` (falling back to
    /// standard system binary directories when `PATH` is absent).
    pub fn from_env(env: &HashMap<String, String>) -> Self {
        let mut dirs: Vec<PathBuf> = env
            .get("PATH")
            .map(|raw| {
                std::env::split_paths(raw)
                    .filter(|p| !p.as_os_str().is_empty())
                    .collect()
            })
            .unwrap_or_default();

        if dirs.is_empty() {
            dirs = [
                "/usr/local/sbin",
                "/usr/local/bin",
                "/usr/sbin",
                "/usr/bin",
                "/sbin",
                "/bin",
            ]
            .into_iter()
            .map(PathBuf::from)
            .collect();
        }
        Self { search_dirs: dirs }
    }

    /// Creates a probe from the live process environment.
    pub fn from_live_env() -> Self {
        let env: HashMap<String, String> = std::env::vars().collect();
        Self::from_env(&env)
    }

    /// Returns the configured executable search directories.
    pub fn search_dirs(&self) -> &[PathBuf] {
        &self.search_dirs
    }

    /// Probes for available native maintenance tools without executing them,
    /// returning structured [`MaintenanceToolAdvisory`] entries.
    pub fn discover_advisories(&self) -> Vec<MaintenanceToolAdvisory> {
        let mut advisories = Vec::new();
        for spec in KNOWN_MAINTENANCE_TOOLS {
            if let Some(binary_path) = self.find_executable(spec.tool_name) {
                advisories.push(MaintenanceToolAdvisory {
                    tool_name: spec.tool_name,
                    binary_path,
                    advisory_command: spec.advisory_command,
                    description: spec.description,
                    requires_root: spec.requires_root,
                });
            }
        }
        advisories
    }

    fn find_executable(&self, binary_name: &str) -> Option<PathBuf> {
        for dir in &self.search_dirs {
            let candidate = dir.join(binary_name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
        None
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Returns advisory/boundary warnings relevant to the Linux `profile`.
pub fn linux_warnings(profile: &TargetProfile) -> Vec<PlatformWarning> {
    let mut warnings = Vec::new();
    if profile.is_immutable {
        warnings.push(PlatformWarning {
            code: "linux_immutable_root".to_string(),
            severity: WarningSeverity::Advisory,
            message: "Immutable Linux distribution detected; system roots (/usr, /ostree, /nix/store) are read-only and blocked.".to_string(),
            guidance: Some("Use distro-native advisory tools (e.g., `rpm-ostree cleanup` or `nix-collect-garbage`) for system image pruning.".to_string()),
        });
    }
    if profile.boundary == BoundaryPosture::Container {
        warnings.push(PlatformWarning {
            code: "linux_container_boundary".to_string(),
            severity: WarningSeverity::Info,
            message: "Container runtime detected; only sandbox-compatible rules may run.".to_string(),
            guidance: Some("Host kernel, bootloader, and systemd host-journal rules are skipped in Container boundary mode.".to_string()),
        });
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_env() -> HashMap<String, String> {
        let mut env = HashMap::new();
        env.insert("HOME".to_string(), "/home/alice".to_string());
        env.insert(
            "XDG_CACHE_HOME".to_string(),
            "/home/alice/.cache".to_string(),
        );
        env.insert("TMPDIR".to_string(), "/tmp".to_string());
        env
    }

    #[test]
    fn parses_ubuntu_os_release() {
        let sample = r#"
# Ubuntu 24.04 LTS
PRETTY_NAME="Ubuntu 24.04.1 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
ID=ubuntu
ID_LIKE="debian"
HOME_URL="https://www.ubuntu.com/"
"#;
        let parsed = parse_os_release(sample);
        assert_eq!(parsed.id.as_deref(), Some("ubuntu"));
        assert_eq!(parsed.id_like, vec!["debian"]);
        assert_eq!(parsed.name.as_deref(), Some("Ubuntu"));
        assert_eq!(parsed.version_id.as_deref(), Some("24.04"));
    }

    #[test]
    fn parses_fedora_silverblue_and_detects_immutable() {
        let sample = r#"
NAME="Fedora Linux"
VERSION="41.20241024.0 (Silverblue)"
ID=fedora
VARIANT_ID=silverblue
OSTREE_VERSION='41.20241024.0'
"#;
        let snapshot = LinuxProbeSnapshot {
            os_release_raw: Some(sample.to_string()),
            lib_entries: vec!["/lib64/ld-linux-x86-64.so.2".to_string()],
            has_systemd_run: true,
            has_ostree_booted: true,
            ..Default::default()
        };

        let profile = build_profile_from_snapshot(&snapshot, &base_env(), "x86_64");
        assert_eq!(profile.target_id, "linux");
        assert_eq!(profile.family_tags, vec!["fedora"]);
        assert_eq!(profile.abi, "gnu");
        assert_eq!(profile.init_system.as_deref(), Some("systemd"));
        assert!(profile.is_immutable);
        assert!(!profile.denied_prefixes.is_empty());
        assert_eq!(profile.boundary, BoundaryPosture::DirectHost);
        assert!(expand_linux_placeholder("/usr/lib/cache", &profile).is_err());
        assert!(expand_linux_placeholder("${HOME}/.cache/pip", &profile).is_ok());
    }

    #[test]
    fn parses_alpine_musl_openrc_container() {
        let sample = r#"
NAME="Alpine Linux"
ID=alpine
VERSION_ID=3.20.3
PRETTY_NAME="Alpine Linux v3.20"
"#;
        let snapshot = LinuxProbeSnapshot {
            os_release_raw: Some(sample.to_string()),
            lib_entries: vec!["/lib/ld-musl-x86_64.so.1".to_string()],
            has_openrc_run: true,
            has_dockerenv: true,
            ..Default::default()
        };

        let profile = build_profile_from_snapshot(&snapshot, &base_env(), "x86_64");
        assert_eq!(profile.family_tags, vec!["alpine"]);
        assert_eq!(profile.abi, "musl");
        assert_eq!(profile.init_system.as_deref(), Some("openrc"));
        assert_eq!(profile.boundary, BoundaryPosture::Container);
        assert!(!profile.is_immutable);
        assert!(profile.denied_prefixes.is_empty());
    }

    #[test]
    fn detects_nixos_immutable_and_void_runit() {
        let nix_sample = "ID=nixos\nNAME=NixOS\n";
        let nix_snap = LinuxProbeSnapshot {
            os_release_raw: Some(nix_sample.to_string()),
            has_etc_nixos: true,
            has_nix_store: true,
            has_systemd_run: true,
            ..Default::default()
        };
        let nix_profile = build_profile_from_snapshot(&nix_snap, &base_env(), "x86_64");
        assert!(nix_profile.is_immutable);
        assert!(is_immutable_protected_path(Path::new("/nix/store/abc")));
        assert!(nix_profile
            .denied_prefixes
            .contains(&PathBuf::from("/nix/store")));

        let void_sample = "NAME=\"Void Linux\"\nID=\"void\"\n";
        let void_snap = LinuxProbeSnapshot {
            os_release_raw: Some(void_sample.to_string()),
            ldd_hint: Some("musl libc (x86_64)".to_string()),
            has_runit_marker: true,
            ..Default::default()
        };
        let void_profile = build_profile_from_snapshot(&void_snap, &base_env(), "x86_64");
        assert_eq!(void_profile.abi, "musl");
        assert_eq!(void_profile.init_system.as_deref(), Some("runit"));
    }

    #[test]
    fn detects_root_euid_and_container_cgroup() {
        let mut env = base_env();
        env.insert("container".to_string(), "podman".to_string());
        let snapshot = LinuxProbeSnapshot {
            os_release_raw: Some("ID=debian\n".to_string()),
            has_containerenv: true,
            proc_1_cgroup: Some("0::/libpod-123456.scope".to_string()),
            proc_self_status: Some("Name:\tsweeprs\nUid:\t0\t0\t0\t0\n".to_string()),
            ..Default::default()
        };
        let profile = build_profile_from_snapshot(&snapshot, &env, "aarch64");
        assert_eq!(profile.privilege, PrivilegeLevel::Root);
        assert_eq!(profile.boundary, BoundaryPosture::Container);
    }

    #[test]
    fn native_maintenance_probe_discovers_tools_as_advisories_without_execution() {
        let dir = std::env::temp_dir().join(format!("sweeprs-linux-probe-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        for tool in ["journalctl", "pacman", "apt-get", "nix-collect-garbage"] {
            let p = dir.join(tool);
            fs::write(&p, b"#!/bin/sh\nexit 99\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }

        // Non-executable file should be skipped on Unix.
        let non_exec = dir.join("dnf");
        fs::write(&non_exec, b"not executable").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).unwrap();
        }

        let mut env = HashMap::new();
        env.insert("PATH".to_string(), dir.to_string_lossy().into_owned());
        let probe = NativeMaintenanceProbe::from_env(&env);
        let advisories = probe.discover_advisories();

        let names: Vec<&str> = advisories.iter().map(|a| a.tool_name).collect();
        assert!(names.contains(&"journalctl"));
        assert!(names.contains(&"pacman"));
        assert!(names.contains(&"apt-get"));
        assert!(names.contains(&"nix-collect-garbage"));
        assert!(!names.contains(&"apk"));
        #[cfg(unix)]
        assert!(!names.contains(&"dnf"));

        let journal = advisories
            .iter()
            .find(|a| a.tool_name == "journalctl")
            .unwrap();
        assert_eq!(journal.advisory_command, "journalctl --vacuum-time=14d");
        let warning = journal.to_platform_warning();
        assert_eq!(warning.code, "linux_maintenance_journalctl");
        assert_eq!(warning.severity, WarningSeverity::Advisory);
        assert!(warning
            .guidance
            .as_deref()
            .unwrap()
            .contains("Advisory only"));

        let _ = fs::remove_dir_all(&dir);
    }
}
