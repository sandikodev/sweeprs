use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sweeprs_core::{
    PolicyOverride, Result as CoreResult, RuleDefinition, RuleProvider, TargetProfile,
};
use thiserror::Error;

use crate::validator::{RuleValidator, ValidationIssue, ValidationSeverity};

/// Embedded starter community rule packs compiled into the crate for zero-config execution.
pub const EMBEDDED_RULE_PACK_SOURCES: &[(&str, &str)] = &[
    (
        "rules/common/dev-caches.toml",
        include_str!("../../../rules/common/dev-caches.toml"),
    ),
    (
        "rules/common/browsers.toml",
        include_str!("../../../rules/common/browsers.toml"),
    ),
    (
        "rules/common/editors-ide.toml",
        include_str!("../../../rules/common/editors-ide.toml"),
    ),
    (
        "rules/linux/debian-ubuntu.toml",
        include_str!("../../../rules/linux/debian-ubuntu.toml"),
    ),
    (
        "rules/linux/arch.toml",
        include_str!("../../../rules/linux/arch.toml"),
    ),
    (
        "rules/linux/fedora-rhel.toml",
        include_str!("../../../rules/linux/fedora-rhel.toml"),
    ),
    (
        "rules/linux/alpine-musl.toml",
        include_str!("../../../rules/linux/alpine-musl.toml"),
    ),
    (
        "rules/linux/server-containers.toml",
        include_str!("../../../rules/linux/server-containers.toml"),
    ),
    (
        "rules/linux/flatpak-snap.toml",
        include_str!("../../../rules/linux/flatpak-snap.toml"),
    ),
    (
        "rules/macos/system-dev.toml",
        include_str!("../../../rules/macos/system-dev.toml"),
    ),
    (
        "rules/android/termux.toml",
        include_str!("../../../rules/android/termux.toml"),
    ),
    (
        "rules/windows/native.toml",
        include_str!("../../../rules/windows/native.toml"),
    ),
    (
        "rules/windows/wsl-guest.toml",
        include_str!("../../../rules/windows/wsl-guest.toml"),
    ),
];

fn default_schema_version() -> u32 {
    1
}

fn default_license() -> String {
    "MIT OR Apache-2.0".to_string()
}

/// Top-level `[pack]` metadata table describing a TOML rule pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackMetadata {
    pub id: String,
    pub title: String,
    pub description: String,
    pub version: String,
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default = "default_license")]
    pub license: String,
    #[serde(default)]
    pub maintainers: Vec<String>,
    #[serde(default)]
    pub homepage: Option<String>,
}

/// Deserialized representation of a TOML rule pack (`[pack]` + `[[rules]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulePack {
    pub pack: PackMetadata,
    pub rules: Vec<RuleDefinition>,
}

impl RulePack {
    /// Parses a [`RulePack`] from a TOML string.
    pub fn from_toml_str(input: &str) -> Result<Self, RulesError> {
        Self::from_toml_str_with_origin("<memory>", input)
    }

    /// Parses a [`RulePack`] from a TOML string while preserving a human-readable source label.
    pub fn from_toml_str_with_origin(origin: &str, input: &str) -> Result<Self, RulesError> {
        toml::from_str::<Self>(input).map_err(|source| RulesError::TomlParse {
            origin: origin.to_string(),
            source,
        })
    }

    /// Reads and parses a [`RulePack`] from a `.toml` file on disk.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, RulesError> {
        let path_ref = path.as_ref();
        let content = fs::read_to_string(path_ref).map_err(|source| RulesError::Io {
            path: path_ref.to_path_buf(),
            source,
        })?;
        let origin = path_ref.display().to_string();
        Self::from_toml_str_with_origin(&origin, &content)
    }
}

/// Errors returned while loading or validating rule packs.
#[derive(Debug, Error)]
pub enum RulesError {
    #[error("failed to read rule pack from {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse TOML rule pack ({origin}): {source}")]
    TomlParse {
        origin: String,
        #[source]
        source: toml::de::Error,
    },

    #[error(
        "rule pack '{pack_id}' failed safety validation with {error_count} error(s): {summary}"
    )]
    ValidationFailed {
        pack_id: String,
        error_count: usize,
        summary: String,
        issues: Vec<ValidationIssue>,
    },

    #[error("no rule pack TOML files found under directory {path}")]
    EmptyDirectory { path: PathBuf },
}

/// Parses all built-in starter rule packs embedded in `sweeprs-rules`.
pub fn embedded_default_packs() -> Result<Vec<RulePack>, RulesError> {
    let mut packs = Vec::with_capacity(EMBEDDED_RULE_PACK_SOURCES.len());
    for &(origin, source) in EMBEDDED_RULE_PACK_SOURCES {
        packs.push(RulePack::from_toml_str_with_origin(origin, source)?);
    }
    Ok(packs)
}

/// Validated TOML-backed implementation of [`sweeprs_core::RuleProvider`].
#[derive(Debug, Clone)]
pub struct TomlRuleProvider {
    packs: Vec<RulePack>,
    rules: Vec<RuleDefinition>,
    warnings: Vec<ValidationIssue>,
}

impl TomlRuleProvider {
    /// Validates and wraps a collection of parsed [`RulePack`] values.
    pub fn new(packs: Vec<RulePack>) -> Result<Self, RulesError> {
        let issues = RuleValidator::validate_packs(&packs);
        let error_issues: Vec<&ValidationIssue> = issues
            .iter()
            .filter(|issue| issue.severity == ValidationSeverity::Error)
            .collect();

        if !error_issues.is_empty() {
            let pack_id = error_issues[0].pack_id.clone();
            let summary = error_issues
                .iter()
                .map(|issue| match &issue.rule_id {
                    Some(rule_id) => format!("[{rule_id}.{}] {}", issue.field, issue.message),
                    None => format!("[{}] {}", issue.field, issue.message),
                })
                .collect::<Vec<_>>()
                .join("; ");
            return Err(RulesError::ValidationFailed {
                pack_id,
                error_count: error_issues.len(),
                summary,
                issues,
            });
        }

        let warnings = issues
            .into_iter()
            .filter(|issue| issue.severity == ValidationSeverity::Warning)
            .collect();

        let mut rules = Vec::new();
        for pack in &packs {
            rules.extend(pack.rules.iter().cloned());
        }

        Ok(Self {
            packs,
            rules,
            warnings,
        })
    }

    /// Loads and validates the embedded default community rule packs.
    pub fn with_embedded_defaults() -> Result<Self, RulesError> {
        Self::new(embedded_default_packs()?)
    }

    /// Parses and validates a single TOML rule pack string.
    pub fn from_toml_str(input: &str) -> Result<Self, RulesError> {
        let pack = RulePack::from_toml_str(input)?;
        Self::new(vec![pack])
    }

    /// Parses and validates multiple `(origin, toml_source)` pairs as one catalog.
    pub fn from_toml_strs<'a, I>(sources: I) -> Result<Self, RulesError>
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let mut packs = Vec::new();
        for (origin, content) in sources {
            packs.push(RulePack::from_toml_str_with_origin(origin, content)?);
        }
        Self::new(packs)
    }

    /// Reads, parses, and validates a single TOML rule pack file.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, RulesError> {
        let pack = RulePack::from_file(path)?;
        Self::new(vec![pack])
    }

    /// Recursively discovers all `*.toml` rule packs under `dir`, parses them in
    /// deterministic sorted order, and validates the combined rule catalog.
    pub fn from_dir(dir: impl AsRef<Path>) -> Result<Self, RulesError> {
        let dir_ref = dir.as_ref();
        let mut paths = Vec::new();
        let mut visited_dirs = HashSet::new();
        collect_toml_files(dir_ref, &mut visited_dirs, &mut paths)?;
        paths.sort();

        if paths.is_empty() {
            return Err(RulesError::EmptyDirectory {
                path: dir_ref.to_path_buf(),
            });
        }

        let mut packs = Vec::with_capacity(paths.len());
        for path in paths {
            packs.push(RulePack::from_file(path)?);
        }
        Self::new(packs)
    }

    /// Returns all validated rule packs held by this provider.
    pub fn packs(&self) -> &[RulePack] {
        &self.packs
    }

    /// Returns all validated rules across every loaded pack.
    pub fn rules(&self) -> &[RuleDefinition] {
        &self.rules
    }

    /// Looks up a rule by its unique ID.
    pub fn rule_by_id(&self, id: &str) -> Option<&RuleDefinition> {
        self.rules.iter().find(|rule| rule.id == id)
    }

    /// Returns any non-fatal linter warnings emitted when loading the packs.
    pub fn validation_warnings(&self) -> &[ValidationIssue] {
        &self.warnings
    }
}

impl RuleProvider for TomlRuleProvider {
    fn load_rules(&self) -> CoreResult<Vec<RuleDefinition>> {
        Ok(self.rules.clone())
    }
}

fn collect_toml_files(
    dir: &Path,
    visited_dirs: &mut HashSet<PathBuf>,
    out: &mut Vec<PathBuf>,
) -> Result<(), RulesError> {
    let canonical = fs::canonicalize(dir).map_err(|source| RulesError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    if !visited_dirs.insert(canonical) {
        return Ok(());
    }

    let entries = fs::read_dir(dir).map_err(|source| RulesError::Io {
        path: dir.to_path_buf(),
        source,
    })?;

    for entry_res in entries {
        let entry = entry_res.map_err(|source| RulesError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path).map_err(|source| RulesError::Io {
            path: path.clone(),
            source,
        })?;
        if metadata.file_type().is_symlink() {
            // Avoid traversing symlinks out of the rule pack directory tree.
            continue;
        }
        if metadata.is_dir() {
            collect_toml_files(&path, visited_dirs, out)?;
        } else if metadata.is_file()
            && path.extension().and_then(|ext| ext.to_str()) == Some("toml")
        {
            out.push(path);
        }
    }

    Ok(())
}

/// Reads and parses a [`PolicyOverride`] from a TOML policy file on disk.
///
/// # Errors
///
/// Returns [`RulesError::Io`] if `path` cannot be read, or [`RulesError::TomlParse`]
/// if the file contents are not valid [`PolicyOverride`] TOML.
pub fn load_policy_override_file(path: &Path) -> Result<PolicyOverride, RulesError> {
    let content = fs::read_to_string(path).map_err(|source| RulesError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    toml::from_str::<PolicyOverride>(&content).map_err(|source| RulesError::TomlParse {
        origin: path.display().to_string(),
        source,
    })
}

/// Returns platform-appropriate system policy override file paths for `profile`.
///
/// - Termux / Android (`attributes["termux_prefix"]`): `${PREFIX}/etc/sweeprs/policy.toml`
/// - Windows native: `%ProgramData%\sweeprs\policy.toml`
/// - Other Unix-like targets: `/etc/sweeprs/policy.toml`
pub fn default_system_policy_paths(profile: &TargetProfile) -> Vec<PathBuf> {
    if let Some(prefix) = profile
        .attributes
        .get("termux_prefix")
        .map(String::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return vec![PathBuf::from(prefix)
            .join("etc")
            .join("sweeprs")
            .join("policy.toml")];
    }

    if profile.target_id.eq_ignore_ascii_case("android") {
        return Vec::new();
    }

    if is_windows_profile(profile) {
        let program_data = profile
            .attributes
            .get("program_data")
            .or_else(|| profile.attributes.get("ProgramData"))
            .map(String::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("ProgramData")
                    .ok()
                    .or_else(|| std::env::var("PROGRAMDATA").ok())
                    .map(|value| value.trim().to_string())
                    .filter(|value| !value.is_empty())
            })
            .unwrap_or_else(|| r"C:\ProgramData".to_string());
        let base = program_data.trim_end_matches(['\\', '/']);
        return vec![PathBuf::from(format!(r"{base}\sweeprs\policy.toml"))];
    }

    vec![PathBuf::from("/etc/sweeprs/policy.toml")]
}

fn is_windows_profile(profile: &TargetProfile) -> bool {
    if profile.target_id.eq_ignore_ascii_case("windows_native")
        || profile.abi.eq_ignore_ascii_case("msvc")
    {
        return true;
    }

    let home = profile.home_dir.to_string_lossy();
    let bytes = home.as_bytes();
    (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || home.starts_with(r"\\")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, Ordering};

    use sweeprs_core::{BoundaryPosture, PrivilegeLevel, RiskTier, SafetyPolicy};

    use super::*;

    static POLICY_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn sample_profile(target_id: &str, abi: &str, home: &str) -> TargetProfile {
        TargetProfile {
            target_id: target_id.to_string(),
            family_tags: Vec::new(),
            abi: abi.to_string(),
            init_system: None,
            is_immutable: false,
            privilege: PrivilegeLevel::User,
            boundary: BoundaryPosture::DirectHost,
            arch: "x86_64".to_string(),
            home_dir: PathBuf::from(home),
            temp_dir: PathBuf::from("/tmp"),
            cache_dir: PathBuf::from(format!("{home}/.cache")),
            confined_roots: Vec::new(),
            denied_prefixes: Vec::new(),
            attributes: BTreeMap::new(),
        }
    }

    fn write_temp_policy(contents: &str) -> PathBuf {
        let id = POLICY_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "sweeprs-rules-policy-test-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("temp dir should be created");
        let path = dir.join("policy.toml");
        fs::write(&path, contents).expect("policy file should be written");
        path
    }

    #[test]
    fn loads_valid_policy_override_toml_file_and_applies_to_safety_policy() {
        let toml = r#"
schema_version = 1
max_risk_tier = "moderate"
max_bytes_per_run = 1048576
min_free_headroom_bytes = 33554432
allow_permanent_delete = false
allow_host_bridge = true
allow_privileged_override = false
enforce_confined_roots = true
enforce_immutable_protection = true
extra_protected_prefixes = ["/opt/vault", "/srv/secrets"]
quarantine_dir = "/var/lib/sweeprs/quarantine"
quarantine_max_total_bytes = 2147483648
"#;
        let path = write_temp_policy(toml);
        let parsed = load_policy_override_file(&path).expect("valid policy TOML should load");
        assert_eq!(parsed.schema_version, 1);
        assert_eq!(parsed.max_risk_tier, Some(RiskTier::Moderate));
        assert_eq!(parsed.max_bytes_per_run, Some(1_048_576));
        assert_eq!(parsed.min_free_headroom_bytes, Some(33_554_432));
        assert_eq!(parsed.allow_permanent_delete, Some(false));
        assert_eq!(parsed.allow_host_bridge, Some(true));
        assert_eq!(parsed.allow_privileged_override, Some(false));
        assert_eq!(parsed.enforce_confined_roots, Some(true));
        assert_eq!(parsed.enforce_immutable_protection, Some(true));
        assert_eq!(
            parsed.extra_protected_prefixes,
            vec![PathBuf::from("/opt/vault"), PathBuf::from("/srv/secrets")]
        );
        assert_eq!(
            parsed.quarantine_dir,
            Some(PathBuf::from("/var/lib/sweeprs/quarantine"))
        );
        assert_eq!(parsed.quarantine_max_total_bytes, Some(2_147_483_648));

        let profile = sample_profile("linux", "gnu", "/home/dev");
        let effective = SafetyPolicy::default_for(&profile).with_override(&parsed);
        assert_eq!(effective.max_risk_tier, RiskTier::Moderate);
        assert_eq!(effective.max_bytes_per_run, 1_048_576);
        assert!(!effective.allow_permanent_delete);
        assert!(effective.is_protected_path(Path::new("/opt/vault/key.pem"), &profile));

        let _ = fs::remove_dir_all(path.parent().expect("policy file has parent"));
    }

    #[test]
    fn loads_partial_policy_override_toml_with_defaults() {
        let path = write_temp_policy(
            r#"
max_risk_tier = "safe"
"#,
        );
        let parsed = load_policy_override_file(&path).expect("partial policy TOML should parse");
        assert_eq!(parsed.schema_version, 1);
        assert_eq!(parsed.max_risk_tier, Some(RiskTier::Safe));
        assert_eq!(parsed.max_bytes_per_run, None);
        assert!(parsed.extra_protected_prefixes.is_empty());

        let _ = fs::remove_dir_all(path.parent().expect("policy file has parent"));
    }

    #[test]
    fn load_policy_override_file_reports_io_and_toml_errors() {
        let missing = std::env::temp_dir().join("sweeprs-nonexistent-policy-12345.toml");
        let io_err = load_policy_override_file(&missing)
            .expect_err("missing file must return RulesError::Io");
        assert!(matches!(io_err, RulesError::Io { .. }));

        let bad_path = write_temp_policy("max_risk_tier = [invalid_toml");
        let parse_err = load_policy_override_file(&bad_path)
            .expect_err("malformed TOML must return RulesError::TomlParse");
        assert!(matches!(parse_err, RulesError::TomlParse { .. }));

        let _ = fs::remove_dir_all(bad_path.parent().expect("policy file has parent"));
    }

    #[test]
    fn default_system_policy_paths_handles_unix_windows_and_termux() {
        let linux_profile = sample_profile("linux", "gnu", "/home/dev");
        assert_eq!(
            default_system_policy_paths(&linux_profile),
            vec![PathBuf::from("/etc/sweeprs/policy.toml")]
        );

        let mac_profile = sample_profile("mac_os", "system", "/Users/dev");
        assert_eq!(
            default_system_policy_paths(&mac_profile),
            vec![PathBuf::from("/etc/sweeprs/policy.toml")]
        );

        let wsl_profile = sample_profile("windows_wsl", "gnu", "/home/dev");
        assert_eq!(
            default_system_policy_paths(&wsl_profile),
            vec![PathBuf::from("/etc/sweeprs/policy.toml")]
        );

        let mut win_profile = sample_profile("windows_native", "msvc", r"C:\Users\dev");
        win_profile
            .attributes
            .insert("program_data".to_string(), r"D:\ProgramData".to_string());
        assert_eq!(
            default_system_policy_paths(&win_profile),
            vec![PathBuf::from(r"D:\ProgramData\sweeprs\policy.toml")]
        );

        let mut termux_profile =
            sample_profile("android", "bionic", "/data/data/com.termux/files/home");
        termux_profile.attributes.insert(
            "termux_prefix".to_string(),
            "/data/data/com.termux/files/usr".to_string(),
        );
        assert_eq!(
            default_system_policy_paths(&termux_profile),
            vec![PathBuf::from(
                "/data/data/com.termux/files/usr/etc/sweeprs/policy.toml"
            )]
        );

        let android_without_prefix = sample_profile("android", "bionic", "/data/user/0/app");
        assert!(default_system_policy_paths(&android_without_prefix).is_empty());
    }
}
