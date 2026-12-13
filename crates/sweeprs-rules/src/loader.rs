use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sweeprs_core::{Result as CoreResult, RuleDefinition, RuleProvider};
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
