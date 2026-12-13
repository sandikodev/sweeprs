use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use sweeprs_core::{PrivilegeLevel, RiskTier, RuleDefinition, TargetKind};

use crate::loader::RulePack;

/// Severity level for static rule safety linting findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationSeverity {
    Error,
    Warning,
}

/// A single validation issue discovered while linting a [`RulePack`] or [`RuleDefinition`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationIssue {
    pub severity: ValidationSeverity,
    pub pack_id: String,
    pub rule_id: Option<String>,
    pub field: String,
    pub message: String,
}

impl ValidationIssue {
    fn error(
        pack_id: impl Into<String>,
        rule_id: Option<&str>,
        field: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            severity: ValidationSeverity::Error,
            pack_id: pack_id.into(),
            rule_id: rule_id.map(str::to_string),
            field: field.into(),
            message: message.into(),
        }
    }

    fn warning(
        pack_id: impl Into<String>,
        rule_id: Option<&str>,
        field: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            severity: ValidationSeverity::Warning,
            pack_id: pack_id.into(),
            rule_id: rule_id.map(str::to_string),
            field: field.into(),
            message: message.into(),
        }
    }
}

/// Static safety linter for declarative TOML rule packs.
pub struct RuleValidator;

impl RuleValidator {
    /// Validates a single [`RulePack`] and all of its contained [`RuleDefinition`] entries.
    pub fn validate_pack(pack: &RulePack) -> Vec<ValidationIssue> {
        Self::validate_packs(std::slice::from_ref(pack))
    }

    /// Validates a slice of [`RulePack`] values, including cross-pack duplicate ID detection.
    pub fn validate_packs(packs: &[RulePack]) -> Vec<ValidationIssue> {
        let mut issues = Vec::new();
        let mut seen_pack_ids = HashSet::new();
        let mut seen_rule_ids = HashSet::new();

        for pack in packs {
            let pack_id = pack.pack.id.trim();
            if pack_id.is_empty() {
                issues.push(ValidationIssue::error(
                    "<unknown>",
                    None,
                    "pack.id",
                    "pack.id must not be empty",
                ));
            } else {
                if !is_valid_identifier(pack_id, 2, 64) {
                    issues.push(ValidationIssue::error(
                        pack_id,
                        None,
                        "pack.id",
                        "pack.id must match ^[a-z0-9]+([._-][a-z0-9]+)*$ (length 2..=64)",
                    ));
                }
                if !seen_pack_ids.insert(pack_id.to_string()) {
                    issues.push(ValidationIssue::error(
                        pack_id,
                        None,
                        "pack.id",
                        format!("duplicate pack id '{pack_id}'"),
                    ));
                }
            }

            let title = pack.pack.title.trim();
            if title.len() < 3 || title.len() > 120 {
                issues.push(ValidationIssue::error(
                    pack_id,
                    None,
                    "pack.title",
                    "pack.title must be 3..=120 characters",
                ));
            }

            let description = pack.pack.description.trim();
            if description.len() < 10 || description.len() > 1000 {
                issues.push(ValidationIssue::error(
                    pack_id,
                    None,
                    "pack.description",
                    "pack.description must be 10..=1000 characters",
                ));
            }

            if !is_basic_semver(pack.pack.version.trim()) {
                issues.push(ValidationIssue::error(
                    pack_id,
                    None,
                    "pack.version",
                    "pack.version must be a valid semantic version (e.g. '0.1.0')",
                ));
            }

            if pack.pack.schema_version < 1 {
                issues.push(ValidationIssue::error(
                    pack_id,
                    None,
                    "pack.schema_version",
                    "pack.schema_version must be >= 1",
                ));
            }

            if pack.rules.is_empty() {
                issues.push(ValidationIssue::error(
                    pack_id,
                    None,
                    "rules",
                    "rule pack must declare at least one [[rules]] entry",
                ));
            }

            for rule in &pack.rules {
                let rule_id = rule.id.trim();
                if !rule_id.is_empty() && !seen_rule_ids.insert(rule_id.to_string()) {
                    issues.push(ValidationIssue::error(
                        pack_id,
                        Some(rule_id),
                        "id",
                        format!("duplicate rule id '{rule_id}'"),
                    ));
                }
                issues.extend(Self::validate_rule(pack_id, rule));
            }
        }

        issues
    }

    /// Validates a single [`RuleDefinition`] against schema and safety invariants.
    pub fn validate_rule(pack_id: &str, rule: &RuleDefinition) -> Vec<ValidationIssue> {
        let mut issues = Vec::new();
        let rule_id = rule.id.trim();
        let rule_id_opt = if rule_id.is_empty() {
            None
        } else {
            Some(rule_id)
        };

        // Identity and governance metadata
        if rule_id.is_empty() {
            issues.push(ValidationIssue::error(
                pack_id,
                None,
                "id",
                "rule id must not be empty",
            ));
        } else if !is_valid_identifier(rule_id, 3, 96) {
            issues.push(ValidationIssue::error(
                pack_id,
                rule_id_opt,
                "id",
                "rule id must match ^[a-z0-9]+([._-][a-z0-9]+)*$ (length 3..=96)",
            ));
        }

        let title = rule.title.trim();
        if title.len() < 3 || title.len() > 120 {
            issues.push(ValidationIssue::error(
                pack_id,
                rule_id_opt,
                "title",
                "title must be 3..=120 characters",
            ));
        }

        let description = rule.description.trim();
        if description.len() < 10 || description.len() > 2000 {
            issues.push(ValidationIssue::error(
                pack_id,
                rule_id_opt,
                "description",
                "description must be 10..=2000 characters",
            ));
        }

        if rule.maintainers.is_empty() {
            issues.push(ValidationIssue::error(
                pack_id,
                rule_id_opt,
                "maintainers",
                "maintainers must contain at least one entry",
            ));
        } else {
            let mut seen_maintainers = HashSet::new();
            for maintainer in &rule.maintainers {
                let trimmed = maintainer.trim();
                if trimmed.len() < 2 {
                    issues.push(ValidationIssue::error(
                        pack_id,
                        rule_id_opt,
                        "maintainers",
                        "each maintainer entry must be at least 2 non-whitespace characters",
                    ));
                }
                if !seen_maintainers.insert(trimmed.to_string()) {
                    issues.push(ValidationIssue::error(
                        pack_id,
                        rule_id_opt,
                        "maintainers",
                        format!("duplicate maintainer '{trimmed}'"),
                    ));
                }
            }
        }

        let notes = rule.verification_notes.trim();
        if notes.len() < 10 || notes.len() > 2000 {
            issues.push(ValidationIssue::error(
                pack_id,
                rule_id_opt,
                "verification_notes",
                "verification_notes must be 10..=2000 characters documenting test environment and outcome",
            ));
        }

        // Target ID, family tag, and ABI allowlist consistency
        validate_tag_list(
            pack_id,
            rule_id_opt,
            "target_ids",
            &rule.target_ids,
            true,
            &mut issues,
        );
        validate_tag_list(
            pack_id,
            rule_id_opt,
            "abi_allowlist",
            &rule.abi_allowlist,
            false,
            &mut issues,
        );
        validate_tag_list(
            pack_id,
            rule_id_opt,
            "family_tags",
            &rule.family_tags,
            false,
            &mut issues,
        );

        // Risk / advisory / reversibility invariants
        if rule.risk_tier == RiskTier::Safe && !rule.reversible {
            issues.push(ValidationIssue::error(
                pack_id,
                rule_id_opt,
                "reversible",
                "rules with risk_tier = 'safe' must have reversible = true",
            ));
        }

        if rule.target_kind == TargetKind::MaintenanceAdvisory && !rule.advisory_only {
            issues.push(ValidationIssue::error(
                pack_id,
                rule_id_opt,
                "advisory_only",
                "maintenance_advisory rules must set advisory_only = true",
            ));
        }

        if !rule.advisory_only && rule.exclude_globs.is_empty() {
            issues.push(ValidationIssue::error(
                pack_id,
                rule_id_opt,
                "exclude_globs",
                "non-advisory rules must declare non-empty exclude_globs to protect active locks, sockets, or state",
            ));
        }

        if !rule.advisory_only
            && matches!(rule.target_kind, TargetKind::Temp | TargetKind::Log)
            && rule.min_age_hours.is_none()
        {
            issues.push(ValidationIssue::warning(
                pack_id,
                rule_id_opt,
                "min_age_hours",
                "temp and log rules should specify min_age_hours to avoid touching active runtime files",
            ));
        }

        // Validate exclude_globs entries
        if has_duplicates_str(&rule.exclude_globs) {
            issues.push(ValidationIssue::error(
                pack_id,
                rule_id_opt,
                "exclude_globs",
                "exclude_globs must not contain duplicate patterns",
            ));
        }
        for glob in &rule.exclude_globs {
            if glob.trim().is_empty() {
                issues.push(ValidationIssue::error(
                    pack_id,
                    rule_id_opt,
                    "exclude_globs",
                    "exclude_globs entries must not be empty",
                ));
            } else if contains_shell_injection(glob) {
                issues.push(ValidationIssue::error(
                    pack_id,
                    rule_id_opt,
                    "exclude_globs",
                    format!("exclude_globs pattern '{glob}' contains prohibited shell syntax"),
                ));
            }
        }

        // Validate target paths
        if rule.paths.is_empty() {
            issues.push(ValidationIssue::error(
                pack_id,
                rule_id_opt,
                "paths",
                "paths must contain at least one scoped target path",
            ));
        } else {
            if has_duplicates_str(&rule.paths) {
                issues.push(ValidationIssue::error(
                    pack_id,
                    rule_id_opt,
                    "paths",
                    "paths must not contain duplicate entries",
                ));
            }

            for raw_path in &rule.paths {
                validate_single_path(pack_id, rule_id_opt, rule, raw_path, &mut issues);
            }
        }

        // Android / Bionic root guard
        if has_tag(&rule.target_ids, "android")
            && has_tag(&rule.abi_allowlist, "bionic")
            && rule.requires_privilege == PrivilegeLevel::Root
            && (rule.sandbox_compatible || rule.risk_tier != RiskTier::Destructive)
        {
            issues.push(ValidationIssue::error(
                pack_id,
                rule_id_opt,
                "requires_privilege",
                "Android root rules must set sandbox_compatible = false and risk_tier = 'destructive'",
            ));
        }

        issues
    }

    /// Returns `true` if any issue in `issues` has [`ValidationSeverity::Error`].
    pub fn has_errors(issues: &[ValidationIssue]) -> bool {
        issues
            .iter()
            .any(|issue| issue.severity == ValidationSeverity::Error)
    }
}

fn validate_single_path(
    pack_id: &str,
    rule_id: Option<&str>,
    rule: &RuleDefinition,
    raw_path: &str,
    issues: &mut Vec<ValidationIssue>,
) {
    let trimmed = raw_path.trim();
    if trimmed.len() < 2 {
        issues.push(ValidationIssue::error(
            pack_id,
            rule_id,
            "paths",
            format!("path '{raw_path}' is too short; must be an anchored target path"),
        ));
        return;
    }

    if contains_shell_injection(trimmed) {
        issues.push(ValidationIssue::error(
            pack_id,
            rule_id,
            "paths",
            format!("path '{raw_path}' contains prohibited shell command syntax"),
        ));
        return;
    }

    let normalized = normalize_path_for_lint(trimmed);

    // Forbid parent traversal segments anywhere in path templates.
    if normalized.split('/').any(|seg| seg == "..") {
        issues.push(ValidationIssue::error(
            pack_id,
            rule_id,
            "paths",
            format!("path '{raw_path}' must not contain '..' parent traversal segments"),
        ));
        return;
    }

    // Check explicit prohibited root/system/unanchored patterns.
    if is_forbidden_root_or_system_path(&normalized) {
        issues.push(ValidationIssue::error(
            pack_id,
            rule_id,
            "paths",
            format!("path '{raw_path}' targets a prohibited root, system, or unanchored directory"),
        ));
        return;
    }

    // Bare temp roots (/tmp, /var/tmp, %TEMP%, ${TEMP}) require both min_age_hours and exclude_globs.
    let bare_temp = is_bare_temp_root(&normalized);
    if bare_temp && (rule.min_age_hours.is_none() || rule.exclude_globs.is_empty()) {
        issues.push(ValidationIssue::error(
            pack_id,
            rule_id,
            "paths",
            format!(
                "bare temp root '{raw_path}' requires both min_age_hours and non-empty exclude_globs"
            ),
        ));
        return;
    }

    if !bare_temp {
        // Must be anchored to an allowed variable token or an absolute root and must not use
        // an unanchored or anchor-level wildcard glob.
        let Some(remainder) = anchored_remainder(&normalized) else {
            issues.push(ValidationIssue::error(
                pack_id,
                rule_id,
                "paths",
                format!(
                    "path '{raw_path}' must be anchored to an absolute root or supported variable token"
                ),
            ));
            return;
        };

        if has_dangerous_unanchored_glob(&normalized, remainder) {
            issues.push(ValidationIssue::error(
                pack_id,
                rule_id,
                "paths",
                format!(
                    "path '{raw_path}' uses a dangerous unanchored or broad top-level glob pattern"
                ),
            ));
            return;
        }
    }

    // WSL isolation: never allow /mnt/<drive> paths on windows_wsl rules.
    if has_tag(&rule.target_ids, "windows_wsl") && normalized.starts_with("/mnt/") {
        issues.push(ValidationIssue::error(
            pack_id,
            rule_id,
            "paths",
            format!(
                "WSL rule path '{raw_path}' crosses the host DrvFS boundary (/mnt/*); forbidden under isolated_guest boundary"
            ),
        ));
    }

    // macOS TCC protection.
    if has_tag(&rule.target_ids, "mac_os") && is_macos_tcc_path(&normalized) {
        issues.push(ValidationIssue::error(
            pack_id,
            rule_id,
            "paths",
            format!("macOS rule path '{raw_path}' touches a TCC-protected directory"),
        ));
    }

    // Android Termux sandbox anchoring when sandbox_compatible = true on Android-scoped rules.
    if is_only_tag(&rule.target_ids, "android") && rule.sandbox_compatible {
        let in_termux_scope = normalized.starts_with("${termux_prefix}/")
            || normalized.starts_with("$prefix/")
            || normalized.starts_with("${home}/")
            || normalized.starts_with("$home/")
            || normalized.starts_with("${xdg_cache_home}/")
            || normalized.starts_with("$xdg_cache_home/");
        if !in_termux_scope {
            issues.push(ValidationIssue::error(
                pack_id,
                rule_id,
                "paths",
                format!(
                    "sandbox-compatible Android rule path '{raw_path}' must stay inside ${{TERMUX_PREFIX}}, ${{HOME}}, or ${{XDG_CACHE_HOME}}"
                ),
            ));
        }
    }
}

fn normalize_path_for_lint(raw: &str) -> String {
    let mut s = raw.replace('\\', "/").to_ascii_lowercase();
    while s.len() > 1 && s.ends_with('/') {
        s.pop();
    }
    s
}

fn is_forbidden_root_or_system_path(norm: &str) -> bool {
    const EXACT_FORBIDDEN: &[&str] = &[
        "/",
        "/*",
        "/**",
        "~",
        "~/*",
        "~/**",
        "$home",
        "$home/*",
        "$home/**",
        "${home}",
        "${home}/*",
        "${home}/**",
        "$xdg_cache_home",
        "$xdg_cache_home/*",
        "${xdg_cache_home}",
        "${xdg_cache_home}/*",
        "$xdg_state_home",
        "$xdg_state_home/*",
        "${xdg_state_home}",
        "${xdg_state_home}/*",
        "$xdg_config_home",
        "$xdg_config_home/*",
        "${xdg_config_home}",
        "${xdg_config_home}/*",
        "$prefix",
        "$prefix/*",
        "${termux_prefix}",
        "${termux_prefix}/*",
        "/bin",
        "/boot",
        "/dev",
        "/etc",
        "/etc/*",
        "/etc/**",
        "/home",
        "/home/*",
        "/lib",
        "/lib64",
        "/opt",
        "/proc",
        "/root",
        "/run",
        "/sbin",
        "/sys",
        "/system",
        "/system/*",
        "/usr",
        "/usr/*",
        "/usr/**",
        "/var",
        "/var/*",
        "/var/**",
        "/var/cache",
        "/var/cache/*",
        "/var/log",
        "/var/log/*",
        "/tmp/*",
        "/tmp/**",
        "/ostree",
        "/nix/store",
        "/data",
        "/data/*",
        "/data/data",
        "/data/data/*",
        "/vendor",
        "/vendor/*",
        "/sdcard",
        "/sdcard/*",
        "c:",
        "c:/*",
        "c:/windows",
        "c:/windows/*",
        "c:/windows/**",
        "c:/windows/system32",
        "c:/program files",
        "c:/program files (x86)",
        "%systemroot%",
        "%systemroot%/*",
        "%windir%",
        "%windir%/*",
        "%userprofile%",
        "%userprofile%/*",
        "%localappdata%",
        "%localappdata%/*",
        "%appdata%",
        "%appdata%/*",
    ];

    if EXACT_FORBIDDEN.contains(&norm) {
        return true;
    }

    const PROTECTED_PREFIXES: &[&str] = &[
        "/bin/",
        "/boot/",
        "/dev/",
        "/etc/",
        "/lib/",
        "/lib64/",
        "/proc/",
        "/sbin/",
        "/sys/",
        "/system/",
        "/usr/",
        "/ostree/",
        "/nix/store/",
        "/run/openrc",
        "/data/",
        "/sdcard/",
        "/vendor/",
        "c:/windows/",
        "$prefix/bin",
        "$prefix/lib",
        "$prefix/etc",
        "${termux_prefix}/bin",
        "${termux_prefix}/lib",
        "${termux_prefix}/etc",
    ];

    PROTECTED_PREFIXES
        .iter()
        .any(|prefix| norm == *prefix || norm.starts_with(prefix))
}

fn is_bare_temp_root(norm: &str) -> bool {
    matches!(
        norm,
        "/tmp" | "/var/tmp" | "%temp%" | "%tmp%" | "${temp}" | "$temp"
    )
}

fn anchored_remainder(norm: &str) -> Option<&str> {
    const PREFIXES: &[&str] = &[
        "${home}/",
        "$home/",
        "${xdg_cache_home}/",
        "$xdg_cache_home/",
        "${xdg_state_home}/",
        "$xdg_state_home/",
        "${xdg_config_home}/",
        "$xdg_config_home/",
        "${termux_prefix}/",
        "$prefix/",
        "%localappdata%/",
        "${localappdata}/",
        "%appdata%/",
        "${appdata}/",
        "%systemroot%/",
        "%temp%/",
        "%tmp%/",
        "${temp}/",
    ];

    for prefix in PREFIXES {
        if let Some(rest) = norm.strip_prefix(prefix) {
            return Some(rest);
        }
    }

    let bytes = norm.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/' {
        return Some(&norm[3..]);
    }

    norm.strip_prefix('/')
}

fn contains_glob_metachar(segment: &str) -> bool {
    segment.contains('*') || segment.contains('?') || segment.contains('[')
}

fn has_dangerous_unanchored_glob(norm: &str, remainder: &str) -> bool {
    let first_seg = remainder.split('/').next().unwrap_or("");
    if first_seg.is_empty() || contains_glob_metachar(first_seg) {
        return true;
    }

    const BROAD_ROOTS: &[&str] = &["/tmp/", "/var/tmp/", "/var/log/", "/var/cache/", "/home/"];

    for root in BROAD_ROOTS {
        if let Some(rest) = norm.strip_prefix(root) {
            let next_seg = rest.split('/').next().unwrap_or("");
            if next_seg.starts_with('*') || (*root == "/home/" && contains_glob_metachar(next_seg))
            {
                return true;
            }
        }
    }

    false
}

fn is_macos_tcc_path(norm: &str) -> bool {
    const TCC_SEGMENTS: &[&str] = &[
        "/library/mail",
        "/library/photos",
        "/pictures/photos library.photoslibrary",
        "/library/messages",
        "/library/safari",
        "/library/containers/com.apple.safari",
        "/library/calendars",
        "/library/contacts",
        "/library/reminders",
        "/library/notes",
        "/desktop",
        "/documents",
        "/downloads",
    ];

    TCC_SEGMENTS.iter().any(|seg| norm.contains(seg))
}

fn contains_shell_injection(s: &str) -> bool {
    s.contains("$(")
        || s.contains('`')
        || s.contains("&&")
        || s.contains("||")
        || s.contains("; ")
        || s.contains("| ")
}

fn is_valid_identifier(s: &str, min_len: usize, max_len: usize) -> bool {
    if s.len() < min_len || s.len() > max_len {
        return false;
    }
    let bytes = s.as_bytes();
    let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !is_alnum(bytes[0]) || !is_alnum(bytes[bytes.len() - 1]) {
        return false;
    }
    let mut prev_sep = false;
    for &b in bytes {
        if is_alnum(b) {
            prev_sep = false;
        } else if matches!(b, b'.' | b'_' | b'-') {
            if prev_sep {
                return false;
            }
            prev_sep = true;
        } else {
            return false;
        }
    }
    true
}

fn is_basic_semver(version: &str) -> bool {
    let core = version.split(['-', '+']).next().unwrap_or("");
    let mut parts = core.split('.');
    let Some(major) = parts.next() else {
        return false;
    };
    let Some(minor) = parts.next() else {
        return false;
    };
    let Some(patch) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    [major, minor, patch]
        .iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn validate_tag_list(
    pack_id: &str,
    rule_id: Option<&str>,
    field: &str,
    values: &[String],
    required: bool,
    issues: &mut Vec<ValidationIssue>,
) {
    if values.is_empty() {
        if required {
            issues.push(ValidationIssue::error(
                pack_id,
                rule_id,
                field,
                format!("{field} must not be empty"),
            ));
        }
        return;
    }

    let mut seen = HashSet::with_capacity(values.len());
    for value in values {
        if !is_valid_identifier(value, 1, 64) {
            issues.push(ValidationIssue::error(
                pack_id,
                rule_id,
                field,
                format!(
                    "{field} entry '{value}' must match ^[a-z0-9]+([._-][a-z0-9]+)*$ (length 1..=64)"
                ),
            ));
        } else if !seen.insert(value.as_str()) {
            issues.push(ValidationIssue::error(
                pack_id,
                rule_id,
                field,
                format!("{field} must not contain duplicates ('{value}')"),
            ));
        }
    }
}

fn has_tag(tags: &[String], needle: &str) -> bool {
    tags.iter().any(|tag| tag.eq_ignore_ascii_case(needle))
}

fn is_only_tag(tags: &[String], needle: &str) -> bool {
    tags.len() == 1 && tags[0].eq_ignore_ascii_case(needle)
}

fn has_duplicates_str(items: &[String]) -> bool {
    let mut seen = HashSet::with_capacity(items.len());
    items.iter().any(|item| !seen.insert(item.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::{embedded_default_packs, TomlRuleProvider};
    use sweeprs_core::RuleProvider;

    fn sample_valid_rule() -> RuleDefinition {
        RuleDefinition {
            id: "test.sample.cache".to_string(),
            title: "Sample Cache Rule".to_string(),
            description: "Validates a cleanly scoped user cache rule for unit tests.".to_string(),
            target_ids: vec!["linux".to_string()],
            family_tags: vec!["debian".to_string()],
            abi_allowlist: vec!["gnu".to_string()],
            requires_privilege: PrivilegeLevel::User,
            sandbox_compatible: true,
            risk_tier: RiskTier::Safe,
            target_kind: TargetKind::Cache,
            paths: vec!["${HOME}/.cache/sample-tool".to_string()],
            exclude_globs: vec!["*.lock".to_string()],
            min_age_hours: Some(168),
            reversible: true,
            advisory_only: false,
            maintainers: vec!["sweeprs-maintainers".to_string()],
            verification_notes: "Synthetic unit test rule for static safety validation."
                .to_string(),
        }
    }

    #[test]
    fn embedded_packs_parse_and_validate_cleanly() {
        let packs = embedded_default_packs().expect("embedded packs should parse");
        assert_eq!(packs.len(), 13);
        let issues = RuleValidator::validate_packs(&packs);
        assert!(
            !RuleValidator::has_errors(&issues),
            "unexpected validation errors: {issues:?}"
        );

        let provider = TomlRuleProvider::with_embedded_defaults()
            .expect("embedded packs should build provider");
        let loaded = provider
            .load_rules()
            .expect("RuleProvider::load_rules should succeed");
        assert!(!loaded.is_empty());
        assert!(provider.rule_by_id("common.cargo.registry-cache").is_some());

        assert!(provider.rule_by_id("common.editor.vscode-cache").is_some());
        assert!(provider.rule_by_id("common.editor.cursor-cache").is_some());
        assert!(provider.rule_by_id("common.editor.neovim-logs").is_some());
        assert!(provider.rule_by_id("common.editor.zed-cache").is_some());
        assert!(provider
            .rule_by_id("common.editor.jetbrains-cache")
            .is_some());
        assert!(provider.rule_by_id("common.editor.sublime-cache").is_some());

        assert!(provider.rule_by_id("linux.flatpak.app-caches").is_some());
        assert!(provider.rule_by_id("linux.snap.user-cache").is_some());
        let flatpak_adv = provider
            .rule_by_id("linux.flatpak.unused-runtimes-advisory")
            .expect("linux.flatpak.unused-runtimes-advisory should exist");
        assert!(flatpak_adv.advisory_only);

        let chrome_rule = provider
            .rule_by_id("common.browser.chrome-cache")
            .expect("common.browser.chrome-cache should exist");
        assert_eq!(chrome_rule.target_kind, TargetKind::BrowserCache);
        assert_eq!(chrome_rule.risk_tier, RiskTier::Moderate);
        assert_eq!(chrome_rule.min_age_hours, Some(48));
        assert!(chrome_rule.reversible);
        assert!(!chrome_rule.advisory_only);
        assert!(provider
            .rule_by_id("common.browser.chromium-cache")
            .is_some());
        assert!(provider
            .rule_by_id("common.browser.firefox-cache")
            .is_some());
        assert!(provider.rule_by_id("common.browser.edge-cache").is_some());
        assert!(provider.rule_by_id("common.browser.brave-cache").is_some());

        assert!(provider.rule_by_id("linux.server.var-tmp").is_some());
        assert!(provider.rule_by_id("linux.server.var-log-old").is_some());
        let journal_rule = provider
            .rule_by_id("linux.server.systemd-journal-advisory")
            .expect("linux.server.systemd-journal-advisory should exist");
        assert!(journal_rule.advisory_only);
        let docker_rule = provider
            .rule_by_id("linux.server.docker-overlay-advisory")
            .expect("linux.server.docker-overlay-advisory should exist");
        assert_eq!(docker_rule.target_kind, TargetKind::ContainerArtifact);
        assert!(docker_rule.advisory_only);
        let podman_rule = provider
            .rule_by_id("linux.server.podman-storage-advisory")
            .expect("linux.server.podman-storage-advisory should exist");
        assert_eq!(podman_rule.target_kind, TargetKind::ContainerArtifact);
        assert!(podman_rule.advisory_only);

        let vhd_rule = provider
            .rule_by_id("windows.wsl.vhd-compact")
            .expect("windows.wsl.vhd-compact should exist");
        assert_eq!(vhd_rule.target_kind, TargetKind::MaintenanceAdvisory);
        assert!(vhd_rule.advisory_only);
    }

    #[test]
    fn rejects_empty_metadata_fields() {
        let mut rule = sample_valid_rule();
        rule.id = String::new();
        rule.target_ids.clear();
        rule.maintainers.clear();
        rule.verification_notes = "short".to_string();

        let issues = RuleValidator::validate_rule("test-pack", &rule);
        assert!(RuleValidator::has_errors(&issues));
        assert!(issues.iter().any(|i| i.field == "id"));
        assert!(issues.iter().any(|i| i.field == "target_ids"));
        assert!(issues.iter().any(|i| i.field == "maintainers"));
        assert!(issues.iter().any(|i| i.field == "verification_notes"));
    }

    #[test]
    fn forbids_dangerous_root_and_system_paths() {
        let dangerous = [
            "/",
            "/*",
            "/**",
            "/**/*",
            "/*.tmp",
            "*",
            "**",
            "**/*.tmp",
            "*.log",
            "relative/cache",
            "/etc",
            "/etc/*",
            "/usr",
            "/usr/local/bin",
            "/var/log/*",
            "/var/log/**",
            "/tmp/*",
            "/tmp/**",
            "/tmp/**/*",
            "C:\\",
            "C:\\*",
            "C:\\**",
            "C:\\Windows",
            "C:\\Windows\\System32",
            "/system",
            "/system/app",
            "${HOME}",
            "${HOME}/*",
            "${HOME}/**",
            "${HOME}/**/*.log",
            "%TEMP%/*",
            "%TEMP%/**",
            "~/*",
            "/ostree/deploy",
            "/nix/store/pkg",
            "${HOME}/../etc",
        ];

        for bad_path in dangerous {
            let mut rule = sample_valid_rule();
            rule.paths = vec![bad_path.to_string()];
            let issues = RuleValidator::validate_rule("test-pack", &rule);
            assert!(
                RuleValidator::has_errors(&issues),
                "expected error for dangerous path '{bad_path}'"
            );
        }
    }

    #[test]
    fn requires_exclude_globs_for_non_advisory_rules() {
        let mut rule = sample_valid_rule();
        rule.exclude_globs.clear();
        let issues = RuleValidator::validate_rule("test-pack", &rule);
        assert!(RuleValidator::has_errors(&issues));
        assert!(issues.iter().any(|i| i.field == "exclude_globs"));

        rule.advisory_only = true;
        let issues_advisory = RuleValidator::validate_rule("test-pack", &rule);
        assert!(!RuleValidator::has_errors(&issues_advisory));
    }

    #[test]
    fn enforces_wsl_and_macos_tcc_and_maintenance_advisory_boundaries() {
        let mut wsl_rule = sample_valid_rule();
        wsl_rule.target_ids = vec!["windows_wsl".to_string()];
        wsl_rule.paths = vec!["/mnt/c/Users/dev/AppData/Local/Temp".to_string()];
        assert!(RuleValidator::has_errors(&RuleValidator::validate_rule(
            "test-pack",
            &wsl_rule
        )));

        let mut tcc_rule = sample_valid_rule();
        tcc_rule.target_ids = vec!["mac_os".to_string()];
        tcc_rule.abi_allowlist = vec!["system".to_string()];
        tcc_rule.paths = vec!["${HOME}/Library/Mail/V10".to_string()];
        assert!(RuleValidator::has_errors(&RuleValidator::validate_rule(
            "test-pack",
            &tcc_rule
        )));

        let mut advisory_rule = sample_valid_rule();
        advisory_rule.target_ids = vec!["windows_native".to_string()];
        advisory_rule.target_kind = TargetKind::MaintenanceAdvisory;
        advisory_rule.advisory_only = false;
        advisory_rule.paths =
            vec!["%LOCALAPPDATA%\\Packages\\*\\LocalState\\ext4.vhdx".to_string()];
        assert!(RuleValidator::has_errors(&RuleValidator::validate_rule(
            "test-pack",
            &advisory_rule
        )));

        let mut android_escape = sample_valid_rule();
        android_escape.target_ids = vec!["android".to_string()];
        android_escape.abi_allowlist = vec!["bionic".to_string()];
        android_escape.requires_privilege = PrivilegeLevel::ScopedSandbox;
        android_escape.sandbox_compatible = true;
        android_escape.paths = vec!["/var/tmp/outside-termux".to_string()];
        assert!(RuleValidator::has_errors(&RuleValidator::validate_rule(
            "test-pack",
            &android_escape
        )));
    }

    #[test]
    fn supports_vendor_free_and_legacy_alias_toml_fields() {
        let toml_pack = r#"
[pack]
id = "mixed-pack"
title = "Mixed Canonical and Alias Rule Pack"
description = "Verifies canonical target_ids/maintenance_advisory and legacy serde aliases."
version = "0.1.0"

[[rules]]
id = "test.canonical.advisory"
title = "Canonical Advisory Rule"
description = "Uses vendor-free target_ids, family_tags, abi_allowlist, and maintenance_advisory."
target_ids = ["unix_host"]
family_tags = ["tag_alpha"]
abi_allowlist = ["sys_abi"]
requires_privilege = "user"
sandbox_compatible = true
risk_tier = "caution"
target_kind = "maintenance_advisory"
paths = ["${HOME}/.cache/canonical-advisory"]
exclude_globs = ["*.lock"]
reversible = true
advisory_only = true
maintainers = ["sweeprs-maintainers"]
verification_notes = "Starter baseline rule for canonical schema field parsing."

[[rules]]
id = "test.legacy.alias"
title = "Legacy Alias Rule"
description = "Uses legacy platforms, distro_families, libc_allowlist, and vhd_maintenance aliases."
platforms = ["windows_native"]
distro_families = []
libc_allowlist = ["msvc"]
requires_privilege = "elevated"
sandbox_compatible = false
risk_tier = "caution"
target_kind = "vhd_maintenance"
paths = ["%LOCALAPPDATA%\\Packages\\*\\LocalState\\ext4.vhdx"]
exclude_globs = ["*.lock"]
reversible = true
advisory_only = true
maintainers = ["sweeprs-maintainers"]
verification_notes = "Starter baseline rule for legacy alias backward compatibility."
"#;

        let provider = TomlRuleProvider::from_toml_str(toml_pack)
            .expect("canonical and legacy alias fields should parse and validate");
        let canonical = provider
            .rule_by_id("test.canonical.advisory")
            .expect("canonical rule should exist");
        assert_eq!(canonical.target_ids, vec!["unix_host"]);
        assert_eq!(canonical.family_tags, vec!["tag_alpha"]);
        assert_eq!(canonical.abi_allowlist, vec!["sys_abi"]);
        assert_eq!(canonical.target_kind, TargetKind::MaintenanceAdvisory);

        let legacy = provider
            .rule_by_id("test.legacy.alias")
            .expect("legacy alias rule should exist");
        assert_eq!(legacy.target_ids, vec!["windows_native"]);
        assert_eq!(legacy.abi_allowlist, vec!["msvc"]);
        assert_eq!(legacy.target_kind, TargetKind::MaintenanceAdvisory);
    }

    #[test]
    fn rejects_duplicate_rule_ids_via_toml_provider() {
        let toml_pack = r#"
[pack]
id = "dup-pack"
title = "Duplicate Rule Pack"
description = "Pack testing duplicate rule identifier rejection."
version = "0.1.0"

[[rules]]
id = "test.dup.rule"
title = "First Rule"
description = "First rule targeting sample cache directory."
platforms = ["linux"]
distro_families = []
libc_allowlist = []
requires_privilege = "user"
sandbox_compatible = true
risk_tier = "safe"
target_kind = "cache"
paths = ["${HOME}/.cache/first-tool"]
exclude_globs = ["*.lock"]
min_age_hours = 24
reversible = true
advisory_only = false
maintainers = ["sweeprs-maintainers"]
verification_notes = "Tested in unit test for duplicate ID rejection."

[[rules]]
id = "test.dup.rule"
title = "Second Rule"
description = "Second rule reusing the same ID to verify rejection."
platforms = ["linux"]
distro_families = []
libc_allowlist = []
requires_privilege = "user"
sandbox_compatible = true
risk_tier = "safe"
target_kind = "cache"
paths = ["${HOME}/.cache/second-tool"]
exclude_globs = ["*.lock"]
min_age_hours = 24
reversible = true
advisory_only = false
maintainers = ["sweeprs-maintainers"]
verification_notes = "Tested in unit test for duplicate ID rejection."
"#;

        let err = TomlRuleProvider::from_toml_str(toml_pack)
            .expect_err("duplicate rule ids must fail validation");
        assert!(matches!(
            err,
            crate::loader::RulesError::ValidationFailed { .. }
        ));
    }
}
