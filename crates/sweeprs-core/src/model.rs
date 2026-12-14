//! Vendor-free domain model types for `sweeprs-core`.
//!
//! All enums serialize using `snake_case` wire names to stay aligned with
//! declarative rule schemas and external JSON contracts.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Current JSON contract schema version for persisted plans, reports, and quarantine manifests.
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

pub(crate) const fn default_schema_version() -> u32 {
    CURRENT_SCHEMA_VERSION
}

/// Formats a byte count into human-readable binary units (`B`, `KiB`, `MiB`, `GiB`, `TiB`)
/// with the requested decimal precision for non-byte units.
#[must_use]
pub fn format_bytes_with_precision(bytes: u64, precision: usize) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit_idx = 0usize;
    while value >= 1024.0 && unit_idx + 1 < UNITS.len() {
        value /= 1024.0;
        unit_idx += 1;
    }
    format!("{value:.precision$} {}", UNITS[unit_idx])
}

/// Formats a byte count into human-readable binary units with 2 decimal places.
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    format_bytes_with_precision(bytes, 2)
}

const fn default_analyze_max_depth() -> usize {
    4
}

const fn default_analyze_top_n() -> usize {
    20
}

/// Active privilege context of the running process.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegeLevel {
    ScopedSandbox,
    User,
    Elevated,
    Root,
}

impl PrivilegeLevel {
    /// Returns `true` when the active privilege level satisfies `required`.
    ///
    /// `ScopedSandbox` satisfies both `ScopedSandbox` and `User`-scoped rules
    /// (subject to `sandbox_compatible` checks), while refusing `Elevated` and `Root`.
    pub const fn satisfies(self, required: Self) -> bool {
        match self {
            Self::Root => true,
            Self::Elevated => matches!(required, Self::Elevated | Self::User | Self::ScopedSandbox),
            Self::User | Self::ScopedSandbox => {
                matches!(required, Self::ScopedSandbox | Self::User)
            }
        }
    }

    /// Returns the `snake_case` wire identifier for this privilege level.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ScopedSandbox => "scoped_sandbox",
            Self::User => "user",
            Self::Elevated => "elevated",
            Self::Root => "root",
        }
    }
}

impl fmt::Display for PrivilegeLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Execution isolation boundary posture reported by a `PlatformAdapter`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoundaryPosture {
    DirectHost,
    IsolatedGuest,
    ScopedSandbox,
    Container,
    PrivilegedOverride,
}

impl BoundaryPosture {
    /// Returns `true` when execution occurs inside an isolated or sandboxed boundary
    /// requiring `RuleDefinition::sandbox_compatible == true`.
    pub const fn is_isolated(self) -> bool {
        matches!(
            self,
            Self::IsolatedGuest | Self::ScopedSandbox | Self::Container
        )
    }

    /// Returns the `snake_case` wire identifier for this boundary posture.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectHost => "direct_host",
            Self::IsolatedGuest => "isolated_guest",
            Self::ScopedSandbox => "scoped_sandbox",
            Self::Container => "container",
            Self::PrivilegedOverride => "privileged_override",
        }
    }
}

impl fmt::Display for BoundaryPosture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Vendor-neutral runtime target snapshot used to gate rules and safety policies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetProfile {
    pub target_id: String,
    #[serde(default)]
    pub family_tags: Vec<String>,
    pub abi: String,
    #[serde(default)]
    pub init_system: Option<String>,
    pub is_immutable: bool,
    pub privilege: PrivilegeLevel,
    pub boundary: BoundaryPosture,
    pub arch: String,
    pub home_dir: PathBuf,
    pub temp_dir: PathBuf,
    pub cache_dir: PathBuf,
    #[serde(default)]
    pub confined_roots: Vec<PathBuf>,
    #[serde(default)]
    pub denied_prefixes: Vec<PathBuf>,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
}

/// Graduated safety classification for cleanup targets (`Safe < Moderate < Caution < Destructive`).
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    #[default]
    Safe,
    Moderate,
    Caution,
    Destructive,
}

impl RiskTier {
    /// Returns the `snake_case` wire identifier for this risk tier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::Moderate => "moderate",
            Self::Caution => "caution",
            Self::Destructive => "destructive",
        }
    }
}

impl fmt::Display for RiskTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Semantic category of a cleanup target.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Cache,
    Temp,
    Log,
    BuildArtifact,
    PackageCache,
    BrowserCache,
    ContainerArtifact,
    #[serde(alias = "vhd_maintenance")]
    MaintenanceAdvisory,
    OrphanData,
}

impl TargetKind {
    /// Returns the `snake_case` wire identifier for this target kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cache => "cache",
            Self::Temp => "temp",
            Self::Log => "log",
            Self::BuildArtifact => "build_artifact",
            Self::PackageCache => "package_cache",
            Self::BrowserCache => "browser_cache",
            Self::ContainerArtifact => "container_artifact",
            Self::MaintenanceAdvisory => "maintenance_advisory",
            Self::OrphanData => "orphan_data",
        }
    }
}

impl fmt::Display for TargetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Execution mode requested during `apply`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    #[default]
    AnalyzeOnly,
    Quarantine,
    PermanentDelete,
}

impl ExecutionMode {
    /// Returns the `snake_case` wire identifier for this execution mode.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AnalyzeOnly => "analyze_only",
            Self::Quarantine => "quarantine",
            Self::PermanentDelete => "permanent_delete",
        }
    }
}

impl fmt::Display for ExecutionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Scope filter carried symmetrically from `scan` into `apply` mutations.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupFilter {
    #[serde(default)]
    pub exclude_globs: Vec<String>,
    #[serde(default)]
    pub min_age_hours: Option<u64>,
    #[serde(default)]
    pub include_hidden: bool,
}

/// Declarative rule contract defining target matching, safety tier, and scope filters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleDefinition {
    pub id: String,
    pub title: String,
    pub description: String,
    #[serde(default, alias = "platforms")]
    pub target_ids: Vec<String>,
    #[serde(default, alias = "distro_families")]
    pub family_tags: Vec<String>,
    #[serde(default, alias = "libc_allowlist")]
    pub abi_allowlist: Vec<String>,
    pub requires_privilege: PrivilegeLevel,
    pub sandbox_compatible: bool,
    pub risk_tier: RiskTier,
    pub target_kind: TargetKind,
    pub paths: Vec<String>,
    #[serde(default)]
    pub exclude_globs: Vec<String>,
    #[serde(default)]
    pub min_age_hours: Option<u64>,
    pub reversible: bool,
    pub advisory_only: bool,
    #[serde(default)]
    pub maintainers: Vec<String>,
    pub verification_notes: String,
}

/// Discovered filesystem target eligible for policy-gated cleanup or advisory reporting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupCandidate {
    pub id: String,
    pub rule_id: String,
    pub path: PathBuf,
    pub estimated_bytes: u64,
    pub file_count: u64,
    pub risk_tier: RiskTier,
    pub target_kind: TargetKind,
    pub reason: String,
    pub reversible: bool,
    #[serde(default)]
    pub advisory_only: bool,
    #[serde(default)]
    pub filter: CleanupFilter,
}

/// Diagnostic entry recording why an incompatible rule or blocked path was skipped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedRule {
    pub rule_id: String,
    pub reason: String,
}

/// Parameters controlling an analyze-only scan.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanRequest {
    #[serde(default)]
    pub rule_ids: Vec<String>,
    #[serde(default)]
    pub categories: Vec<TargetKind>,
    #[serde(default)]
    pub max_risk_tier: RiskTier,
    #[serde(default)]
    pub include_hidden: bool,
    /// Global exclude globs from `[general].exclude_globs`; the engine
    /// unions them with each rule's own `exclude_globs` when building the
    /// per-rule `CleanupFilter` stored on candidates (scan/apply symmetry
    /// is preserved because the merged filter travels with the candidate).
    #[serde(default)]
    pub exclude_globs: Vec<String>,
    /// Global minimum-age floor from `[general].min_age_hours_temp`; the
    /// engine raises each rule's `min_age_hours` to at least this value.
    #[serde(default)]
    pub min_age_hours_floor: Option<u64>,
}

/// Immutable, digest-bound cleanup plan produced by `CleanerEngine::scan`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionPlan {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub plan_id: String,
    pub plan_digest: String,
    pub created_at_unix: u64,
    pub profile: TargetProfile,
    pub max_risk_tier: RiskTier,
    pub candidates: Vec<CleanupCandidate>,
    pub total_estimated_bytes: u64,
    pub skipped_rules: Vec<SkippedRule>,
}

/// Two-phase execution request binding an [`ExecutionPlan`] to its expected SHA-256 digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyRequest {
    pub plan: ExecutionPlan,
    pub expected_digest: String,
    pub mode: ExecutionMode,
}

/// Outcome status for an individual [`CleanupCandidate`] during `apply`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeStatus {
    Quarantined,
    Deleted,
    BlockedByPolicy,
    Skipped,
    Failed,
}

impl OutcomeStatus {
    /// Returns the `snake_case` wire identifier for this outcome status.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Quarantined => "quarantined",
            Self::Deleted => "deleted",
            Self::BlockedByPolicy => "blocked_by_policy",
            Self::Skipped => "skipped",
            Self::Failed => "failed",
        }
    }
}

impl fmt::Display for OutcomeStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Result of processing a single [`CleanupCandidate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionOutcome {
    pub candidate_id: String,
    pub path: PathBuf,
    pub rule_id: String,
    pub status: OutcomeStatus,
    pub bytes_reclaimed: u64,
    #[serde(default)]
    pub quarantine_entry_id: Option<String>,
    pub detail: String,
}

/// Aggregated summary returned by `CleanerEngine::apply`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionReport {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub plan_id: String,
    pub plan_digest: String,
    pub mode: ExecutionMode,
    pub outcomes: Vec<ExecutionOutcome>,
    pub total_reclaimed_bytes: u64,
    pub blocked_count: usize,
    pub failed_count: usize,
}

/// Parameters controlling a read-only disk usage analysis.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyzeRequest {
    pub root: PathBuf,
    #[serde(default = "default_analyze_max_depth")]
    pub max_depth: usize,
    #[serde(default = "default_analyze_top_n")]
    pub top_n: usize,
    #[serde(default)]
    pub min_bytes: u64,
    #[serde(default)]
    pub include_hidden: bool,
}

impl Default for AnalyzeRequest {
    fn default() -> Self {
        Self {
            root: PathBuf::from("."),
            max_depth: default_analyze_max_depth(),
            top_n: default_analyze_top_n(),
            min_bytes: 0,
            include_hidden: false,
        }
    }
}

/// Aggregated size and entry counts for a single directory or file in [`AnalyzeReport`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskUsageNode {
    pub path: PathBuf,
    pub bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub is_dir: bool,
}

/// Summary report produced by `CleanerEngine::analyze`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyzeReport {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub root: PathBuf,
    pub total_bytes: u64,
    pub total_files: u64,
    pub skipped_entries: u64,
    pub top_entries: Vec<DiskUsageNode>,
}

/// Persistent manifest entry representing a staged quarantine artifact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntry {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub entry_id: String,
    pub original_path: PathBuf,
    pub staged_path: PathBuf,
    pub rule_id: String,
    pub bytes: u64,
    pub quarantined_at_unix: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risk_tier_ordering_matches_contract() {
        assert!(RiskTier::Safe < RiskTier::Moderate);
        assert!(RiskTier::Moderate < RiskTier::Caution);
        assert!(RiskTier::Caution < RiskTier::Destructive);
    }

    #[test]
    fn enums_serialize_as_snake_case_and_support_legacy_aliases() {
        assert_eq!(
            serde_json::to_string(&BoundaryPosture::IsolatedGuest).unwrap(),
            "\"isolated_guest\""
        );
        assert_eq!(
            serde_json::to_string(&BoundaryPosture::PrivilegedOverride).unwrap(),
            "\"privileged_override\""
        );
        assert_eq!(
            serde_json::to_string(&TargetKind::MaintenanceAdvisory).unwrap(),
            "\"maintenance_advisory\""
        );
        assert_eq!(
            serde_json::from_str::<TargetKind>("\"vhd_maintenance\"").unwrap(),
            TargetKind::MaintenanceAdvisory
        );
        assert_eq!(
            serde_json::to_string(&ExecutionMode::AnalyzeOnly).unwrap(),
            "\"analyze_only\""
        );
        assert_eq!(
            serde_json::to_string(&OutcomeStatus::BlockedByPolicy).unwrap(),
            "\"blocked_by_policy\""
        );
    }

    #[test]
    fn rule_definition_deserializes_legacy_field_aliases() {
        let json = r#"{
            "id": "common.cache.demo",
            "title": "Demo Cache",
            "description": "Demo cache rule for serialization check",
            "platforms": ["unix_host"],
            "distro_families": ["tag_alpha"],
            "libc_allowlist": ["sys_abi"],
            "requires_privilege": "user",
            "sandbox_compatible": true,
            "risk_tier": "safe",
            "target_kind": "vhd_maintenance",
            "paths": ["/tmp/demo"],
            "reversible": false,
            "advisory_only": true,
            "verification_notes": "Synthetic rule"
        }"#;

        let parsed: RuleDefinition = serde_json::from_str(json).unwrap();
        assert_eq!(parsed.target_ids, vec!["unix_host"]);
        assert_eq!(parsed.family_tags, vec!["tag_alpha"]);
        assert_eq!(parsed.abi_allowlist, vec!["sys_abi"]);
        assert_eq!(parsed.target_kind, TargetKind::MaintenanceAdvisory);
    }

    #[test]
    fn privilege_satisfaction_and_boundary_isolation_respect_contracts() {
        assert!(PrivilegeLevel::Root.satisfies(PrivilegeLevel::Root));
        assert!(PrivilegeLevel::Root.satisfies(PrivilegeLevel::User));
        assert!(PrivilegeLevel::Elevated.satisfies(PrivilegeLevel::Elevated));
        assert!(PrivilegeLevel::Elevated.satisfies(PrivilegeLevel::User));
        assert!(!PrivilegeLevel::Elevated.satisfies(PrivilegeLevel::Root));
        assert!(PrivilegeLevel::User.satisfies(PrivilegeLevel::User));
        assert!(!PrivilegeLevel::User.satisfies(PrivilegeLevel::Elevated));
        assert!(!PrivilegeLevel::User.satisfies(PrivilegeLevel::Root));
        assert!(PrivilegeLevel::ScopedSandbox.satisfies(PrivilegeLevel::User));
        assert!(PrivilegeLevel::ScopedSandbox.satisfies(PrivilegeLevel::ScopedSandbox));
        assert!(!PrivilegeLevel::ScopedSandbox.satisfies(PrivilegeLevel::Root));

        assert!(!BoundaryPosture::DirectHost.is_isolated());
        assert!(!BoundaryPosture::PrivilegedOverride.is_isolated());
        assert!(BoundaryPosture::IsolatedGuest.is_isolated());
        assert!(BoundaryPosture::ScopedSandbox.is_isolated());
        assert!(BoundaryPosture::Container.is_isolated());
    }

    #[test]
    fn schema_version_defaults_to_current_on_roundtrip_and_legacy_json() {
        let profile = TargetProfile {
            target_id: "unix_host".to_string(),
            family_tags: vec!["tag_alpha".to_string()],
            abi: "sys_abi".to_string(),
            init_system: Some("svc_init".to_string()),
            is_immutable: false,
            privilege: PrivilegeLevel::User,
            boundary: BoundaryPosture::DirectHost,
            arch: "x86_64".to_string(),
            home_dir: PathBuf::from("/home/dev"),
            temp_dir: PathBuf::from("/tmp"),
            cache_dir: PathBuf::from("/home/dev/.cache"),
            confined_roots: Vec::new(),
            denied_prefixes: Vec::new(),
            attributes: BTreeMap::new(),
        };

        let plan = ExecutionPlan {
            schema_version: CURRENT_SCHEMA_VERSION,
            plan_id: "plan-1".to_string(),
            plan_digest: "sha256:abc".to_string(),
            created_at_unix: 100,
            profile,
            max_risk_tier: RiskTier::Safe,
            candidates: Vec::new(),
            total_estimated_bytes: 0,
            skipped_rules: Vec::new(),
        };
        let plan_json = serde_json::to_string(&plan).unwrap();
        let plan_rt: ExecutionPlan = serde_json::from_str(&plan_json).unwrap();
        assert_eq!(plan_rt.schema_version, CURRENT_SCHEMA_VERSION);
        assert_eq!(plan_rt.schema_version, 1);

        let mut legacy_plan_val: serde_json::Value = serde_json::from_str(&plan_json).unwrap();
        legacy_plan_val
            .as_object_mut()
            .unwrap()
            .remove("schema_version");
        let legacy_plan: ExecutionPlan = serde_json::from_value(legacy_plan_val).unwrap();
        assert_eq!(legacy_plan.schema_version, 1);

        let report = ExecutionReport {
            schema_version: CURRENT_SCHEMA_VERSION,
            plan_id: "plan-1".to_string(),
            plan_digest: "sha256:abc".to_string(),
            mode: ExecutionMode::Quarantine,
            outcomes: Vec::new(),
            total_reclaimed_bytes: 0,
            blocked_count: 0,
            failed_count: 0,
        };
        let report_json = serde_json::to_string(&report).unwrap();
        let report_rt: ExecutionReport = serde_json::from_str(&report_json).unwrap();
        assert_eq!(report_rt.schema_version, 1);

        let mut legacy_report_val: serde_json::Value = serde_json::from_str(&report_json).unwrap();
        legacy_report_val
            .as_object_mut()
            .unwrap()
            .remove("schema_version");
        let legacy_report: ExecutionReport = serde_json::from_value(legacy_report_val).unwrap();
        assert_eq!(legacy_report.schema_version, 1);

        let entry = QuarantineEntry {
            schema_version: CURRENT_SCHEMA_VERSION,
            entry_id: "q-1".to_string(),
            original_path: PathBuf::from("/tmp/cache"),
            staged_path: PathBuf::from("/tmp/quarantine/q-1"),
            rule_id: "common.test.cache".to_string(),
            bytes: 64,
            quarantined_at_unix: 200,
        };
        let entry_json = serde_json::to_string(&entry).unwrap();
        let entry_rt: QuarantineEntry = serde_json::from_str(&entry_json).unwrap();
        assert_eq!(entry_rt.schema_version, 1);

        let mut legacy_entry_val: serde_json::Value = serde_json::from_str(&entry_json).unwrap();
        legacy_entry_val
            .as_object_mut()
            .unwrap()
            .remove("schema_version");
        let legacy_entry: QuarantineEntry = serde_json::from_value(legacy_entry_val).unwrap();
        assert_eq!(legacy_entry.schema_version, 1);

        let analyze_report = AnalyzeReport {
            schema_version: CURRENT_SCHEMA_VERSION,
            root: PathBuf::from("/tmp/analyze"),
            total_bytes: 2048,
            total_files: 4,
            skipped_entries: 1,
            top_entries: vec![DiskUsageNode {
                path: PathBuf::from("/tmp/analyze/big"),
                bytes: 1536,
                file_count: 3,
                dir_count: 1,
                is_dir: true,
            }],
        };
        let analyze_json = serde_json::to_string(&analyze_report).unwrap();
        let analyze_rt: AnalyzeReport = serde_json::from_str(&analyze_json).unwrap();
        assert_eq!(analyze_rt.schema_version, CURRENT_SCHEMA_VERSION);
        assert_eq!(analyze_rt, analyze_report);

        let mut legacy_analyze_val: serde_json::Value =
            serde_json::from_str(&analyze_json).unwrap();
        legacy_analyze_val
            .as_object_mut()
            .unwrap()
            .remove("schema_version");
        let legacy_analyze: AnalyzeReport = serde_json::from_value(legacy_analyze_val).unwrap();
        assert_eq!(legacy_analyze.schema_version, 1);
    }

    #[test]
    fn analyze_request_defaults_match_contract() {
        let req = AnalyzeRequest::default();
        assert_eq!(req.root, PathBuf::from("."));
        assert_eq!(req.max_depth, 4);
        assert_eq!(req.top_n, 20);
        assert_eq!(req.min_bytes, 0);
        assert!(!req.include_hidden);

        let minimal: AnalyzeRequest = serde_json::from_str(r#"{"root":"/tmp/scan"}"#).unwrap();
        assert_eq!(minimal.root, PathBuf::from("/tmp/scan"));
        assert_eq!(minimal.max_depth, 4);
        assert_eq!(minimal.top_n, 20);
        assert_eq!(minimal.min_bytes, 0);
        assert!(!minimal.include_hidden);
    }
}
