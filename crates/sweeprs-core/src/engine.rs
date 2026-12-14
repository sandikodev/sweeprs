//! Core traits (`PlatformAdapter`, `RuleProvider`, `CleanerEngine`), deterministic
//! plan digest computation, safe non-following filesystem stats/deletion, and
//! [`DefaultCleanerEngine`].

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};
use crate::events::{EngineEvent, EventSink};
use crate::model::{
    AnalyzeReport, AnalyzeRequest, ApplyRequest, CleanupCandidate, CleanupFilter, ExecutionMode,
    ExecutionOutcome, ExecutionPlan, ExecutionReport, OutcomeStatus, PrivilegeLevel, RiskTier,
    RuleDefinition, ScanRequest, SkippedRule, TargetKind, TargetProfile, CURRENT_SCHEMA_VERSION,
};
use crate::policy::{check_symlink_safety, SafetyPolicy};
use crate::quarantine::{move_path_no_follow, QuarantineManager};

static PLAN_SEQ: AtomicU64 = AtomicU64::new(1);

/// Opaque RAII guard holding an adapter-managed concurrency lock until dropped.
#[derive(Debug)]
pub struct LockGuard(#[allow(dead_code)] Box<dyn std::any::Any + Send + Sync>);

impl LockGuard {
    /// Wraps an adapter-specific lock token that releases its lock when dropped.
    pub fn new<T: Send + Sync + 'static>(inner: T) -> Self {
        Self(Box::new(inner))
    }
}

/// Driven port abstracting target probing, boundary authorization, path template resolution,
/// filtered size measurement, quarantine staging, and permanent deletion.
pub trait PlatformAdapter: Send + Sync {
    /// Probes the runtime environment and returns a [`TargetProfile`].
    fn detect_profile(&self) -> Result<TargetProfile>;

    /// Adapter-specific path authorization hook evaluated alongside [`SafetyPolicy`].
    fn authorize_path(
        &self,
        _path: &Path,
        _profile: &TargetProfile,
        _policy: &SafetyPolicy,
    ) -> Result<()> {
        Ok(())
    }

    /// Resolves a rule's path templates into concrete paths on the target filesystem.
    fn resolve_paths(
        &self,
        profile: &TargetProfile,
        rule: &RuleDefinition,
        include_hidden: bool,
    ) -> Result<Vec<PathBuf>>;

    /// Calculates `(total_bytes, file_count)` for `path` subject to `filter` without
    /// following symbolic links.
    fn measure_path(&self, path: &Path, filter: &CleanupFilter) -> Result<(u64, u64)> {
        let _ = filter;
        calculate_path_stats(path)
    }

    /// Moves `src` into `staged_dest` safely for quarantine without following symbolic links,
    /// honoring `filter` and returning the number of bytes staged.
    fn quarantine_path(
        &self,
        src: &Path,
        staged_dest: &Path,
        filter: &CleanupFilter,
        profile: &TargetProfile,
    ) -> Result<u64> {
        let _ = (filter, profile);
        let (bytes, _) = calculate_path_stats(src)?;
        move_path_no_follow(src, staged_dest)?;
        Ok(bytes)
    }

    /// Permanently deletes `path` without following symbolic links, honoring `filter` and
    /// returning the number of file bytes removed.
    fn delete_path(
        &self,
        path: &Path,
        filter: &CleanupFilter,
        profile: &TargetProfile,
    ) -> Result<u64> {
        let _ = (filter, profile);
        delete_path_no_follow(path)
    }

    /// Returns available free space in bytes for the filesystem containing `path`, if known.
    fn available_space(&self, _path: &Path) -> Result<Option<u64>> {
        Ok(None)
    }

    /// Acquires an exclusive lock at `lock_path` for mutating operations, if supported.
    fn acquire_lock(&self, _lock_path: &Path) -> Result<Option<LockGuard>> {
        Ok(None)
    }

    /// Performs a read-only, boundary-safe disk usage analysis rooted at `request.root`.
    fn analyze_disk(
        &self,
        request: &AnalyzeRequest,
        profile: &TargetProfile,
        policy: &SafetyPolicy,
    ) -> Result<AnalyzeReport> {
        let _ = (request, profile, policy);
        Err(CoreError::InvalidArgument(
            "disk analysis not implemented by adapter".into(),
        ))
    }
}

/// Driven port supplying validated [`RuleDefinition`] catalogs.
pub trait RuleProvider: Send + Sync {
    /// Loads the available cleanup rules.
    fn load_rules(&self) -> Result<Vec<RuleDefinition>>;
}

/// Driving port exposed to CLI, MCP, and TUI frontends.
pub trait CleanerEngine: Send + Sync {
    /// Returns the detected runtime [`TargetProfile`].
    fn profile(&self) -> Result<TargetProfile>;

    /// Lists all rules available from the configured [`RuleProvider`].
    fn list_rules(&self) -> Result<Vec<RuleDefinition>>;

    /// Evaluates matching rules in analyze-only mode and returns a digest-bound [`ExecutionPlan`].
    fn scan(&self, request: &ScanRequest, sink: &dyn EventSink) -> Result<ExecutionPlan>;

    /// Executes a previously generated [`ExecutionPlan`] after verifying `expected_digest`
    /// and re-checking [`SafetyPolicy`] on every candidate.
    fn apply(&self, request: &ApplyRequest, sink: &dyn EventSink) -> Result<ExecutionReport>;

    /// Performs a read-only disk usage analysis under `request.root` subject to boundary safety.
    fn analyze(&self, request: &AnalyzeRequest, sink: &dyn EventSink) -> Result<AnalyzeReport>;
}

/// Canonical payload hashed into `ExecutionPlan.plan_digest`.
#[derive(Serialize)]
struct CanonicalDigestInput<'a> {
    profile: &'a TargetProfile,
    max_risk_tier: RiskTier,
    candidates: &'a [CleanupCandidate],
}

/// Computes a deterministic `sha256:<hex>` digest over `profile`, `max_risk_tier`,
/// and the ordered `candidates` slice.
pub fn compute_plan_digest(
    profile: &TargetProfile,
    max_risk_tier: RiskTier,
    candidates: &[CleanupCandidate],
) -> Result<String> {
    let input = CanonicalDigestInput {
        profile,
        max_risk_tier,
        candidates,
    };
    let canonical_bytes = serde_json::to_vec(&input)?;
    let digest = Sha256::digest(&canonical_bytes);

    let mut out = String::with_capacity(7 + digest.len() * 2);
    out.push_str("sha256:");
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

/// Computes `(estimated_bytes, file_count)` for `path` without following symbolic links.
///
/// If the root `path` itself is a symlink, returns [`CoreError::UnsafePath`].
/// Nested symlinks inside a directory are skipped without descending into their targets.
pub fn calculate_path_stats(path: &Path) -> Result<(u64, u64)> {
    let root_meta = fs::symlink_metadata(path)?;
    if root_meta.file_type().is_symlink() {
        return Err(CoreError::UnsafePath {
            path: path.display().to_string(),
            reason: "refusing to measure symbolic link".to_string(),
        });
    }

    if root_meta.is_file() {
        return Ok((root_meta.len(), 1));
    }

    if !root_meta.is_dir() {
        return Ok((0, 0));
    }

    let mut total_bytes = 0u64;
    let mut file_count = 0u64;
    let mut stack = vec![path.to_path_buf()];

    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let child_path = entry.path();
            let child_meta = match fs::symlink_metadata(&child_path) {
                Ok(m) => m,
                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                Err(err) => return Err(CoreError::Io(err)),
            };

            if child_meta.file_type().is_symlink() {
                // Never follow symbolic links during directory measurement.
                continue;
            }

            if child_meta.is_file() {
                total_bytes = total_bytes.saturating_add(child_meta.len());
                file_count = file_count.saturating_add(1);
            } else if child_meta.is_dir() {
                stack.push(child_path);
            }
        }
    }

    Ok((total_bytes, file_count))
}

/// Permanently deletes `path` without following symbolic links.
///
/// Returns total file bytes removed.
pub fn delete_path_no_follow(path: &Path) -> Result<u64> {
    check_symlink_safety(path)?;
    let root_meta = fs::symlink_metadata(path)?;
    if root_meta.file_type().is_symlink() {
        return Err(CoreError::UnsafePath {
            path: path.display().to_string(),
            reason: "refusing to delete symbolic link".to_string(),
        });
    }

    delete_verified_node(path, &root_meta)
}

fn delete_verified_node(path: &Path, meta: &fs::Metadata) -> Result<u64> {
    if meta.is_file() {
        let len = meta.len();
        fs::remove_file(path)?;
        return Ok(len);
    }

    if meta.is_dir() {
        let mut reclaimed = 0u64;
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let child_path = entry.path();
            let child_meta = match fs::symlink_metadata(&child_path) {
                Ok(m) => m,
                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                Err(err) => return Err(CoreError::Io(err)),
            };

            if child_meta.file_type().is_symlink() {
                // Unlink the symlink itself without ever descending into its target.
                fs::remove_file(&child_path)?;
            } else {
                reclaimed =
                    reclaimed.saturating_add(delete_verified_node(&child_path, &child_meta)?);
            }
        }
        fs::remove_dir(path)?;
        return Ok(reclaimed);
    }

    fs::remove_file(path)?;
    Ok(0)
}

/// Default policy-gated [`CleanerEngine`] implementation composing a [`PlatformAdapter`],
/// [`RuleProvider`], [`QuarantineManager`], and [`SafetyPolicy`].
#[derive(Debug)]
pub struct DefaultCleanerEngine<P, R> {
    platform: P,
    rules: R,
    quarantine: QuarantineManager,
    policy_override: Option<SafetyPolicy>,
}

impl<P, R> DefaultCleanerEngine<P, R> {
    /// Creates a [`DefaultCleanerEngine`] deriving [`SafetyPolicy::default_for`] dynamically
    /// from the detected [`TargetProfile`].
    pub fn new(platform: P, rules: R, quarantine: QuarantineManager) -> Self {
        Self {
            platform,
            rules,
            quarantine,
            policy_override: None,
        }
    }

    /// Creates a [`DefaultCleanerEngine`] with an explicit [`SafetyPolicy`] override.
    pub fn with_policy(
        platform: P,
        rules: R,
        quarantine: QuarantineManager,
        policy: SafetyPolicy,
    ) -> Self {
        Self {
            platform,
            rules,
            quarantine,
            policy_override: Some(policy),
        }
    }

    /// Returns a reference to the underlying [`PlatformAdapter`].
    pub fn platform(&self) -> &P {
        &self.platform
    }

    /// Returns a reference to the underlying [`RuleProvider`].
    pub fn rule_provider(&self) -> &R {
        &self.rules
    }

    /// Returns a reference to the [`QuarantineManager`].
    pub fn quarantine_manager(&self) -> &QuarantineManager {
        &self.quarantine
    }

    /// Resolves the effective [`SafetyPolicy`] for `profile`.
    pub fn effective_policy(&self, profile: &TargetProfile) -> SafetyPolicy {
        self.policy_override
            .clone()
            .unwrap_or_else(|| SafetyPolicy::default_for(profile))
    }
}

impl<P: PlatformAdapter, R: RuleProvider> CleanerEngine for DefaultCleanerEngine<P, R> {
    fn profile(&self) -> Result<TargetProfile> {
        self.platform.detect_profile()
    }

    fn list_rules(&self) -> Result<Vec<RuleDefinition>> {
        self.rules.load_rules()
    }

    fn scan(&self, request: &ScanRequest, sink: &dyn EventSink) -> Result<ExecutionPlan> {
        let profile = self.platform.detect_profile()?;
        let policy = self.effective_policy(&profile);
        let effective_max_risk = request.max_risk_tier.min(policy.max_risk_tier);

        sink.emit(EngineEvent::ScanStarted {
            request: request.clone(),
            profile: profile.clone(),
        });

        let rules = self.rules.load_rules()?;
        let mut candidates = Vec::new();
        let mut skipped_rules = Vec::new();
        let mut next_candidate_idx = 1usize;

        for rule in &rules {
            if !request.rule_ids.is_empty() && !request.rule_ids.iter().any(|id| id == &rule.id) {
                continue;
            }
            if !request.categories.is_empty() && !request.categories.contains(&rule.target_kind) {
                continue;
            }

            if let Some(reason) = rule_incompatibility_reason(rule, &profile, effective_max_risk) {
                record_skip(sink, &mut skipped_rules, &rule.id, reason);
                continue;
            }

            let filter = merged_cleanup_filter(rule, request);

            let resolved_paths =
                self.platform
                    .resolve_paths(&profile, rule, request.include_hidden)?;
            let mut matched_for_rule = 0usize;

            for path in resolved_paths {
                let (estimated_bytes, file_count) = match self.platform.measure_path(&path, &filter)
                {
                    Ok(stats) => stats,
                    Err(CoreError::Io(err)) if err.kind() == ErrorKind::NotFound => continue,
                    Err(err @ CoreError::UnsafePath { .. }) => {
                        record_skip(
                            sink,
                            &mut skipped_rules,
                            &rule.id,
                            format!("Blocked unsafe path '{}': {err}", path.display()),
                        );
                        continue;
                    }
                    Err(err) => return Err(err),
                };

                let candidate = CleanupCandidate {
                    id: format!("cand-{next_candidate_idx:04}"),
                    rule_id: rule.id.clone(),
                    path,
                    estimated_bytes,
                    file_count,
                    risk_tier: rule.risk_tier,
                    target_kind: rule.target_kind,
                    reason: format!("Matched rule {} ({})", rule.id, rule.title),
                    reversible: rule.reversible,
                    advisory_only: rule.advisory_only
                        || rule.target_kind == TargetKind::MaintenanceAdvisory,
                    filter: filter.clone(),
                };

                if let Err(err) = policy
                    .validate_candidate_for_scan(&candidate, &profile)
                    .and_then(|()| {
                        self.platform
                            .authorize_path(&candidate.path, &profile, &policy)
                    })
                {
                    record_skip(
                        sink,
                        &mut skipped_rules,
                        &rule.id,
                        format!(
                            "Blocked by safety policy for '{}': {err}",
                            candidate.path.display()
                        ),
                    );
                    continue;
                }

                next_candidate_idx += 1;
                matched_for_rule += 1;
                sink.emit(EngineEvent::CandidateDiscovered {
                    candidate: candidate.clone(),
                });
                candidates.push(candidate);
            }

            sink.emit(EngineEvent::RuleEvaluated {
                rule_id: rule.id.clone(),
                matched_candidates: matched_for_rule,
            });
        }

        let total_estimated_bytes = candidates
            .iter()
            .map(|c| c.estimated_bytes)
            .fold(0u64, u64::saturating_add);
        let plan_digest = compute_plan_digest(&profile, request.max_risk_tier, &candidates)?;
        let created_at_unix = unix_timestamp_secs();
        let seq = PLAN_SEQ.fetch_add(1, Ordering::Relaxed);
        let plan_id = format!("plan-{created_at_unix}-{seq:04}");

        sink.emit(EngineEvent::PlanCreated {
            plan_id: plan_id.clone(),
            plan_digest: plan_digest.clone(),
            candidate_count: candidates.len(),
            total_estimated_bytes,
        });

        Ok(ExecutionPlan {
            schema_version: CURRENT_SCHEMA_VERSION,
            plan_id,
            plan_digest,
            created_at_unix,
            profile,
            max_risk_tier: request.max_risk_tier,
            candidates,
            total_estimated_bytes,
            skipped_rules,
        })
    }

    fn apply(&self, request: &ApplyRequest, sink: &dyn EventSink) -> Result<ExecutionReport> {
        if request.expected_digest != request.plan.plan_digest {
            return Err(CoreError::DigestMismatch {
                expected: request.expected_digest.clone(),
                actual: request.plan.plan_digest.clone(),
            });
        }

        let recomputed_digest = compute_plan_digest(
            &request.plan.profile,
            request.plan.max_risk_tier,
            &request.plan.candidates,
        )?;
        if recomputed_digest != request.expected_digest {
            return Err(CoreError::DigestMismatch {
                expected: request.expected_digest.clone(),
                actual: recomputed_digest,
            });
        }

        let active_profile = self.platform.detect_profile()?;
        verify_profile_compatibility(&active_profile, &request.plan.profile)?;

        let policy = self.effective_policy(&active_profile);
        let rule_map: HashMap<String, RuleDefinition> = self
            .rules
            .load_rules()?
            .into_iter()
            .map(|r| (r.id.clone(), r))
            .collect();

        let _lock = if request.mode != ExecutionMode::AnalyzeOnly {
            self.platform
                .acquire_lock(&self.quarantine.root_dir().join(".sweeprs.lock"))?
        } else {
            None
        };

        sink.emit(EngineEvent::ApplyStarted {
            plan_id: request.plan.plan_id.clone(),
            plan_digest: request.plan.plan_digest.clone(),
            mode: request.mode,
            candidate_count: request.plan.candidates.len(),
        });

        let mut outcomes = Vec::with_capacity(request.plan.candidates.len());
        let mut applied_bytes = 0u64;

        for candidate in &request.plan.candidates {
            let outcome = self.execute_candidate(
                candidate,
                request.mode,
                &active_profile,
                &policy,
                rule_map.get(&candidate.rule_id),
                &mut applied_bytes,
            );
            sink.emit(EngineEvent::CandidateProcessed {
                outcome: outcome.clone(),
            });
            outcomes.push(outcome);
        }

        let total_reclaimed_bytes = outcomes
            .iter()
            .map(|o| o.bytes_reclaimed)
            .fold(0u64, u64::saturating_add);
        let blocked_count = outcomes
            .iter()
            .filter(|o| o.status == OutcomeStatus::BlockedByPolicy)
            .count();
        let failed_count = outcomes
            .iter()
            .filter(|o| o.status == OutcomeStatus::Failed)
            .count();

        let report = ExecutionReport {
            schema_version: CURRENT_SCHEMA_VERSION,
            plan_id: request.plan.plan_id.clone(),
            plan_digest: request.plan.plan_digest.clone(),
            mode: request.mode,
            outcomes,
            total_reclaimed_bytes,
            blocked_count,
            failed_count,
        };

        sink.emit(EngineEvent::ApplyCompleted {
            report: report.clone(),
        });

        Ok(report)
    }

    fn analyze(&self, request: &AnalyzeRequest, sink: &dyn EventSink) -> Result<AnalyzeReport> {
        let profile = self.platform.detect_profile()?;
        let policy = self.effective_policy(&profile);
        let report = self.platform.analyze_disk(request, &profile, &policy)?;

        sink.emit(EngineEvent::DiskAnalysisCompleted {
            root: report.root.clone(),
            total_bytes: report.total_bytes,
            total_files: report.total_files,
            entry_count: report.top_entries.len(),
        });

        Ok(report)
    }
}

impl<P: PlatformAdapter, R: RuleProvider> DefaultCleanerEngine<P, R> {
    fn execute_candidate(
        &self,
        candidate: &CleanupCandidate,
        mode: ExecutionMode,
        profile: &TargetProfile,
        policy: &SafetyPolicy,
        rule: Option<&RuleDefinition>,
        applied_bytes: &mut u64,
    ) -> ExecutionOutcome {
        if candidate.advisory_only
            || candidate.target_kind == TargetKind::MaintenanceAdvisory
            || rule.is_some_and(|r| r.advisory_only)
        {
            return outcome_with_status(
                candidate,
                OutcomeStatus::BlockedByPolicy,
                format!(
                    "Candidate '{}' (rule '{}') is advisory_only and cannot be automatically applied",
                    candidate.id, candidate.rule_id
                ),
            );
        }

        if let Some(rule_def) = rule {
            if !profile.privilege.satisfies(rule_def.requires_privilege) {
                return outcome_with_status(
                    candidate,
                    OutcomeStatus::BlockedByPolicy,
                    format!(
                        "Active privilege '{}' does not satisfy required '{}'",
                        profile.privilege, rule_def.requires_privilege
                    ),
                );
            }
            if (profile.boundary.is_isolated()
                || profile.privilege == PrivilegeLevel::ScopedSandbox)
                && !rule_def.sandbox_compatible
            {
                return outcome_with_status(
                    candidate,
                    OutcomeStatus::BlockedByPolicy,
                    format!(
                        "Rule '{}' is not sandbox_compatible under '{}'",
                        rule_def.id, profile.boundary
                    ),
                );
            }
        }

        if let Err(err) = policy
            .validate_candidate(candidate, profile)
            .and_then(|()| {
                self.platform
                    .authorize_path(&candidate.path, profile, policy)
            })
        {
            return outcome_with_status(candidate, OutcomeStatus::BlockedByPolicy, err.to_string());
        }

        if mode == ExecutionMode::AnalyzeOnly {
            return outcome_with_status(
                candidate,
                OutcomeStatus::Skipped,
                "AnalyzeOnly dry-run: no filesystem changes performed".to_string(),
            );
        }

        if let Err(err) = policy.validate_execution_mode(candidate, mode) {
            return outcome_with_status(candidate, OutcomeStatus::BlockedByPolicy, err.to_string());
        }

        let projected_bytes = applied_bytes.saturating_add(candidate.estimated_bytes);
        if projected_bytes > policy.max_bytes_per_run {
            return outcome_with_status(
                candidate,
                OutcomeStatus::BlockedByPolicy,
                format!(
                    "Per-run byte budget exceeded: applied {} + candidate {} > max_bytes_per_run {}",
                    *applied_bytes, candidate.estimated_bytes, policy.max_bytes_per_run
                ),
            );
        }

        match mode {
            ExecutionMode::AnalyzeOnly => unreachable!("handled above"),
            ExecutionMode::Quarantine => {
                match self.platform.available_space(self.quarantine.root_dir()) {
                    Ok(Some(avail)) => {
                        let required = candidate
                            .estimated_bytes
                            .saturating_add(policy.min_free_headroom_bytes);
                        if avail < required {
                            return outcome_with_status(
                                candidate,
                                OutcomeStatus::BlockedByPolicy,
                                format!(
                                    "Insufficient free space in quarantine '{}': available {} bytes < required {} bytes (candidate {} + headroom {})",
                                    self.quarantine.root_dir().display(),
                                    avail,
                                    required,
                                    candidate.estimated_bytes,
                                    policy.min_free_headroom_bytes
                                ),
                            );
                        }
                    }
                    Ok(None) => {}
                    Err(err) => return outcome_from_error(candidate, err),
                }

                match self.quarantine.stage_with(
                    &candidate.path,
                    &candidate.rule_id,
                    candidate.estimated_bytes,
                    |src, staged_dest| {
                        self.platform
                            .quarantine_path(src, staged_dest, &candidate.filter, profile)
                    },
                ) {
                    Ok(entry) => {
                        *applied_bytes = applied_bytes.saturating_add(entry.bytes);
                        ExecutionOutcome {
                            candidate_id: candidate.id.clone(),
                            path: candidate.path.clone(),
                            rule_id: candidate.rule_id.clone(),
                            status: OutcomeStatus::Quarantined,
                            bytes_reclaimed: entry.bytes,
                            quarantine_entry_id: Some(entry.entry_id),
                            detail: format!("Staged to {}", entry.staged_path.display()),
                        }
                    }
                    Err(err) => outcome_from_error(candidate, err),
                }
            }
            ExecutionMode::PermanentDelete => {
                match self
                    .platform
                    .delete_path(&candidate.path, &candidate.filter, profile)
                {
                    Ok(bytes_reclaimed) => {
                        *applied_bytes = applied_bytes.saturating_add(bytes_reclaimed);
                        ExecutionOutcome {
                            candidate_id: candidate.id.clone(),
                            path: candidate.path.clone(),
                            rule_id: candidate.rule_id.clone(),
                            status: OutcomeStatus::Deleted,
                            bytes_reclaimed,
                            quarantine_entry_id: None,
                            detail: "Permanently deleted".to_string(),
                        }
                    }
                    Err(err) => outcome_from_error(candidate, err),
                }
            }
        }
    }
}

/// Builds the per-rule [`CleanupFilter`] for one scan: the rule's own
/// globs unioned with the request's global globs, and the rule's
/// minimum age raised to the request's global floor when present. The
/// merged filter is stored on each candidate, so apply re-measures with
/// exactly the filter that produced the plan (scan/apply symmetry).
fn merged_cleanup_filter(rule: &RuleDefinition, request: &ScanRequest) -> CleanupFilter {
    let mut exclude_globs = rule.exclude_globs.clone();
    for glob in &request.exclude_globs {
        if !exclude_globs.contains(glob) {
            exclude_globs.push(glob.clone());
        }
    }
    let min_age_hours = match (rule.min_age_hours, request.min_age_hours_floor) {
        (Some(rule_age), Some(floor)) => Some(rule_age.max(floor)),
        (rule_age, floor) => rule_age.or(floor),
    };
    CleanupFilter {
        exclude_globs,
        min_age_hours,
        include_hidden: request.include_hidden,
    }
}

fn record_skip(
    sink: &dyn EventSink,
    skipped_rules: &mut Vec<SkippedRule>,
    rule_id: &str,
    reason: String,
) {
    sink.emit(EngineEvent::RuleSkipped {
        rule_id: rule_id.to_string(),
        reason: reason.clone(),
    });
    skipped_rules.push(SkippedRule {
        rule_id: rule_id.to_string(),
        reason,
    });
}

fn outcome_with_status(
    candidate: &CleanupCandidate,
    status: OutcomeStatus,
    detail: String,
) -> ExecutionOutcome {
    ExecutionOutcome {
        candidate_id: candidate.id.clone(),
        path: candidate.path.clone(),
        rule_id: candidate.rule_id.clone(),
        status,
        bytes_reclaimed: 0,
        quarantine_entry_id: None,
        detail,
    }
}

fn outcome_from_error(candidate: &CleanupCandidate, err: CoreError) -> ExecutionOutcome {
    let status = match err {
        CoreError::UnsafePath { .. } | CoreError::PolicyViolation(_) => {
            OutcomeStatus::BlockedByPolicy
        }
        _ => OutcomeStatus::Failed,
    };
    outcome_with_status(candidate, status, err.to_string())
}

fn rule_incompatibility_reason(
    rule: &RuleDefinition,
    profile: &TargetProfile,
    max_risk_tier: RiskTier,
) -> Option<String> {
    if !rule.target_ids.is_empty()
        && !rule
            .target_ids
            .iter()
            .any(|id| id.eq_ignore_ascii_case(&profile.target_id))
    {
        return Some(format!(
            "target '{}' not in rule target_ids",
            profile.target_id
        ));
    }

    if !rule.family_tags.is_empty() && !matches_family_tags(rule, profile) {
        return Some("family tag mismatch".to_string());
    }

    if !rule.abi_allowlist.is_empty()
        && !rule
            .abi_allowlist
            .iter()
            .any(|abi| abi.eq_ignore_ascii_case(&profile.abi))
    {
        return Some(format!("abi '{}' not in rule allowlist", profile.abi));
    }

    if !profile.privilege.satisfies(rule.requires_privilege) {
        return Some(format!(
            "requires privilege '{}' (active: '{}')",
            rule.requires_privilege, profile.privilege
        ));
    }

    if (profile.boundary.is_isolated() || profile.privilege == PrivilegeLevel::ScopedSandbox)
        && !rule.sandbox_compatible
    {
        return Some(format!(
            "rule is not sandbox_compatible under '{}'",
            profile.boundary
        ));
    }

    if rule.risk_tier > max_risk_tier {
        return Some(format!(
            "risk tier '{}' exceeds allowed ceiling '{}'",
            rule.risk_tier, max_risk_tier
        ));
    }

    None
}

fn matches_family_tags(rule: &RuleDefinition, profile: &TargetProfile) -> bool {
    rule.family_tags.iter().any(|allowed| {
        profile
            .family_tags
            .iter()
            .any(|tag| tag.eq_ignore_ascii_case(allowed))
    })
}

fn verify_profile_compatibility(
    active: &TargetProfile,
    plan_profile: &TargetProfile,
) -> Result<()> {
    if active.target_id != plan_profile.target_id
        || active.boundary != plan_profile.boundary
        || active.is_immutable != plan_profile.is_immutable
        || active.home_dir != plan_profile.home_dir
        || active.confined_roots != plan_profile.confined_roots
        || active.attributes != plan_profile.attributes
    {
        return Err(CoreError::ProfileMismatch(
            "execution plan profile does not match the active TargetProfile".to_string(),
        ));
    }
    Ok(())
}

fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::events::{NoopSink, VecSink};
    use crate::model::{BoundaryPosture, DiskUsageNode};

    static ENGINE_TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    struct MockLockToken(Arc<AtomicBool>);

    impl Drop for MockLockToken {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    struct MockPlatform {
        profile: TargetProfile,
        resolved: HashMap<String, Vec<PathBuf>>,
        deny_authorize_prefix: Option<PathBuf>,
        seen_filters: Mutex<Vec<CleanupFilter>>,
        available_space_bytes: Option<u64>,
        refuse_lock: bool,
        lock_dropped_flag: Option<Arc<AtomicBool>>,
        seen_lock_paths: Mutex<Vec<PathBuf>>,
        analyze_report: Option<AnalyzeReport>,
        seen_analyze_policies: Mutex<Vec<SafetyPolicy>>,
    }

    impl MockPlatform {
        fn new(profile: TargetProfile, resolved: HashMap<String, Vec<PathBuf>>) -> Self {
            Self {
                profile,
                resolved,
                deny_authorize_prefix: None,
                seen_filters: Mutex::new(Vec::new()),
                available_space_bytes: None,
                refuse_lock: false,
                lock_dropped_flag: None,
                seen_lock_paths: Mutex::new(Vec::new()),
                analyze_report: None,
                seen_analyze_policies: Mutex::new(Vec::new()),
            }
        }
    }

    impl PlatformAdapter for MockPlatform {
        fn detect_profile(&self) -> Result<TargetProfile> {
            Ok(self.profile.clone())
        }

        fn authorize_path(
            &self,
            path: &Path,
            _profile: &TargetProfile,
            _policy: &SafetyPolicy,
        ) -> Result<()> {
            if let Some(prefix) = &self.deny_authorize_prefix {
                if path.starts_with(prefix) {
                    return Err(CoreError::PolicyViolation(format!(
                        "mock authorization denied for '{}'",
                        path.display()
                    )));
                }
            }
            Ok(())
        }

        fn resolve_paths(
            &self,
            _profile: &TargetProfile,
            rule: &RuleDefinition,
            _include_hidden: bool,
        ) -> Result<Vec<PathBuf>> {
            Ok(self
                .resolved
                .get(&rule.id)
                .cloned()
                .unwrap_or_else(|| rule.paths.iter().map(PathBuf::from).collect()))
        }

        fn quarantine_path(
            &self,
            src: &Path,
            staged_dest: &Path,
            filter: &CleanupFilter,
            _profile: &TargetProfile,
        ) -> Result<u64> {
            self.seen_filters.lock().unwrap().push(filter.clone());
            let (bytes, _) = calculate_path_stats(src)?;
            move_path_no_follow(src, staged_dest)?;
            Ok(bytes)
        }

        fn delete_path(
            &self,
            path: &Path,
            filter: &CleanupFilter,
            _profile: &TargetProfile,
        ) -> Result<u64> {
            self.seen_filters.lock().unwrap().push(filter.clone());
            delete_path_no_follow(path)
        }

        fn available_space(&self, _path: &Path) -> Result<Option<u64>> {
            Ok(self.available_space_bytes)
        }

        fn acquire_lock(&self, lock_path: &Path) -> Result<Option<LockGuard>> {
            self.seen_lock_paths
                .lock()
                .unwrap()
                .push(lock_path.to_path_buf());
            if self.refuse_lock {
                return Err(CoreError::Platform(format!(
                    "lock already held at '{}'",
                    lock_path.display()
                )));
            }
            Ok(self
                .lock_dropped_flag
                .as_ref()
                .map(|flag| LockGuard::new(MockLockToken(Arc::clone(flag)))))
        }

        fn analyze_disk(
            &self,
            request: &AnalyzeRequest,
            _profile: &TargetProfile,
            policy: &SafetyPolicy,
        ) -> Result<AnalyzeReport> {
            self.seen_analyze_policies
                .lock()
                .unwrap()
                .push(policy.clone());
            match &self.analyze_report {
                Some(report) => Ok(report.clone()),
                None => Err(CoreError::InvalidArgument(format!(
                    "disk analysis not implemented by adapter for '{}'",
                    request.root.display()
                ))),
            }
        }
    }

    struct MockRules {
        rules: Vec<RuleDefinition>,
    }

    impl RuleProvider for MockRules {
        fn load_rules(&self) -> Result<Vec<RuleDefinition>> {
            Ok(self.rules.clone())
        }
    }

    fn temp_workspace(label: &str) -> PathBuf {
        let id = ENGINE_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "sweeprs-engine-test-{label}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_profile(root: &Path) -> TargetProfile {
        TargetProfile {
            target_id: "unix_host".to_string(),
            family_tags: vec!["tag_alpha".to_string()],
            abi: "sys_abi".to_string(),
            init_system: Some("svc_init".to_string()),
            is_immutable: false,
            privilege: PrivilegeLevel::User,
            boundary: BoundaryPosture::DirectHost,
            arch: "x86_64".to_string(),
            home_dir: root.join("home"),
            temp_dir: root.join("tmp"),
            cache_dir: root.join("home/.cache"),
            confined_roots: Vec::new(),
            denied_prefixes: Vec::new(),
            attributes: BTreeMap::new(),
        }
    }

    fn make_rule(
        id: &str,
        path: PathBuf,
        risk_tier: RiskTier,
        advisory_only: bool,
    ) -> RuleDefinition {
        RuleDefinition {
            id: id.to_string(),
            title: format!("Rule {id}"),
            description: "Test cleanup rule for unit tests".to_string(),
            target_ids: vec!["unix_host".to_string()],
            family_tags: vec!["tag_alpha".to_string()],
            abi_allowlist: vec!["sys_abi".to_string()],
            requires_privilege: PrivilegeLevel::User,
            sandbox_compatible: true,
            risk_tier,
            target_kind: TargetKind::Cache,
            paths: vec![path.to_string_lossy().into_owned()],
            exclude_globs: Vec::new(),
            min_age_hours: None,
            reversible: true,
            advisory_only,
            maintainers: vec!["sweeprs-core".to_string()],
            verification_notes: "Verified inside temporary test workspace.".to_string(),
        }
    }

    #[test]
    fn merged_cleanup_filter_unions_globs_and_raises_age_floor() {
        let mut rule = make_rule("r1", PathBuf::from("/tmp/x"), RiskTier::Safe, false);
        rule.exclude_globs = vec!["*.lock".to_string()];
        rule.min_age_hours = Some(24);
        let request = ScanRequest {
            exclude_globs: vec!["*.pid".to_string(), "*.lock".to_string()],
            min_age_hours_floor: Some(48),
            ..ScanRequest::default()
        };
        let merged = merged_cleanup_filter(&rule, &request);
        assert_eq!(
            merged.exclude_globs,
            vec!["*.lock".to_string(), "*.pid".to_string()],
            "global globs union onto rule globs without duplicates"
        );
        assert_eq!(merged.min_age_hours, Some(48), "floor raises the rule age");

        rule.min_age_hours = None;
        let no_floor = ScanRequest::default();
        assert_eq!(merged_cleanup_filter(&rule, &no_floor).min_age_hours, None);
        let floored = ScanRequest {
            min_age_hours_floor: Some(24),
            ..ScanRequest::default()
        };
        assert_eq!(
            merged_cleanup_filter(&rule, &floored).min_age_hours,
            Some(24),
            "floor applies when the rule declares no age guard"
        );
    }

    #[cfg(unix)]
    #[test]
    fn calculate_path_stats_ignores_nested_symlinks() {
        let root = temp_workspace("stats");
        let cache_dir = root.join("cache");
        let outside_dir = root.join("outside");
        fs::create_dir_all(&cache_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();

        fs::write(cache_dir.join("one.bin"), vec![1u8; 10]).unwrap();
        fs::write(outside_dir.join("secret.bin"), vec![2u8; 500]).unwrap();
        std::os::unix::fs::symlink(&outside_dir, cache_dir.join("escape_link")).unwrap();

        let (bytes, files) = calculate_path_stats(&cache_dir).unwrap();
        assert_eq!(bytes, 10);
        assert_eq!(files, 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn scan_includes_advisory_candidates_and_apply_blocks_them() {
        let root = temp_workspace("scan-apply");
        let profile = test_profile(&root);
        let cache_target = profile.cache_dir.join("pkg-cache");
        let advisory_target = profile.cache_dir.join("advisory-disk");
        fs::create_dir_all(&cache_target).unwrap();
        fs::create_dir_all(&advisory_target).unwrap();
        fs::write(cache_target.join("bundle.tar"), vec![7u8; 128]).unwrap();
        fs::write(advisory_target.join("image.raw"), vec![3u8; 256]).unwrap();

        let mut safe_rule = make_rule(
            "common.test.safe",
            cache_target.clone(),
            RiskTier::Safe,
            false,
        );
        safe_rule.exclude_globs = vec!["*.lock".to_string()];
        safe_rule.min_age_hours = Some(24);

        let mut advisory_rule = make_rule(
            "common.test.advisory",
            advisory_target.clone(),
            RiskTier::Safe,
            true,
        );
        advisory_rule.target_kind = TargetKind::MaintenanceAdvisory;

        let mut other_target_rule = make_rule(
            "other.only",
            profile.cache_dir.join("other"),
            RiskTier::Safe,
            false,
        );
        other_target_rule.target_ids = vec!["other_target".to_string()];

        let mut resolved = HashMap::new();
        resolved.insert(safe_rule.id.clone(), vec![cache_target.clone()]);
        resolved.insert(advisory_rule.id.clone(), vec![advisory_target.clone()]);

        let engine = DefaultCleanerEngine::new(
            MockPlatform::new(profile, resolved),
            MockRules {
                rules: vec![safe_rule, advisory_rule, other_target_rule],
            },
            QuarantineManager::new(root.join(".sweeprs-quarantine")).unwrap(),
        );

        let sink = VecSink::new();
        let plan = engine
            .scan(
                &ScanRequest {
                    rule_ids: Vec::new(),
                    categories: Vec::new(),
                    max_risk_tier: RiskTier::Safe,
                    include_hidden: true,
                    ..ScanRequest::default()
                },
                &sink,
            )
            .unwrap();

        // Advisory rule is emitted as a candidate with advisory_only=true, not skipped!
        assert_eq!(plan.candidates.len(), 2);
        assert!(!plan.candidates[0].advisory_only);
        assert_eq!(plan.candidates[0].estimated_bytes, 128);
        assert_eq!(
            plan.candidates[0].filter,
            CleanupFilter {
                exclude_globs: vec!["*.lock".to_string()],
                min_age_hours: Some(24),
                include_hidden: true,
            }
        );
        assert!(plan.candidates[1].advisory_only);
        assert_eq!(plan.candidates[1].estimated_bytes, 256);
        assert_eq!(plan.skipped_rules.len(), 1);
        assert_eq!(plan.skipped_rules[0].rule_id, "other.only");
        assert!(plan.plan_digest.starts_with("sha256:"));
        assert!(!sink.is_empty());

        // Digest mismatch must reject without touching files.
        let bad_apply = engine.apply(
            &ApplyRequest {
                plan: plan.clone(),
                expected_digest: "sha256:0000".to_string(),
                mode: ExecutionMode::Quarantine,
            },
            &NoopSink,
        );
        assert!(matches!(bad_apply, Err(CoreError::DigestMismatch { .. })));
        assert!(cache_target.exists());

        // Tampered candidate path with stale plan_digest must also fail recomputation.
        let mut tampered_plan = plan.clone();
        tampered_plan.candidates[0].path = PathBuf::from("/etc/passwd");
        let tampered_apply = engine.apply(
            &ApplyRequest {
                plan: tampered_plan,
                expected_digest: plan.plan_digest.clone(),
                mode: ExecutionMode::Quarantine,
            },
            &NoopSink,
        );
        assert!(matches!(
            tampered_apply,
            Err(CoreError::DigestMismatch { .. })
        ));

        // AnalyzeOnly dry-run blocks advisory candidate and skips actionable candidate.
        let dry_report = engine
            .apply(
                &ApplyRequest {
                    plan: plan.clone(),
                    expected_digest: plan.plan_digest.clone(),
                    mode: ExecutionMode::AnalyzeOnly,
                },
                &NoopSink,
            )
            .unwrap();
        assert_eq!(dry_report.outcomes[0].status, OutcomeStatus::Skipped);
        assert_eq!(
            dry_report.outcomes[1].status,
            OutcomeStatus::BlockedByPolicy
        );
        assert_eq!(dry_report.total_reclaimed_bytes, 0);
        assert!(cache_target.exists());
        assert!(advisory_target.exists());

        // Quarantine mode stages safe candidate, passes filter, and blocks advisory candidate.
        let apply_sink = VecSink::new();
        let report = engine
            .apply(
                &ApplyRequest {
                    plan: plan.clone(),
                    expected_digest: plan.plan_digest.clone(),
                    mode: ExecutionMode::Quarantine,
                },
                &apply_sink,
            )
            .unwrap();
        assert_eq!(report.total_reclaimed_bytes, 128);
        assert_eq!(report.blocked_count, 1);
        assert_eq!(report.failed_count, 0);
        assert_eq!(report.outcomes[0].status, OutcomeStatus::Quarantined);
        assert_eq!(report.outcomes[1].status, OutcomeStatus::BlockedByPolicy);
        assert!(!cache_target.exists());
        assert!(advisory_target.exists());

        let seen = engine.platform().seen_filters.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].exclude_globs, vec!["*.lock".to_string()]);
        assert_eq!(seen[0].min_age_hours, Some(24));
        assert!(seen[0].include_hidden);
        drop(seen);

        let q_id = report.outcomes[0]
            .quarantine_entry_id
            .as_deref()
            .expect("quarantine_entry_id should be present");
        engine.quarantine_manager().restore(q_id, false).unwrap();
        assert!(cache_target.join("bundle.tar").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn apply_enforces_max_bytes_per_run_and_platform_authorize_path() {
        let root = temp_workspace("byte-cap-auth");
        let profile = test_profile(&root);
        let first = profile.cache_dir.join("first");
        let second = profile.cache_dir.join("second");
        let denied = profile.cache_dir.join("denied/item");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();
        fs::create_dir_all(&denied).unwrap();
        fs::write(first.join("a.bin"), vec![1u8; 60]).unwrap();
        fs::write(second.join("b.bin"), vec![2u8; 60]).unwrap();
        fs::write(denied.join("c.bin"), vec![3u8; 10]).unwrap();

        let r1 = make_rule("common.one", first.clone(), RiskTier::Safe, false);
        let r2 = make_rule("common.two", second.clone(), RiskTier::Safe, false);
        let r3 = make_rule("common.denied", denied.clone(), RiskTier::Safe, false);

        let mut policy = SafetyPolicy::default_for(&profile);
        policy.max_bytes_per_run = 100;

        let mut platform = MockPlatform::new(profile.clone(), HashMap::new());
        platform.deny_authorize_prefix = Some(profile.cache_dir.join("denied"));

        let engine = DefaultCleanerEngine::with_policy(
            platform,
            MockRules {
                rules: vec![r1, r2, r3],
            },
            QuarantineManager::new(root.join(".sweeprs-quarantine")).unwrap(),
            policy,
        );

        let plan = engine.scan(&ScanRequest::default(), &NoopSink).unwrap();
        // Denied path is symmetrically skipped during scan via authorize_path.
        assert_eq!(plan.candidates.len(), 2);
        assert_eq!(plan.skipped_rules.len(), 1);
        assert_eq!(plan.skipped_rules[0].rule_id, "common.denied");

        let report = engine
            .apply(
                &ApplyRequest {
                    plan: plan.clone(),
                    expected_digest: plan.plan_digest.clone(),
                    mode: ExecutionMode::Quarantine,
                },
                &NoopSink,
            )
            .unwrap();
        assert_eq!(report.outcomes[0].status, OutcomeStatus::Quarantined);
        assert_eq!(report.outcomes[1].status, OutcomeStatus::BlockedByPolicy);
        assert_eq!(report.total_reclaimed_bytes, 60);
        assert_eq!(report.blocked_count, 1);
        assert!(second.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn permanent_delete_and_policy_block_enforcement() {
        let root = temp_workspace("perm-delete");
        let profile = test_profile(&root);
        let target_file = profile.temp_dir.join("stale.tmp");
        fs::create_dir_all(&profile.temp_dir).unwrap();
        fs::write(&target_file, vec![9u8; 64]).unwrap();

        let safe_rule = make_rule(
            "common.test.tmp",
            target_file.clone(),
            RiskTier::Safe,
            false,
        );
        let mut resolved = HashMap::new();
        resolved.insert(safe_rule.id.clone(), vec![target_file.clone()]);

        let engine = DefaultCleanerEngine::new(
            MockPlatform::new(profile.clone(), resolved),
            MockRules {
                rules: vec![safe_rule],
            },
            QuarantineManager::new(root.join(".sweeprs-quarantine")).unwrap(),
        );

        let plan = engine
            .scan(
                &ScanRequest {
                    max_risk_tier: RiskTier::Safe,
                    ..ScanRequest::default()
                },
                &NoopSink,
            )
            .unwrap();
        assert_eq!(plan.candidates.len(), 1);

        let report = engine.apply(
            &ApplyRequest {
                plan,
                expected_digest: String::new(),
                mode: ExecutionMode::PermanentDelete,
            },
            &NoopSink,
        );
        assert!(matches!(report, Err(CoreError::DigestMismatch { .. })));

        let plan2 = engine.scan(&ScanRequest::default(), &NoopSink).unwrap();
        let digest = plan2.plan_digest.clone();
        let report2 = engine
            .apply(
                &ApplyRequest {
                    plan: plan2,
                    expected_digest: digest,
                    mode: ExecutionMode::PermanentDelete,
                },
                &NoopSink,
            )
            .unwrap();
        assert_eq!(report2.outcomes[0].status, OutcomeStatus::Deleted);
        assert_eq!(report2.total_reclaimed_bytes, 64);
        assert!(!target_file.exists());

        // Even with a valid digest, a forged plan targeting a protected path is blocked by SafetyPolicy.
        let forged_cand = CleanupCandidate {
            id: "cand-forged".to_string(),
            rule_id: "common.test.tmp".to_string(),
            path: profile.home_dir.join(".ssh").join("id_ed25519"),
            estimated_bytes: 100,
            file_count: 1,
            risk_tier: RiskTier::Safe,
            target_kind: TargetKind::Temp,
            reason: "forged".to_string(),
            reversible: true,
            advisory_only: false,
            filter: CleanupFilter::default(),
        };
        let forged_digest =
            compute_plan_digest(&profile, RiskTier::Safe, std::slice::from_ref(&forged_cand))
                .unwrap();
        let forged_plan = ExecutionPlan {
            schema_version: CURRENT_SCHEMA_VERSION,
            plan_id: "plan-forged".to_string(),
            plan_digest: forged_digest.clone(),
            created_at_unix: 0,
            profile,
            max_risk_tier: RiskTier::Safe,
            candidates: vec![forged_cand],
            total_estimated_bytes: 100,
            skipped_rules: Vec::new(),
        };
        let blocked_report = engine
            .apply(
                &ApplyRequest {
                    plan: forged_plan,
                    expected_digest: forged_digest,
                    mode: ExecutionMode::Quarantine,
                },
                &NoopSink,
            )
            .unwrap();
        assert_eq!(blocked_report.blocked_count, 1);
        assert_eq!(
            blocked_report.outcomes[0].status,
            OutcomeStatus::BlockedByPolicy
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn apply_blocks_on_lock_contention_and_skips_lock_for_analyze_only() {
        let root = temp_workspace("lock-contention");
        let profile = test_profile(&root);
        let target_file = profile.cache_dir.join("stale.bin");
        fs::create_dir_all(&profile.cache_dir).unwrap();
        fs::write(&target_file, vec![4u8; 64]).unwrap();

        let rule = make_rule(
            "common.test.lock",
            target_file.clone(),
            RiskTier::Safe,
            false,
        );
        let mut platform = MockPlatform::new(profile, HashMap::new());
        platform.refuse_lock = true;

        let engine = DefaultCleanerEngine::new(
            platform,
            MockRules { rules: vec![rule] },
            QuarantineManager::new(root.join(".sweeprs-quarantine")).unwrap(),
        );

        let plan = engine.scan(&ScanRequest::default(), &NoopSink).unwrap();
        assert_eq!(plan.candidates.len(), 1);

        // AnalyzeOnly must not acquire the mutating lock.
        let dry_report = engine
            .apply(
                &ApplyRequest {
                    plan: plan.clone(),
                    expected_digest: plan.plan_digest.clone(),
                    mode: ExecutionMode::AnalyzeOnly,
                },
                &NoopSink,
            )
            .unwrap();
        assert_eq!(dry_report.outcomes[0].status, OutcomeStatus::Skipped);
        assert!(engine.platform().seen_lock_paths.lock().unwrap().is_empty());

        // Mutating modes fail cleanly when lock acquisition is refused.
        let sink = VecSink::new();
        let err = engine
            .apply(
                &ApplyRequest {
                    plan: plan.clone(),
                    expected_digest: plan.plan_digest.clone(),
                    mode: ExecutionMode::Quarantine,
                },
                &sink,
            )
            .unwrap_err();
        assert!(matches!(err, CoreError::Platform(_)));
        assert!(target_file.exists());
        assert!(sink.is_empty());
        assert_eq!(
            engine.platform().seen_lock_paths.lock().unwrap().as_slice(),
            &[engine.quarantine_manager().root_dir().join(".sweeprs.lock")]
        );

        // When lock succeeds, LockGuard is held during apply and dropped upon completion.
        let root_ok = temp_workspace("lock-guard-drop");
        let profile_ok = test_profile(&root_ok);
        let target_ok = profile_ok.cache_dir.join("ok.bin");
        fs::create_dir_all(&profile_ok.cache_dir).unwrap();
        fs::write(&target_ok, vec![5u8; 32]).unwrap();

        let dropped_flag = Arc::new(AtomicBool::new(false));
        let rule_ok = make_rule(
            "common.test.lock-ok",
            target_ok.clone(),
            RiskTier::Safe,
            false,
        );
        let mut platform_ok = MockPlatform::new(profile_ok, HashMap::new());
        platform_ok.lock_dropped_flag = Some(Arc::clone(&dropped_flag));

        let engine_ok = DefaultCleanerEngine::new(
            platform_ok,
            MockRules {
                rules: vec![rule_ok],
            },
            QuarantineManager::new(root_ok.join(".sweeprs-quarantine")).unwrap(),
        );
        let plan_ok = engine_ok.scan(&ScanRequest::default(), &NoopSink).unwrap();
        let report_ok = engine_ok
            .apply(
                &ApplyRequest {
                    plan: plan_ok.clone(),
                    expected_digest: plan_ok.plan_digest.clone(),
                    mode: ExecutionMode::Quarantine,
                },
                &NoopSink,
            )
            .unwrap();
        assert_eq!(report_ok.outcomes[0].status, OutcomeStatus::Quarantined);
        assert!(dropped_flag.load(Ordering::SeqCst));

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&root_ok);
    }

    #[test]
    fn quarantine_blocks_candidate_when_available_space_below_headroom() {
        let root = temp_workspace("headroom");
        let profile = test_profile(&root);
        let target_file = profile.cache_dir.join("big.bin");
        fs::create_dir_all(&profile.cache_dir).unwrap();
        fs::write(&target_file, vec![8u8; 256]).unwrap();

        let rule = make_rule(
            "common.test.headroom",
            target_file.clone(),
            RiskTier::Safe,
            false,
        );

        let mut policy = SafetyPolicy::default_for(&profile);
        policy.min_free_headroom_bytes = 1024;

        let mut platform = MockPlatform::new(profile, HashMap::new());
        // Candidate is 256 bytes + 1024 headroom = 1280 bytes required; 1200 is insufficient.
        platform.available_space_bytes = Some(1200);

        let engine = DefaultCleanerEngine::with_policy(
            platform,
            MockRules { rules: vec![rule] },
            QuarantineManager::new(root.join(".sweeprs-quarantine")).unwrap(),
            policy,
        );

        let plan = engine.scan(&ScanRequest::default(), &NoopSink).unwrap();
        assert_eq!(plan.candidates.len(), 1);

        let report = engine
            .apply(
                &ApplyRequest {
                    plan: plan.clone(),
                    expected_digest: plan.plan_digest.clone(),
                    mode: ExecutionMode::Quarantine,
                },
                &NoopSink,
            )
            .unwrap();
        assert_eq!(report.blocked_count, 1);
        assert_eq!(report.total_reclaimed_bytes, 0);
        assert_eq!(report.outcomes[0].status, OutcomeStatus::BlockedByPolicy);
        assert!(report.outcomes[0]
            .detail
            .contains("Insufficient free space"));
        assert!(target_file.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn compute_plan_digest_is_stable_and_sensitive_across_200_randomized_plans() {
        struct Lcg(u64);
        impl Lcg {
            fn next_u64(&mut self) -> u64 {
                self.0 = self
                    .0
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                self.0
            }

            fn gen_range(&mut self, bound: usize) -> usize {
                (self.next_u64() % (bound as u64)) as usize
            }
        }

        let tiers = [
            RiskTier::Safe,
            RiskTier::Moderate,
            RiskTier::Caution,
            RiskTier::Destructive,
        ];
        let kinds = [
            TargetKind::Cache,
            TargetKind::Temp,
            TargetKind::Log,
            TargetKind::BuildArtifact,
            TargetKind::PackageCache,
            TargetKind::BrowserCache,
            TargetKind::ContainerArtifact,
            TargetKind::MaintenanceAdvisory,
            TargetKind::OrphanData,
        ];
        let boundaries = [
            BoundaryPosture::DirectHost,
            BoundaryPosture::IsolatedGuest,
            BoundaryPosture::ScopedSandbox,
            BoundaryPosture::Container,
            BoundaryPosture::PrivilegedOverride,
        ];
        let privileges = [
            PrivilegeLevel::ScopedSandbox,
            PrivilegeLevel::User,
            PrivilegeLevel::Elevated,
            PrivilegeLevel::Root,
        ];

        let mut rng = Lcg(0x5EED_CAFE_BABE_1234);

        for case_idx in 0..200 {
            let mut attrs = BTreeMap::new();
            attrs.insert(
                format!("k{}", rng.gen_range(16)),
                format!("v{}", rng.next_u64()),
            );

            let profile = TargetProfile {
                target_id: format!("target_{}", rng.gen_range(5)),
                family_tags: vec![format!("tag_{}", rng.gen_range(4))],
                abi: format!("abi_{}", rng.gen_range(3)),
                init_system: if rng.gen_range(2) == 0 {
                    Some("svc_init".to_string())
                } else {
                    None
                },
                is_immutable: rng.gen_range(2) == 1,
                privilege: privileges[rng.gen_range(privileges.len())],
                boundary: boundaries[rng.gen_range(boundaries.len())],
                arch: "x86_64".to_string(),
                home_dir: PathBuf::from(format!("/home/user_{case_idx}")),
                temp_dir: PathBuf::from("/tmp"),
                cache_dir: PathBuf::from(format!("/home/user_{case_idx}/.cache")),
                confined_roots: Vec::new(),
                denied_prefixes: Vec::new(),
                attributes: attrs,
            };

            let max_risk = tiers[rng.gen_range(tiers.len())];
            let cand_count = 2 + rng.gen_range(7);
            let mut candidates = Vec::with_capacity(cand_count);

            for i in 0..cand_count {
                candidates.push(CleanupCandidate {
                    id: format!("cand-{case_idx}-{i}"),
                    rule_id: format!("common.rule.{}", rng.gen_range(10)),
                    path: PathBuf::from(format!(
                        "/home/user_{case_idx}/.cache/item_{i}_{}",
                        rng.gen_range(1000)
                    )),
                    estimated_bytes: (rng.next_u64() % 1_000_000) + (i as u64) + 1,
                    file_count: (rng.next_u64() % 500) + 1,
                    risk_tier: tiers[rng.gen_range(tiers.len())],
                    target_kind: kinds[rng.gen_range(kinds.len())],
                    reason: format!("reason {}", rng.next_u64()),
                    reversible: rng.gen_range(2) == 1,
                    advisory_only: rng.gen_range(2) == 1,
                    filter: CleanupFilter {
                        exclude_globs: if rng.gen_range(2) == 0 {
                            vec!["*.lock".to_string()]
                        } else {
                            Vec::new()
                        },
                        min_age_hours: if rng.gen_range(2) == 0 {
                            Some((rng.next_u64() % 72) + 1)
                        } else {
                            None
                        },
                        include_hidden: rng.gen_range(2) == 1,
                    },
                });
            }

            let d1 = compute_plan_digest(&profile, max_risk, &candidates).unwrap();
            let d2 = compute_plan_digest(&profile, max_risk, &candidates).unwrap();
            assert_eq!(d1, d2, "digest must be stable for case {case_idx}");
            assert!(d1.starts_with("sha256:"));
            assert_eq!(d1.len(), 7 + 64);

            let mut reordered = candidates.clone();
            reordered.swap(0, 1);
            let d_reordered = compute_plan_digest(&profile, max_risk, &reordered).unwrap();
            assert_ne!(
                d1, d_reordered,
                "digest must change on candidate reorder for case {case_idx}"
            );

            let mut mutated = candidates;
            mutated[0].estimated_bytes = mutated[0].estimated_bytes.wrapping_add(1);
            let d_mutated = compute_plan_digest(&profile, max_risk, &mutated).unwrap();
            assert_ne!(
                d1, d_mutated,
                "digest must change on candidate mutation for case {case_idx}"
            );
        }
    }

    #[test]
    fn engine_analyze_delegates_to_adapter_and_emits_completion_event() {
        let root = temp_workspace("engine-analyze");
        let profile = test_profile(&root);
        let mut policy = SafetyPolicy::default_for(&profile);
        policy.allow_host_bridge = true;

        let expected = AnalyzeReport {
            schema_version: CURRENT_SCHEMA_VERSION,
            root: root.clone(),
            total_bytes: 4096,
            total_files: 3,
            skipped_entries: 1,
            top_entries: vec![DiskUsageNode {
                path: root.join("cache"),
                bytes: 3072,
                file_count: 2,
                dir_count: 1,
                is_dir: true,
            }],
        };

        let mut platform = MockPlatform::new(profile, HashMap::new());
        platform.analyze_report = Some(expected.clone());

        let engine = DefaultCleanerEngine::with_policy(
            platform,
            MockRules { rules: Vec::new() },
            QuarantineManager::new(root.join(".sweeprs-quarantine")).unwrap(),
            policy.clone(),
        );

        let sink = VecSink::new();
        let report = engine
            .analyze(
                &AnalyzeRequest {
                    root: root.clone(),
                    ..AnalyzeRequest::default()
                },
                &sink,
            )
            .unwrap();

        assert_eq!(report, expected);
        assert_eq!(
            engine
                .platform()
                .seen_analyze_policies
                .lock()
                .unwrap()
                .as_slice(),
            &[policy]
        );
        assert_eq!(
            sink.events(),
            vec![EngineEvent::DiskAnalysisCompleted {
                root: root.clone(),
                total_bytes: 4096,
                total_files: 3,
                entry_count: 1,
            }]
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn default_platform_adapter_analyze_disk_returns_unimplemented_error() {
        struct BareAdapter;
        impl PlatformAdapter for BareAdapter {
            fn detect_profile(&self) -> Result<TargetProfile> {
                unreachable!()
            }

            fn resolve_paths(
                &self,
                _profile: &TargetProfile,
                _rule: &RuleDefinition,
                _include_hidden: bool,
            ) -> Result<Vec<PathBuf>> {
                unreachable!()
            }
        }

        let profile = test_profile(Path::new("/tmp"));
        let policy = SafetyPolicy::default_for(&profile);
        let err = BareAdapter
            .analyze_disk(&AnalyzeRequest::default(), &profile, &policy)
            .unwrap_err();
        assert!(matches!(err, CoreError::InvalidArgument(_)));
    }
}
