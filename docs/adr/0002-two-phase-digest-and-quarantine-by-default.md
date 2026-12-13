# ADR 0002: Two-Phase Digest Binding and Quarantine-by-Default Lifecycle

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

Autonomous AI agents and automated CLI/TUI workflows must never perform blind filesystem deletions or apply stale, tampered, or cross-host plans. In addition, staging large cleanups without disk-headroom checks, concurrency locking, or TTL pruning risks filling disks or corrupting the quarantine index.

## Decision

1. **Two-Phase Plan & SHA-256 Digest Binding:**
   - `CleanerEngine::scan` runs analyze-only discovery and emits a versioned `ExecutionPlan` (`schema_version = CURRENT_SCHEMA_VERSION`) containing a deterministic SHA-256 `plan_digest` (`compute_plan_digest(profile, max_risk_tier, candidates)`).
   - `advisory_only` rules and `TargetKind::MaintenanceAdvisory` targets are surfaced in `ExecutionPlan.candidates` for operator visibility and blocked with `OutcomeStatus::BlockedByPolicy` during `apply`.
   - `CleanerEngine::apply` requires `ApplyRequest { plan, expected_digest, mode }`. Before mutating anything, `DefaultCleanerEngine` verifies `expected_digest == plan.plan_digest`, recomputes `compute_plan_digest`, verifies `TargetProfile` compatibility, and re-enforces `SafetyPolicy` + `PlatformAdapter::authorize_path` + `max_bytes_per_run`.
2. **Concurrency Locking & Disk Headroom:**
   - Mutating `apply` modes (`Quarantine`, `PermanentDelete`) acquire an exclusive lock at `<quarantine_root>/.sweeprs.lock` via `PlatformAdapter::acquire_lock` (`LockGuard`, skipped in `AnalyzeOnly`), implemented with non-blocking `flock(LOCK_EX | LOCK_NB)` on Unix and `create_new(true)` on Windows.
   - Before `Quarantine` staging, `DefaultCleanerEngine` queries `PlatformAdapter::available_space` (Unix `statvfs(2)`) and blocks candidates that would drop free space below `SafetyPolicy.min_free_headroom_bytes` (64 MiB default).
3. **Quarantine-by-Default & Recoverable Lifecycle:**
   - `ExecutionMode::Quarantine` stages payloads under `QuarantineManager` with optional byte budgets (`new_with_budget`), atomic JSON manifests (`temp -> sync_all -> rename`, `schema_version = 1`), directory-tree merge `restore`, `purge`, and TTL `prune_expired` (`quarantine prune` / `quarantine_prune`).
   - `ExecutionMode::PermanentDelete` requires explicit opt-in and is blocked for `Destructive` or `reversible == false` candidates when `SafetyPolicy::require_quarantine_for_destructive` is enabled.

## Consequences

- **Positive:** Tampered, stale, or cross-host plans fail closed before touching disk; concurrent runs cannot race on quarantine manifests; staged removals remain recoverable until pruned; volume exhaustion during quarantine is prevented.
- **Trade-off:** Callers must persist or pass the serialized `ExecutionPlan` and `plan_digest` between `scan` and `apply`, and cross-filesystem quarantine requires temporary space equal to the staged candidate plus headroom.

## Verification

- `crates/sweeprs-core` unit tests verify `plan_digest` stability/sensitivity across randomized plans, `DigestMismatch` and `ProfileMismatch` rejection, `acquire_lock` contention and `AnalyzeOnly` lock bypass, `min_free_headroom_bytes` blocking, and `QuarantineManager` budget, merge-restore, and `prune_expired` round-trips.
- `crates/sweeprs-cli/tests/e2e_cli_mcp.rs` and `.github/workflows/ci.yml` (`container-conformance`) exercise `scan` -> `apply --mode quarantine` -> `quarantine restore` end-to-end.
