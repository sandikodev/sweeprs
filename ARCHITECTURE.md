# Architecture

`sweeprs` is structured around a **hexagonal (ports-and-adapters) architecture** with **sync-first execution**. Every user-facing or agent-facing surface—CLI, MCP server, TUI, and Native Desktop GUI (`apps/sweeprs-gui` via `sweeprs-gui-core`)—drives the exact same policy-gated domain core in `crates/sweeprs-core` and shares one universal configuration (`SweeprsConfig` / `config.toml`).

---

## 1. Dependency Direction & Workspace Boundaries

`crates/sweeprs-core` sits at the center of the workspace, declares `#![forbid(unsafe_code)]`, and **must never depend on** `sweeprs-rules`, `sweeprs-platform`, `sweeprs-mcp`, `sweeprs-cli`, `sweeprs-tui`, or `sweeprs-gui-core`. It also contains **zero vendor, OS, distro, or platform tool names**.

```text
+-------------------------------------------------------------------------+
|                         Driving Adapters (Inbound)                      |
|   crates/sweeprs-cli        crates/sweeprs-mcp       crates/sweeprs-tui |
|   (clap + JSONL/text)       (MCP JSON-RPC tools)     (Interactive TUI)  |
+-------------------+-------------------+-----------------------+---------+
                    |                   |                       |
                    v                   v                       v
+-------------------------------------------------------------------------+
|              crates/sweeprs-core (Vendor-Free Domain, forbid unsafe)    |
|  - CleanerEngine / DefaultCleanerEngine<P, R>                           |
|  - SafetyPolicy / TargetProfile / BoundaryPosture / PrivilegeLevel      |
|  - RiskTier / TargetKind / ExecutionMode / CleanupFilter                |
|  - ExecutionPlan (plan_digest SHA-256) / ApplyRequest / ExecutionReport |
|  - QuarantineManager / QuarantineEntry (stage, restore, purge, prune)   |
|  - EngineEvent / EventSink (NoopSink, VecSink)                          |
|  - Ports (Traits): PlatformAdapter, RuleProvider, CleanerEngine         |
+-------------------+-----------------------------------+-----------------+
                    ^                                   ^
                    | implements                        | implements
+-------------------+-----------------+   +-------------+-----------------+
|   crates/sweeprs-platform           |   |   crates/sweeprs-rules        |
|   (Driven Adapter: Target & FS)     |   |   (Driven Adapter: TOML Rules)|
|   - TargetProfile detection         |   |   - rules/**/*.toml loader    |
|   - authorize_path boundary guards  |   |   - Static safety validation  |
|   - Filtered measure/quarantine/del |   |   - RuleProvider impl         |
+-------------------------------------+   +-------------------------------+
```

```mermaid
flowchart LR
    CLI["sweeprs-cli"] --> Core["sweeprs-core"]
    MCP["sweeprs-mcp"] --> Core
    TUI["sweeprs-tui"] --> Core

    Platform["sweeprs-platform"] -->|implements PlatformAdapter| Core
    Rules["sweeprs-rules"] -->|implements RuleProvider| Core

    Platform -.->|probes, authorizes & mutates| Host["Host / Guest / Sandbox FS"]
    Rules -.->|parses & validates| TOML["rules/**/*.toml + rule.schema.json"]
```

### Dependency & Crate Rules
- **Sync-first & lean:** No `tokio` or async runtime across the workspace, enforced by [deny.toml](deny.toml) and CI (`supply-chain` + `vendor-free-core-check`). Filesystem inspection, hashing (`sha2`), serialization (`serde`, `serde_json`, `toml`), and error handling (`thiserror`) remain synchronous and predictable.
- **CLI-only argument parsing:** `clap` is confined strictly to `crates/sweeprs-cli`.
- **Single frontend composition root:** Every frontend builds its engine exclusively via `sweeprs_platform::runtime::HostOptions` (`build_host_runtime_for_target_with_options` / `build_host_engine_with_options`); engine-build error mapping (`platform_error_for_engine_error`) also lives there. Frontends never re-implement builders, config discovery, or `default_quarantine_dir` (see [ADR 0006](docs/adr/0006-frontend-composition-and-modularity.md)). `sweeprs-cli` may depend on `sweeprs-mcp` for the `McpServer` transport type only (`sweeprs mcp serve`), never for engine wiring.
- **Frontend modularity budget:** Production frontend modules target ~300–500 lines with one responsibility per file (CLI `output/{profile,targets,rules,plan,quarantine,analyze}.rs` + `commands.rs` handlers, MCP `server/tools.rs` per-tool handlers, TUI `model`/`render`/`host`/`command`, GUI app `state/{actions,worker_events,app}.rs`); large test suites live in sibling `tests.rs` files. `clap` stays confined to `sweeprs-cli` — the TUI binary keeps its zero-dependency manual parser by design.
- **Single source of domain truth:** All cross-crate DTOs (`schema_version = CURRENT_SCHEMA_VERSION = 1` on `SweeprsConfig`, `ExecutionPlan`, `ExecutionReport`, `QuarantineEntry`), error types (`CoreError`, `Result<T>`), policies, `format_bytes`, and trait ports live in `sweeprs-core`. OS config discovery (`config.toml` + legacy `policy.toml` fallback) and shared runtime/engine wiring live in `sweeprs-platform`.
- **Vendor-free core invariant:** Enforced in CI by `vendor-free-core-check` in [.github/workflows/ci.yml](.github/workflows/ci.yml).
- **Architecture Decision Records:** Design rationale is captured in [0001-vendor-free-core-and-sync-first-sdk.md](docs/adr/0001-vendor-free-core-and-sync-first-sdk.md), [0002-two-phase-digest-and-quarantine-by-default.md](docs/adr/0002-two-phase-digest-and-quarantine-by-default.md), [0003-symmetric-filtering-and-kernel-nofollow.md](docs/adr/0003-symmetric-filtering-and-kernel-nofollow.md), [0004-tui-line-buffered-console.md](docs/adr/0004-tui-line-buffered-console.md), [0005-shizuku-advisory-only.md](docs/adr/0005-shizuku-advisory-only.md), [0006-frontend-composition-and-modularity.md](docs/adr/0006-frontend-composition-and-modularity.md), and [0007-canonical-category-taxonomy.md](docs/adr/0007-canonical-category-taxonomy.md).

---

## 2. Core Domain Contract (`crates/sweeprs-core`)

### 2.1 Vendor-Free Environment Modeling (`TargetProfile`)

Before rules are filtered or paths resolved, `PlatformAdapter::detect_profile()` constructs a vendor-neutral `TargetProfile`:

- `PrivilegeLevel`: `ScopedSandbox | User | Elevated | Root` (`satisfies(self, required: PrivilegeLevel) -> bool`)
  - `ScopedSandbox` satisfies both `ScopedSandbox` and `User`-scoped rules (subject to `sandbox_compatible`), while refusing `Elevated` and `Root`.
- `BoundaryPosture`: `DirectHost | IsolatedGuest | ScopedSandbox | Container | PrivilegedOverride` (`is_isolated(self) -> bool`)
  - `is_isolated()` returns `true` for `IsolatedGuest`, `ScopedSandbox`, and `Container`.
- `TargetProfile` fields:
  - `target_id: String` (e.g., adapter-supplied `"linux"`, `"mac_os"`, `"android"`, `"windows_native"`, `"windows_wsl"`, or synthetic `"unix_host"`, `"sandbox_target"`, `"guest_target"`)
  - `family_tags: Vec<String>` (e.g., upstream family tags such as `"debian"`, `"ubuntu"`, `"arch"`, `"fedora"`, `"alpine"`)
  - `abi: String` (e.g., `"gnu"`, `"musl"`, `"bionic"`, `"msvc"`, `"system"`, `"unknown"`)
  - `init_system: Option<String>`
  - `is_immutable: bool`
  - `privilege: PrivilegeLevel`
  - `boundary: BoundaryPosture`
  - `arch: String`
  - `home_dir: PathBuf`, `temp_dir: PathBuf`, `cache_dir: PathBuf`
  - `confined_roots: Vec<PathBuf>` (explicit sandbox root boundaries enforced when `SafetyPolicy.enforce_confined_roots` is `true`)
  - `denied_prefixes: Vec<PathBuf>` (adapter-supplied hard-denied path prefixes such as privacy-restricted or system directories)
  - `attributes: BTreeMap<String, String>` (adapter metadata, e.g. `host_bridge_prefixes` for `IsolatedGuest` bridge blocking, guest distro hints, or sandbox prefix metadata)

This vendor-free representation lets `sweeprs-core` enforce universal boundary and isolation invariants without embedding OS-specific enums or fields.

### 2.2 Declarative Rule Model & Symmetric `CleanupFilter`

Rules describe *what* may be cleaned and under *which* environment constraints:

- **Identity & Ownership:** `id`, `title`, `description`, `maintainers: Vec<String>`, `verification_notes: String`
- **Targeting Filters:**
  - `target_ids: Vec<String>` (`#[serde(default, alias = "platforms")]`)
  - `family_tags: Vec<String>` (`#[serde(default, alias = "distro_families")]`)
  - `abi_allowlist: Vec<String>` (`#[serde(default, alias = "libc_allowlist")]`)
- **Security & Boundary Constraints:**
  - `requires_privilege: PrivilegeLevel`
  - `sandbox_compatible: bool`
  - `risk_tier: RiskTier` (`Safe < Moderate < Caution < Destructive`)
  - `target_kind: TargetKind` (`Cache`, `Temp`, `Log`, `BuildArtifact`, `PackageCache`, `BrowserCache`, `ContainerArtifact`, `MaintenanceAdvisory` with `#[serde(alias = "vhd_maintenance")]`, `OrphanData`)
- **Path & Safety Semantics:**
  - `paths: Vec<String>`, `exclude_globs: Vec<String>`, `min_age_hours: Option<u64>`, `reversible: bool`, `advisory_only: bool`
- **Symmetric Scope Filter (`CleanupFilter`):**
  - `CleanupFilter { exclude_globs: Vec<String>, min_age_hours: Option<u64>, include_hidden: bool }`
  - Carried on every `CleanupCandidate` (`candidate.filter`) so the exact filter evaluated during `scan` (`measure_path`) is enforced identically during `apply` (`quarantine_path` / `delete_path`).

### 2.3 Ports (`Traits`) & Engine Composition

`sweeprs-core` defines three primary trait ports:
- `PlatformAdapter`:
  - `detect_profile(&self) -> Result<TargetProfile>`
  - `authorize_path(&self, path: &Path, profile: &TargetProfile, policy: &SafetyPolicy) -> Result<()>` (default no-op; overridden by `sweeprs-platform` to enforce adapter-specific boundaries and reparse-point checks)
  - `resolve_paths(&self, profile: &TargetProfile, rule: &RuleDefinition, include_hidden: bool) -> Result<Vec<PathBuf>>`
  - `measure_path(&self, path: &Path, filter: &CleanupFilter) -> Result<(u64, u64)>`
  - `quarantine_path(&self, src: &Path, staged_dest: &Path, filter: &CleanupFilter, profile: &TargetProfile) -> Result<u64>`
  - `delete_path(&self, path: &Path, filter: &CleanupFilter, profile: &TargetProfile) -> Result<u64>`
  - `available_space(&self, path: &Path) -> Result<Option<u64>>` (Unix `statvfs(2)` free-space query for quarantine headroom gating)
  - `acquire_lock(&self, lock_path: &Path) -> Result<Option<LockGuard>>` (non-blocking `flock(LOCK_EX | LOCK_NB)` on Unix, exclusive `create_new(true)` on Windows)
- `RuleProvider`: Supplies validated `RuleDefinition` collections via `load_rules(&self) -> Result<Vec<RuleDefinition>>` (`PackMetadata.schema_version >= 1`).
- `CleanerEngine`: High-level orchestration surface (`profile`, `list_rules`, `scan`, `apply`) exposed to CLI, MCP, and TUI frontends.

`DefaultCleanerEngine<P, R>` (`P: PlatformAdapter`, `R: RuleProvider`) wires rule evaluation, `SafetyPolicy` + `authorize_path` checks, `plan_digest` hashing, `QuarantineManager` staging, and `EventSink` emission into a single deterministic pipeline.

---

## 3. Two-Phase Execution & `ExecutionPlan` Digest Verification

`sweeprs` never combines discovery and deletion into an unverified single step.

### Phase A: Plan Generation (`AnalyzeOnly`)
1. Caller submits `ScanRequest { rule_ids, categories, max_risk_tier, include_hidden }`.
2. `DefaultCleanerEngine` queries `PlatformAdapter::detect_profile` for `TargetProfile`, derives `effective_policy(&profile)`, and queries `RuleProvider::load_rules`.
3. Rules incompatible with the host (`target_ids`, `family_tags`, `abi_allowlist`, `requires_privilege`, `sandbox_compatible`, or `risk_tier > effective_max_risk`) are recorded in `SkippedRule { rule_id, reason }`.
4. **Advisory Visibility:** Rules marked `advisory_only: true` (including `TargetKind::MaintenanceAdvisory`) ARE evaluated during `scan` and emitted as `CleanupCandidate` entries with `advisory_only: true` (using `validate_candidate_for_scan` + `authorize_path`), surfacing footprint and guidance to operators and agents rather than hiding them in `skipped_rules`.
5. Each matched path is measured via `platform.measure_path(&path, &filter)` and recorded as `CleanupCandidate { id, rule_id, path, estimated_bytes, file_count, risk_tier, target_kind, reason, reversible, advisory_only, filter }`.
6. The engine produces an `ExecutionPlan { schema_version, plan_id, plan_digest, created_at_unix, profile, max_risk_tier, candidates, total_estimated_bytes, skipped_rules }`.

### Deterministic `plan_digest` & TOCTOU Protection
`plan_digest` is a canonical `sha256:<hex>` digest (`compute_plan_digest(profile, max_risk_tier, candidates)`) over the normalized plan contents.

When a human or AI agent invokes execution, it must supply:
```rust
ApplyRequest {
    plan,
    expected_digest,
    mode, // AnalyzeOnly | Quarantine | PermanentDelete
}
```
Before any filesystem mutation:
1. The engine verifies `request.expected_digest == request.plan.plan_digest` and recomputes `compute_plan_digest(...)`; any mismatch fails immediately with `CoreError::DigestMismatch`.
2. It verifies the active `TargetProfile` still matches `request.plan.profile` (`CoreError::ProfileMismatch` on drift).
3. For `Quarantine` and `PermanentDelete`, the engine acquires an exclusive advisory lock via `self.platform.acquire_lock(&quarantine_root.join(".sweeprs.lock"))` (skipped for `AnalyzeOnly`).
4. For each `CleanupCandidate`:
   - `advisory_only` candidates and `TargetKind::MaintenanceAdvisory` targets are rejected with `OutcomeStatus::BlockedByPolicy`.
   - `SafetyPolicy::validate_candidate(&candidate, &active_profile)` and `self.platform.authorize_path(&candidate.path, &active_profile, &policy)` are enforced.
   - `ExecutionMode::AnalyzeOnly` returns `OutcomeStatus::Skipped` without touching disk.
   - `SafetyPolicy::validate_execution_mode(&candidate, mode)` gates `PermanentDelete`.
   - Cumulative reclaimed/projected bytes are checked against `policy.max_bytes_per_run`; any candidate pushing the run over the cap yields `OutcomeStatus::BlockedByPolicy`.
   - Before `ExecutionMode::Quarantine`, `self.platform.available_space(quarantine_root)` is checked to ensure `candidate.estimated_bytes + policy.min_free_headroom_bytes` remains available; otherwise the candidate yields `OutcomeStatus::BlockedByPolicy`.
   - Mutations invoke `platform.quarantine_path(..., &candidate.filter, &active_profile)` (via `QuarantineManager::stage_with`) or `platform.delete_path(..., &candidate.filter, &active_profile)` so `exclude_globs`, `min_age_hours`, and `include_hidden` are applied identically to `scan`.
5. Every candidate produces an `ExecutionOutcome { candidate_id, path, rule_id, status, bytes_reclaimed, quarantine_entry_id, detail }` with `OutcomeStatus` (`Quarantined`, `Deleted`, `BlockedByPolicy`, `Skipped`, `Failed`), aggregated into a versioned `ExecutionReport` (`schema_version = CURRENT_SCHEMA_VERSION`).

---

## 4. `SafetyPolicy` & Filesystem Boundary Guards

`SafetyPolicy::default_for(&TargetProfile)` establishes baseline guardrails tailored to the detected runtime:

| Field | Default (`DirectHost` / Isolated) | Default (`PrivilegedOverride`) | Purpose |
| :--- | :--- | :--- | :--- |
| `max_risk_tier` | `RiskTier::Caution` | `RiskTier::Safe` | Upper `RiskTier` bound enforced on both `scan` and `apply`. |
| `max_bytes_per_run` | `10 GiB` (`DEFAULT_MAX_BYTES_PER_RUN`) | `10 GiB` | Cumulative per-apply byte budget cap (`BlockedByPolicy` if exceeded). |
| `min_free_headroom_bytes` | `64 MiB` (`DEFAULT_MIN_FREE_HEADROOM_BYTES`) | `64 MiB` | Minimum free space preserved on the quarantine volume (`BlockedByPolicy` if insufficient). |
| `require_quarantine_for_destructive` | `true` | `true` | Blocks direct `PermanentDelete` for `Destructive` or `reversible == false` candidates. |
| `allow_permanent_delete` | `true` | `false` | Controls whether `ExecutionMode::PermanentDelete` is allowed at all. |
| `allow_symlinks` | `false` | `false` | Enforces `check_symlink_safety` and scoped ancestor link checks. |
| `allow_privileged_override` | `false` | `false` | When `false` under `BoundaryPosture::PrivilegedOverride`, restricts mutations to `Safe` targets under user roots. |
| `allow_host_bridge` | `false` | `false` | Under `BoundaryPosture::IsolatedGuest`, blocks paths matching `profile.attributes["host_bridge_prefixes"]` (such as `/mnt/<drive>`). |
| `enforce_immutable_protection` | `true` | `true` | Blocks system roots (`/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/ostree`, `/nix/store`, `/sysroot`) when `profile.is_immutable == true`. |
| `enforce_confined_roots` | `true` | `true` | Confines candidates inside `profile.confined_roots` (or user roots under `BoundaryPosture::ScopedSandbox`). |
| `protected_prefixes` | System roots, `.ssh`, `.gnupg`, `profile.denied_prefixes` | Same | Hard-denied paths checked alongside exact protected roots (`/`, `/home`, `/Users`, `/tmp`, `/var`, drive roots, `home_dir`, `temp_dir`, `cache_dir`). |

`sweeprs-platform` additionally implements:
- `PlatformAdapter::authorize_path` to enforce adapter-specific boundaries (NTFS `FILE_ATTRIBUTE_REPARSE_POINT` / junction rejection, macOS TCC/SIP guards, Termux `$PREFIX` scoping, WSL `/mnt/<drive>` DrvFS isolation, and immutable root protection) using a single shared `collect_matching_entries` traversal for `measure_path`, `quarantine_path`, and `delete_path`.
- Unix kernel-level safe filesystem primitives (`crates/sweeprs-platform/src/unix_fs.rs`): `O_NOFOLLOW` / `openat(2)` / `fstatat(..., AT_SYMLINK_NOFOLLOW)` / `unlinkat(2)` traversal with `st_dev` mount-boundary verification, `statvfs(2)` available-space probing, and non-blocking `flock(LOCK_EX | LOCK_NB)` locking.
- Shared system inspection & duplicate scanning (`crates/sweeprs-platform/src/duplicates.rs`, `crates/sweeprs-platform/src/inspector.rs`): boundary-safe SHA-256 duplicate detection (`scan_duplicates`) and read-only startup/installed-app/running-browser inspection shared across CLI and GUI (`sweeprs-gui-core`).
- Android capability probe abstraction (`crates/sweeprs-platform/src/android.rs`): `CommandRunner`, `AndroidTransport` (`TermuxLocal`, `AdbHostBridge { serial }`, advisory `ShizukuBridge`), and `AdbBridge` executing strictly allowlisted read-only probes (`getprop <key>`, `pm path <package>`) without shell interpolation.

---

## 5. Quarantine Staging, Manifest Restore & Pruning

To make cleanup recoverable by default, `ExecutionMode::Quarantine` delegates to `QuarantineManager`:

1. **Staging Area & Optional Budget:**
   - `QuarantineManager::new(root)` or `QuarantineManager::new_with_budget(root, max_total_bytes)` manages `manifests/` and `staging/` subdirectories.
   - `total_staged_bytes()` sums staged manifests and rejects incoming entries if `max_total_bytes` would be exceeded.
   - `stage_with(original_path, rule_id, estimated_bytes, stage_fn)` delegates filtered staging to `PlatformAdapter::quarantine_path` (preserving non-matching files in shared or filtered directories).
2. **Atomic Manifest Recording (`QuarantineEntry`):**
   - Manifests are written atomically (temp file -> `sync_all` -> `rename`), rolling back staged payloads if manifest persistence fails.
   - Fields: `schema_version`, `entry_id`, `original_path`, `staged_path`, `rule_id`, `bytes`, `quarantined_at_unix`.
3. **Restore, Purge, & TTL Pruning Lifecycle:**
   - `list(rule_id: Option<&str>)`: Lists persisted entries sorted by timestamp and `entry_id`.
   - `restore(entry_id, overwrite)`: Supports both whole-target restores and **directory-tree merge restores** (merging staged files back into an existing directory such as `/tmp` without deleting unrelated files). When `overwrite == false`, colliding leaf files or incompatible object types return `CoreError::QuarantineConflict`.
   - `purge(entry_id)` / `purge_all()`: Permanently deletes staged payloads and manifests.
   - `prune_expired(max_age_secs)` (`quarantine prune`): Purges all entries whose age (`now - quarantined_at_unix`) is at least `max_age_secs`.

---

## 6. Event Streaming (`EngineEvent` & `EventSink`)

All long-running or multi-step engine operations emit structured `EngineEvent` values through an `EventSink` trait:

- `NoopSink`: Zero-overhead sink for embedded library calls or quiet unit tests.
- `VecSink`: In-memory event collector for deterministic assertions, MCP response bundling, and audit logs.
- **Frontend Adapters:**
  - `sweeprs-cli` renders human progress lines or line-delimited JSON (`--output json` / `--output jsonl`) directly from `EngineEvent`.
  - `sweeprs-tui` (`TuiViewModel`, `TuiEventConsumer`, `TuiHost`, `TerminalRenderer`) subscribes to `EngineEvent` streams to update candidate tables, policy warnings, and progress gauges without embedding business logic, offering both `PlainTextRenderer` (`--plain` / `NO_COLOR` / non-TTY) and pure-Rust VT100 `AnsiRenderer` (`--ansi` / TTY).
  - `sweeprs-mcp` translates engine progress and final `ExecutionReport` payloads into structured MCP tool results for autonomous agents.
