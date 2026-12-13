# Security Policy

`sweeprs` performs filesystem inspection, quarantine staging, and deletion across host, isolated guest, container, and sandboxed environments. Security and blast-radius containment are foundational invariants of `sweeprs-core` (`SafetyPolicy`, `QuarantineManager`, `DefaultCleanerEngine`) and `sweeprs-platform`.

---

## 1. Security Architecture Invariants

1. **Plan-Before-Apply (`AnalyzeOnly` Default)**: Scanning produces an immutable `ExecutionPlan` containing a cryptographic `plan_digest` (SHA-256 via `sha2`). `ApplyRequest` MUST supply a matching `expected_digest` and match the active `TargetProfile`, preventing stale, cross-host, or tampered plans from executing.
2. **Quarantine Before Permanent Deletion**: `ExecutionMode::Quarantine` moves eligible targets into managed staging (`QuarantineEntry` via `QuarantineManager` with atomic manifest writes and optional byte budgets) before `ExecutionMode::PermanentDelete` is ever considered.
3. **Policy & Adapter Authorization Override Caller Intent**: `SafetyPolicy::default_for(&TargetProfile)`, `SafetyPolicy::validate_candidate(&CleanupCandidate, &TargetProfile)`, `SafetyPolicy::validate_execution_mode`, `SafetyPolicy.max_bytes_per_run`, and `PlatformAdapter::authorize_path` enforce boundaries regardless of CLI flags, TOML rule text, or MCP tool arguments.
4. **Symmetric `scan` / `apply` Scope Enforcement**: `CleanupFilter` (`exclude_globs`, `min_age_hours`, `include_hidden`) is captured on each `CleanupCandidate` during `scan` and passed identically to `quarantine_path` and `delete_path` during `apply`.
5. **Declarative Rules Only**: Rule packs (`rules/**/*.toml`) are pure data (`RuleDefinition`). `sweeprs` never executes embedded shell scripts from rule files.
6. **Memory-Safe, Vendor-Free Core**: `crates/sweeprs-core` declares `#![forbid(unsafe_code)]` and contains zero OS/vendor-specific shortcuts.

---

## 2. Threat Model & Mitigations

### 2.1 Accidental Deletion & Blast Radius
- **Threat**: Overly broad glob patterns, missing age thresholds, runaway byte deletions, or high-risk rules deleting user source code, active service state, or OS files.
- **Mitigations**:
  - Strict `RiskTier` classification (`Safe < Moderate < Caution < Destructive`) coupled with `ScanRequest.max_risk_tier` and `SafetyPolicy.max_risk_tier` caps.
  - Cumulative per-run byte cap (`SafetyPolicy.max_bytes_per_run`, default `10 GiB`); candidates exceeding the remaining budget fail with `OutcomeStatus::BlockedByPolicy`.
  - Mandatory `exclude_globs` on non-advisory rules to protect lockfiles, sockets, WAL journals, and `.git` repositories, enforced identically during `apply` via `CleanupCandidate.filter`.
  - `min_age_hours` guards for active temporary/log paths, also enforced symmetrically during `apply`.
  - `advisory_only = true` and `TargetKind::MaintenanceAdvisory` (aliasing legacy `vhd_maintenance`): surfaced as `advisory_only: true` candidates during `scan` for visibility, and unconditionally blocked (`OutcomeStatus::BlockedByPolicy`) during `apply`.
  - Immutable OS protection (`TargetProfile.is_immutable` + `SafetyPolicy.enforce_immutable_protection` blocks `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/ostree`, `/nix/store`, `/sysroot`).
  - `TargetProfile.denied_prefixes` (including macOS TCC directories such as `~/Library/Mail`, Photos, `Messages`, `Safari`) enforced in `SafetyPolicy::is_protected_path` and `PlatformAdapter::authorize_path`.

### 2.2 Prompt Injection via MCP (`sweeprs-mcp`) and File Metadata
- **Threat**: An untrusted filename, directory name, log line, or repository README contains adversarial prompt instructions attempting to coerce an AI agent using `sweeprs-mcp` into switching to `ExecutionMode::PermanentDelete`, raising `max_risk_tier` to `Destructive`, or targeting sensitive directories (`~/.ssh`, `/etc`, `/mnt/c`).
- **Mitigations**:
  - `sweeprs-mcp` enforces server-side `SafetyPolicy` limits and `PlatformAdapter::authorize_path` independent of LLM tool arguments; policy rejections return `OutcomeStatus::BlockedByPolicy`.
  - Default MCP workflows operate in `AnalyzeOnly` or `Quarantine` modes; `PermanentDelete` cannot be silently escalated from unverified paths.
  - `ExecutionPlan` and `ApplyRequest` bind operations via `plan_digest` so an agent cannot mutate paths, filters, or risk tiers between plan inspection and execution.
  - Paths and reasons returned in `CleanupCandidate` / `ExecutionOutcome` are structured data fields, and skills (`skills/*/SKILL.md`) instruct agents to treat filesystem strings as untrusted data.

### 2.3 Symlink & TOCTOU (Time-of-Check to Time-of-Use) Attacks
- **Threat**: On multi-user systems or shared temp directories (`/tmp`, `/var/tmp`), an attacker swaps a validated cache directory or file with a symbolic link pointing to `/etc/shadow` or `~/.ssh/authorized_keys` between `scan` and `apply`.
- **Mitigations**:
  - `SafetyPolicy::check_symlink_safety` and scoped ancestor checks inspect `symlink_metadata` across the target and every ancestor inside user/confined roots without following symlinks (`allow_symlinks = false` by default).
  - `PlatformAdapter` refuses symlink targets and skips nested symlinks during `measure_path`, `quarantine_path`, and `delete_path`, and skips Unix cross-mount entries (`dev()` check).
  - Re-validation occurs at `apply()` time alongside `plan_digest` verification; unexpected type changes or symlink replacements yield `OutcomeStatus::BlockedByPolicy` or `OutcomeStatus::Failed`.

### 2.4 NTFS Junction & Reparse-Point Traversal (`windows_native`)
- **Threat**: Malicious or system-created NTFS junctions, directory symlinks, or mount points (`FILE_ATTRIBUTE_REPARSE_POINT`) inside `%TEMP%` or `%LOCALAPPDATA%` redirect recursive cleanup into `C:\Windows\System32`, OneDrive cloud files, or user profile folders.
- **Mitigations**:
  - `sweeprs-platform` inspects `FILE_ATTRIBUTE_REPARSE_POINT` and `symlink_metadata` on every path segment, ancestor, and directory entry before descent, staging, or removal.
  - Reparse points are **never traversed**; candidates resolving through or containing unexpected junctions are rejected (`OutcomeStatus::BlockedByPolicy`).
  - Machine-wide caches require `PrivilegeLevel::Elevated` and are skipped under standard `PrivilegeLevel::User`.

### 2.5 Isolated Guest Host-Bridge Escape (`windows_wsl` / `BoundaryPosture::IsolatedGuest`)
- **Threat**: A rule, compromised project cache, or agent running inside an isolated guest (such as WSL) attempts to escape guest isolation via `/mnt/c`, `/mnt/<drive>`, or interop binaries (`powershell.exe`, `cmd.exe`, `wsl.exe`) to delete or tamper with host files.
- **Mitigations**:
  - `sweeprs-platform` sets `BoundaryPosture::IsolatedGuest` and populates `TargetProfile.attributes["host_bridge_prefixes"]` (covering `/mnt/a`..`/mnt/z`, `/mnt/wsl`, `/mnt/wslg`) plus `denied_prefixes`.
  - `SafetyPolicy::default_for` enforces `allow_host_bridge = false` by default, blocking any candidate under declared host-bridge prefixes (`OutcomeStatus::BlockedByPolicy`) in both `SafetyPolicy` and `PlatformAdapter::authorize_path`.
  - `sweeprs` never invokes host executables over interop; `ext4.vhdx` compaction is surfaced strictly as `advisory_only = true` (`TargetKind::MaintenanceAdvisory`).

### 2.6 Sandboxed & Privileged-Override Escalation (`android` / `ScopedSandbox` / `PrivilegedOverride`)
- **Threat**: Running cleanup outside an app sandbox or with elevated root overrides (`su`/Magisk) risks corrupting `/system`, `/vendor`, or other apps' `/data/data` directories.
- **Mitigations**:
  - Default Termux execution uses `BoundaryPosture::ScopedSandbox` (`PrivilegeLevel::ScopedSandbox`) with `TargetProfile.confined_roots` restricted to `$PREFIX` and `$HOME`, enforced by `SafetyPolicy.enforce_confined_roots = true`.
  - When privileged override conditions (`BoundaryPosture::PrivilegedOverride`) are detected, `SafetyPolicy::default_for` sets `allow_privileged_override = false`, `allow_permanent_delete = false`, and `max_risk_tier = RiskTier::Safe`, restricting execution to `Safe` user-root targets unless explicitly overridden.

---

## 3. Supported Versions

Security fixes are prioritized for the latest release branch and `main` (Rust Edition 2021, MSRV 1.78+).

---

## 4. Reporting a Vulnerability

**Please do NOT open a public GitHub issue for unpatched security vulnerabilities.**

### How to Report
1. Use **GitHub Security Advisories** ("Report a vulnerability" in the repository's **Security** tab) to send a private report directly to the maintainers.
2. If private advisories are unavailable, contact the project maintainers privately via the security contact listed in the repository metadata/maintainers list.

### What to Include
- Affected crate(s) or rule pack (e.g., `sweeprs-core`, `sweeprs-platform`, `sweeprs-mcp`, `rules/windows/native.toml`).
- Target `TargetProfile` (`target_id`, `abi`, `boundary`, `privilege`, OS/distro version).
- Minimal reproduction steps, proof-of-concept input, or malformed `RuleDefinition` / `ScanRequest`.
- Assessed impact (e.g., arbitrary file deletion outside allowed root, symlink/junction bypass, isolated-guest host-bridge escape, filter asymmetry, MCP policy bypass).

### Response & Disclosure Expectations
- **Acknowledgment**: Within **3 business days** of receipt.
- **Triage & Assessment**: Within **7 calendar days**, including severity assessment and affected scope.
- **Remediation & Coordinated Disclosure**: Maintainers will work with the reporter on a fix, regression test, and advisory publication timeline before public disclosure.
