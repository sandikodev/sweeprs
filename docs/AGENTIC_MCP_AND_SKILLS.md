# Agentic MCP Server & Skills Specification (`sweeprs`)

`sweeprs` is designed from the ground up to be **AI-Agent-Friendly**: instead of letting an AI assistant run risky `rm -rf` shell commands, `sweeprs-mcp` exposes the policy-gated `sweeprs-core` engine over the **Model Context Protocol (MCP)** via synchronous **stdio JSON-RPC 2.0**, paired with portable **`SKILL.md` playbooks** that enforce preview-first (`AnalyzeOnly`) and reversible (`Quarantine`) workflows.

## Quick Setup for AI Clients (Claude Desktop, Cursor, Windsurf, etc.)

<div align="center">
  <img src="../docs/assets/demo-mcp-agent.gif" alt="sweeprs AI Agent MCP workflow demo" width="760" />
</div>

Add `sweeprs` to your MCP client configuration (`mcpServers`):

```json
{
  "mcpServers": {
    "sweeprs": {
      "command": "sweeprs",
      "args": ["mcp", "serve"]
    }
  }
}
```

Optionally pass `--policy-file /path/to/policy.toml` in `args` to cap risk tiers, byte budgets, or protected paths for autonomous runs.

> **Implementation Alignment:** `crates/sweeprs-core`, `crates/sweeprs-platform`, `crates/sweeprs-rules`, `crates/sweeprs-mcp`, `crates/sweeprs-cli`, `crates/sweeprs-tui`, `crates/sweeprs-gui-core`, `apps/sweeprs-gui`, and [`schemas/rule.schema.json`](../schemas/rule.schema.json) implement `SweeprsConfig` (`config.toml`), `TargetProfile`, `BoundaryPosture`, `CleanupFilter`, `MaintenanceAdvisory`, `PolicyOverride` (`[policy]` or legacy `policy.toml` / `policy.json`), `AnalyzeReport` (`disk_analyze`), `schema_version = 1`, and `QuarantineManager::prune_expired` (`quarantine prune` / `quarantine_prune`).

---

## 1. Architecture & Transport (`sweeprs-mcp`)

### 1.1 Sync-First Stdio JSON-RPC 2.0

Consistent with the workspace design (no `tokio` runtime), `sweeprs-mcp` runs as a synchronous, single-process stdio server:

- **Framing:** Newline-delimited JSON-RPC 2.0 messages (`\n`-terminated UTF-8 JSON objects) on `stdin` (requests/notifications) and `stdout` (responses). Notifications (messages omitting `id`) receive no response.
- **Diagnostics:** Logs, traces, and `EngineEvent` diagnostics MUST be written exclusively to `stderr` so `stdout` remains strictly valid JSON-RPC 2.0.
- **Engine Wiring:** `sweeprs-mcp` is transport-only: it builds its `DefaultCleanerEngine<HostPlatformAdapter, TomlRuleProvider>` through the shared composition root `sweeprs_platform::runtime::HostOptions` (`McpServer::from_host_options`), which resolves `SafetyPolicy::default_for(&profile)` merged with any `PolicyOverride` and `--allow-host-bridge`, plus `QuarantineManager` (optionally bounded by `quarantine_max_total_bytes`). See [ADR 0006](adr/0006-frontend-composition-and-modularity.md).

### 1.2 Serialization Conventions

Payloads serialize `sweeprs_core` domain structs directly via `serde_json` using **`snake_case`** enum wire representations across MCP JSON and TOML rule packs:

| `sweeprs_core` Enum | Wire Values (`snake_case`) |
|---|---|
| `PrivilegeLevel` | `scoped_sandbox`, `user`, `elevated`, `root` |
| `BoundaryPosture` | `direct_host`, `isolated_guest`, `scoped_sandbox`, `container`, `privileged_override` |
| `RiskTier` | `safe`, `moderate`, `caution`, `destructive` *(Ord: `Safe < Moderate < Caution < Destructive`)* |
| `TargetKind` | `cache`, `temp`, `log`, `build_artifact`, `package_cache`, `browser_cache`, `container_artifact`, `maintenance_advisory` *(alias: `vhd_maintenance`)*, `orphan_data` |
| `ExecutionMode` | `analyze_only`, `quarantine`, `permanent_delete` |
| `OutcomeStatus` | `quarantined`, `deleted`, `blocked_by_policy`, `skipped`, `failed` |

### 1.3 MCP Initialization Handshake

Clients send `initialize`, then `notifications/initialized`. The `initialize` result advertises:

```json
{
  "protocolVersion": "2024-11-05",
  "capabilities": {
    "tools": { "listChanged": false },
    "resources": { "subscribe": false, "listChanged": false },
    "prompts": { "listChanged": false }
  },
  "serverInfo": { "name": "sweeprs-mcp", "version": "0.1.0" }
}
```

### 1.4 Universal Configuration (`config.toml`), `--config` / `--policy-file`, and `--allow-host-bridge`

Before serving JSON-RPC, `sweeprs mcp serve` resolves `SweeprsConfig`, `SafetyPolicy`, and `QuarantineManager` defaults via `sweeprs_platform::runtime::build_host_runtime_for_target`:

1. **Base Profile Defaults:** `SafetyPolicy::default_for(&profile)` from `PlatformDetector::new().detect_profile()`.
2. **Universal Config & Policy Discovery (`SweeprsConfig` / `PolicyOverride`):**
   - If `--config <PATH>` (or legacy `--policy-file <PATH>`) is passed, that TOML or JSON file is loaded strictly (`schema_version` must equal `1`).
   - Otherwise `sweeprs-platform` checks OS-native paths in priority order for `config.toml` / `config.json`, then falls back to legacy `policy.toml` / `policy.json`:
     - **Linux / WSL:** `$XDG_CONFIG_HOME/sweeprs/`, `~/.config/sweeprs/`, `/etc/sweeprs/`
     - **macOS:** `$XDG_CONFIG_HOME/sweeprs/`, `~/Library/Application Support/sweeprs/`, `~/.config/sweeprs/`, `/Library/Application Support/sweeprs/`, `/etc/sweeprs/`
     - **Android / Termux:** `$XDG_CONFIG_HOME/sweeprs/`, `~/.config/sweeprs/`, `$PREFIX/etc/sweeprs/`
     - **Windows Native:** `%APPDATA%\sweeprs\`, `%PROGRAMDATA%\sweeprs\`
   - Supported `PolicyOverride` fields (`policy.toml` / `policy.json`):
     `schema_version = 1` (required), `max_risk_tier`, `max_bytes_per_run`, `min_free_headroom_bytes`, `allow_permanent_delete`, `allow_host_bridge`, `allow_privileged_override`, `enforce_confined_roots`, `enforce_immutable_protection`, `extra_protected_prefixes`, `quarantine_dir`, `quarantine_max_total_bytes`.
3. **Host-Bridge Override (`--allow-host-bridge`):**
   - Global `--allow-host-bridge` (`sweeprs --allow-host-bridge mcp serve`) sets `policy.allow_host_bridge = true` and `PlatformDetector::with_wsl_host_bridge(true)` on top of any `policy.toml` override.
   - Under `BoundaryPosture::IsolatedGuest` (`windows_wsl`), this allows `/mnt/<drive>` paths while still enforcing hard `denied_prefixes` (`/mnt/wsl`, `/mnt/wslg`) and symlink/reparse checks.
   - Inspect the resolved policy anytime via the `sweeprs://policy/effective` MCP resource.

---

## 2. Two-Phase Safety Handshake & Rejection of Blind Deletes

**No AI agent or MCP client may perform a blind delete.** Raw paths or rule IDs cannot bypass planning:

1. **Cryptographic Plan Binding (`plan_digest`):** `scan_cleanup` computes a deterministic SHA-256 `plan_digest` over `profile`, `max_risk_tier`, and ordered `candidates` (including `advisory_only` and `filter`). `apply_cleanup` requires both the unmodified `plan` and `expected_digest`; any mismatch or tampering aborts with `-32602`.
2. **No Arbitrary Path Execution:** There is no `delete_path` tool; `apply_cleanup` accepts only `CleanupCandidate` entries produced by a policy-checked scan.
3. **TOCTOU, Policy & Adapter Re-Validation:** During `apply_cleanup`, the engine re-checks `TargetProfile` compatibility, `SafetyPolicy::validate_candidate`, `PlatformAdapter::authorize_path`, and `validate_execution_mode`; blocks `advisory_only` / `maintenance_advisory` candidates (`OutcomeStatus::BlockedByPolicy`); and caps cumulative bytes at `SafetyPolicy.max_bytes_per_run`.
4. **Symmetric `CleanupFilter` Enforcement:** Each candidate carries `filter` (`exclude_globs`, `min_age_hours`, `include_hidden`), applied identically across scan, `quarantine_path`, and `delete_path`.
5. **Quarantine-First Mutation:** `apply_cleanup` defaults to `quarantine` (recoverable `QuarantineEntry` staging). `permanent_delete` requires explicit `mode: "permanent_delete"`, policy allowance, and user confirmation.

### 2.1 Complete Two-Phase JSON-RPC Handshake Example (`scan_cleanup` -> `apply_cleanup`)

**Phase 1 — Scan Request (`analyze_only`):**

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan_cleanup","arguments":{"rule_ids":["common.cargo.registry-cache"],"max_risk_tier":"safe","include_hidden":false}}}
```

**Phase 1 — Response (`ExecutionPlan` in `result.structuredContent` and `result.content[0].text`):**

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "content": [{ "type": "text", "text": "<pretty-printed ExecutionPlan JSON>" }],
    "structuredContent": {
      "schema_version": 1,
      "plan_id": "plan-1764779137-0001",
      "plan_digest": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      "created_at_unix": 1764779137,
      "profile": { "target_id": "linux", "family_tags": ["ubuntu", "debian"], "abi": "gnu", "boundary": "direct_host", "privilege": "user", "home_dir": "/home/dev", "temp_dir": "/tmp", "cache_dir": "/home/dev/.cache", "confined_roots": [], "denied_prefixes": [], "attributes": {} },
      "max_risk_tier": "safe",
      "candidates": [{
        "id": "cand-0001",
        "rule_id": "common.cargo.registry-cache",
        "path": "/home/dev/.cargo/registry/cache",
        "estimated_bytes": 412876800,
        "file_count": 1842,
        "risk_tier": "safe",
        "target_kind": "package_cache",
        "reason": "Matched rule common.cargo.registry-cache (Cargo Registry Source and Crate Cache)",
        "reversible": true,
        "advisory_only": false,
        "filter": { "exclude_globs": ["*.lock", ".package-cache", "*.crate.part"], "min_age_hours": 168, "include_hidden": false }
      }],
      "total_estimated_bytes": 412876800,
      "skipped_rules": [{ "rule_id": "macos.homebrew.cache", "reason": "target 'linux' not in rule target_ids" }]
    }
  }
}
```

*(If `plan.candidates` contains `advisory_only: true` entries, `scan_cleanup` also appends a human-readable summary block to `result.content`.)*

**Phase 2 — Apply Request (digest-bound `quarantine`):**

```json
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"apply_cleanup","arguments":{"plan":"<exact ExecutionPlan object from Phase 1>","expected_digest":"sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08","mode":"quarantine"}}}
```

**Phase 2 — Response (`ExecutionReport` in `result.structuredContent` and `result.content[0].text`):**

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "result": {
    "content": [{ "type": "text", "text": "<pretty-printed ExecutionReport JSON>" }],
    "structuredContent": {
      "schema_version": 1,
      "plan_id": "plan-1764779137-0001",
      "plan_digest": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      "mode": "quarantine",
      "outcomes": [{
        "candidate_id": "cand-0001",
        "path": "/home/dev/.cargo/registry/cache",
        "rule_id": "common.cargo.registry-cache",
        "status": "quarantined",
        "bytes_reclaimed": 412876800,
        "quarantine_entry_id": "q-1234-1764779180-0001",
        "detail": "Staged to /home/dev/.local/share/sweeprs/quarantine/staging/q-1234-1764779180-0001"
      }],
      "total_reclaimed_bytes": 412876800,
      "blocked_count": 0,
      "failed_count": 0
    }
  }
}
```

---

## 3. MCP Tools Specification

All 8 tools are called via `tools/call` (every input schema enforces `additionalProperties: false`) and return `content: [{ type: "text", text }]` plus `structuredContent`.

### 3.1 Tool Input Schemas

| Tool | Input Fields (`type`, required/default, constraints) |
|---|---|
| `system_profile` | *(empty object `{}`)* — no parameters. |
| `list_rules` | `target_ids` (`string[]`, opt), `categories` (`TargetKind[]`, opt), `max_risk_tier` (`RiskTier`, opt), `compatible_with_current_profile` (`boolean`, default `true`), `include_advisory` (`boolean`, default `true`). |
| `scan_cleanup` | `rule_ids` (`string[]`, opt; empty/omitted = all applicable), `categories` (`TargetKind[]`, opt), `max_risk_tier` (`RiskTier`, default `"safe"`), `include_hidden` (`boolean`, default `false`). |
| `apply_cleanup` | **`plan`** (`object`, **required** — exact `ExecutionPlan`), **`expected_digest`** (`string`, **required** — must equal `plan.plan_digest`), **`mode`** (`ExecutionMode`, **required**, default `"quarantine"`). |
| `quarantine_list` | `rule_id` (`string`, opt — filter by originating rule ID). |
| `quarantine_restore` | **`entry_id`** (`string`, **required**), `overwrite_existing` (`boolean`, default `false`). |
| `quarantine_prune` | **`max_age_days`** (`integer >= 0`, **required** — purges entries aged `>= max_age_days * 86_400` secs). |
| `disk_analyze` | `root` (`string`, default `"."`), `max_depth` (`integer >= 0`, default `4`), `top_n` (`integer >= 0`, default `20`), `min_bytes` (`integer >= 0`, default `0`), `include_hidden` (`boolean`, default `false`). |

### 3.2 Tool Output Contracts & Behavioral Rules

| Tool | Output Payload & Key Fields | Behavioral & Safety Contract |
|---|---|---|
| `system_profile` | `TargetProfile`: `target_id`, `family_tags`, `abi`, `init_system`, `is_immutable`, `privilege`, `boundary`, `arch`, `home_dir`, `temp_dir`, `cache_dir`, `confined_roots`, `denied_prefixes`, `attributes` (e.g., `wsl_distro_name`, `host_bridge_prefixes`). | Call first (or read `sweeprs://profile`) to anchor boundary and privilege expectations. |
| `list_rules` | `profile_summary` (`target_id`, `family_tags`, `abi`, `boundary`, `privilege`), `rules` (`RuleDefinition[]`: `id`, `title`, `description`, `target_ids`, `family_tags`, `abi_allowlist`, `requires_privilege`, `sandbox_compatible`, `risk_tier`, `target_kind`, `paths`, `exclude_globs`, `min_age_hours`, `reversible`, `advisory_only`, `maintainers`, `verification_notes`). | Filters by `target_ids`, `categories`, `max_risk_tier`, `include_advisory`, and `TargetProfile` compatibility. |
| `scan_cleanup` | `ExecutionPlan`: `schema_version` (`1`), `plan_id`, `plan_digest`, `created_at_unix`, `profile`, `max_risk_tier`, `candidates` (`CleanupCandidate[]`), `total_estimated_bytes`, `skipped_rules`. | Strictly `analyze_only`; never mutates disk. Surfaces matching `advisory_only` / `maintenance_advisory` candidates for visibility while keeping them non-executable. |
| `apply_cleanup` | `ExecutionReport`: `schema_version` (`1`), `plan_id`, `plan_digest`, `mode`, `outcomes` (`candidate_id`, `path`, `rule_id`, `status`, `bytes_reclaimed`, `quarantine_entry_id`, `detail`), `total_reclaimed_bytes`, `blocked_count`, `failed_count`. | Digest/profile mismatch returns `-32602` / `-32001`. `advisory_only`, `max_bytes_per_run` overflow, `validate_candidate`, `authorize_path`, and `validate_execution_mode` failures produce `OutcomeStatus::BlockedByPolicy`. |
| `quarantine_list` | `entries` (`QuarantineEntry[]`: `schema_version` (`1`), `entry_id`, `original_path`, `staged_path`, `rule_id`, `bytes`, `quarantined_at_unix`), `total_quarantined_bytes`. | Lists recoverable staged payloads managed by `QuarantineManager`. |
| `quarantine_restore` | `entry_id`, `restored_path`, `bytes_restored`, `status` (`"restored"`). | Restores entry to `original_path` (safely merging directory-tree entries into existing dirs like `/tmp`); if `overwrite_existing: false` and a collision occurs, fails with `QuarantineConflict` (`-32002`). |
| `quarantine_prune` | `pruned_entries` (`QuarantineEntry[]`), `pruned_count`, `bytes_purged`, `max_age_days`. | Calls `QuarantineManager::prune_expired(max_age_secs)` and emits `EngineEvent::QuarantinePurged` (CLI parity: `sweeprs quarantine prune --max-age-days <N>`). **Require user confirmation** (irreversible purge). |
| `disk_analyze` | `AnalyzeReport`: `schema_version` (`1`), `root`, `total_bytes`, `total_files`, `skipped_entries`, `top_entries` (`{ path, bytes, file_count, dir_count, is_dir }[]` sorted descending by `bytes`). | Read-only (`CleanerEngine::analyze` / `sweeprs analyze`). Enforces effective `SafetyPolicy` + `authorize_path`; refuses symlink/reparse roots; never follows symlinks/reparse points or crosses Unix `st_dev` filesystems (skipped cleanly via `skipped_entries`). |

---

## 4. MCP Resources Specification

`sweeprs-mcp` exposes three read-only `application/json` resources via `resources/list` and `resources/read`:

| URI | Backing Type / Method | Purpose |
|---|---|---|
| `sweeprs://profile` | `TargetProfile` via `PlatformAdapter::detect_profile` | Immutable snapshot of `target_id`, `family_tags`, `abi`, privilege, `BoundaryPosture`, standard directories, `confined_roots`, `denied_prefixes`, and `attributes`. |
| `sweeprs://rules/catalog` | `Vec<RuleDefinition>` via `RuleProvider::load_rules` | Complete loaded rule catalog, including metadata, `advisory_only` flags, and `verification_notes`. |
| `sweeprs://policy/effective` | `CleanerEngine::effective_policy(&TargetProfile)` | Resolved guardrails (`SafetyPolicy::default_for` + `policy.toml` / `--policy-file` + `--allow-host-bridge`): `max_risk_tier`, `max_bytes_per_run`, `min_free_headroom_bytes`, `allow_host_bridge`, `allow_privileged_override`, `enforce_immutable_protection`, `enforce_confined_roots`, and `protected_prefixes`. |

---

## 5. MCP Prompts Specification

`sweeprs-mcp` provides three reusable prompt templates via `prompts/list` and `prompts/get`:

| Prompt Name | Arguments | Workflow Goal |
|---|---|---|
| `safe-disk-triage` | `max_risk_tier` (opt, default `"safe"`), `threshold_mb` (opt, default `1024`) | Read `sweeprs://profile` and `sweeprs://policy/effective`, run `scan_cleanup` (`analyze_only`), separate `advisory_only` from actionable candidates, summarize by `TargetKind` and `RiskTier`, require user approval before `apply_cleanup` (`quarantine`), and report `quarantine_restore` instructions. |
| `dev-cache-cleanup` | `ecosystems` (opt CSV, e.g. `"cargo,npm,pip,docker"`) | Scope `list_rules` and `scan_cleanup` to `build_artifact`, `package_cache`, and `cache` while protecting active lockfiles and toolchains via `CleanupFilter`; stage safely via `quarantine`. |
| `wsl-boundary-audit` | `inspect_host_vhd` (opt bool, default `false`) | Inspect `TargetProfile.boundary` (`isolated_guest` vs `direct_host`), audit `host_bridge_prefixes` (`/mnt/*`) and `maintenance_advisory` risks, keep mutations inside authorized boundaries, and emit `advisory_only` guidance for `ext4.vhdx` compaction. |

---

## 6. JSON-RPC 2.0 Error Handling

| Condition | JSON-RPC Code | Recovery Guidance |
|---|---|---|
| Malformed JSON / invalid schema | `-32700` / `-32602` | Fix request fields against the tool's input schema (`additionalProperties: false`). |
| Digest mismatch (`expected_digest != plan_digest`) | `-32602` | Re-run `scan_cleanup` to obtain a fresh `ExecutionPlan` and `plan_digest`. |
| Policy / Boundary violation | `-32001` (or `OutcomeStatus::BlockedByPolicy`) | Inspect `sweeprs://policy/effective`; do not cross `BoundaryPosture`, exceed `max_bytes_per_run`, or mutate `advisory_only` targets. |
| Quarantine conflict (`original_path` collision) | `-32002` | Confirm with user before setting `overwrite_existing: true` or manually relocating the colliding file. |

---

## 7. Cross-Agent Skills (`SKILL.md`)

MCP provides **capabilities** (tools, resources, prompts); `SKILL.md` files provide **portable operational discipline** across Claude Code, Antigravity, OpenAI Codex CLI, and Agent Skills-compatible runtimes:

1. **Progressive Disclosure:** Harnesses load only YAML frontmatter (`name`, `description`) at startup and read the full `SKILL.md` procedure on demand.
2. **Consistent Safety Gates Across Models:** Skills constrain agents to run `system_profile` -> `list_rules` -> `scan_cleanup`, require confirmation above `RiskTier::Safe` or size thresholds, default to `quarantine`, surface `quarantine_restore` IDs, and treat `advisory_only` items as manual guidance.
3. **Curated Playbooks & Portable Integration:** Symlink or copy `skills/sweeprs-*` into the harness skills directory (e.g., `.agents/skills/` or `~/.claude/skills/`) and register `sweeprs-mcp` as a stdio MCP command. No hidden state is assumed beyond the documented MCP endpoints and [`schemas/rule.schema.json`](../schemas/rule.schema.json):
   - [`skills/sweeprs-safe-cleanup/SKILL.md`](../skills/sweeprs-safe-cleanup/SKILL.md) — General disk remediation and quarantine lifecycle.
   - [`skills/sweeprs-wsl-audit/SKILL.md`](../skills/sweeprs-wsl-audit/SKILL.md) — Isolation-aware auditing across `windows_native` (`direct_host`) and `windows_wsl` (`isolated_guest`).
   - [`skills/sweeprs-rule-authoring/SKILL.md`](../skills/sweeprs-rule-authoring/SKILL.md) — Authoring, classifying, and validating TOML rule packs.
