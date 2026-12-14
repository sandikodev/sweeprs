# Community Architecture & Product Discussions (Open RFCs)

> **Purpose:** This document captures the open architectural, UX, and systems-engineering trade-offs in `sweeprs` so maintainers, contributors, and operators can debate concrete options, failure modes, and maintenance costs **before** committing to code or ADRs.

Unlike [IDEAS_AND_PROPOSALS.md](IDEAS_AND_PROPOSALS.md) (which routes an already-scoped idea to the right crate), this document frames **cross-cutting design decisions** that affect multiple layers of the workspace.

---

## 0. Guiding Architectural Principle: The Two-Axis Model

A common failure mode in multi-frontend systems tools is chasing **mechanical 1:1 UI parity** across CLI, TUI, and GUI. If a project has $N$ capabilities and $M$ frontends, forcing identical interaction flows across every surface multiplies presentation and testing cost to $O(N \times M)$ while degrading each interface to a lowest-common-denominator UX.

`sweeprs` resolves this with a **Two-Axis Invariant Model**:

1. **Axis 1 — Mandatory 100% Uniformity (Core Semantics & Safety):**
   - Safety invariants (`SafetyPolicy`, `ExecutionPlan` + SHA-256 `plan_digest`, symmetric `CleanupFilter`, `QuarantineManager`), domain vocabulary (`Scan`, `Quarantine`, `Restore`, `Purge`, `Delete Permanently`), and system primitives (`scan_duplicates`, `inspect_startup_and_apps`) must live in **one place** (`sweeprs-core`, `sweeprs-platform`, `sweeprs-rules`).
   - **Hard Rule:** Frontends may own exclusive *workflows or visual framing*, never exclusive *system capabilities* or *policy logic*.
2. **Axis 2 — Healthy Specialization (Surface Ergonomics):**
   - **CLI (`sweeprs`) + MCP (`sweeprs-mcp`):** Optimized for determinism, composability (`--output json | jq`), zero-interaction automation, and AI-agent tool calls.
   - **TUI (`sweeprs-tui`):** Optimized for keyboard-driven triage over SSH/headless TTYs where no display server exists.
   - **GUI (`apps/sweeprs-gui` via `cpui`):** Optimized for spatial scanning, progressive disclosure (e.g., *Health Check* summary cards), tree selection, and native OS system tray integration.

---

## 1. Open Discussion Topics (RFCs)

### RFC-001: Strategic Direction of `sweeprs-tui`

- **Status:** **Decided & implemented** — see [ADR 0004](adr/0004-tui-line-buffered-console.md): Option B strengthened with Option A's valuable workflows (honest line-buffered console, Quarantine panel with restore/purge, `target <spec>` switching, zero new dependencies).
- **Current State:** [`crates/sweeprs-tui`](../crates/sweeprs-tui/src/lib.rs) provides `TuiViewModel`, `TuiHost`, `PlainTextRenderer`, and a pure-Rust VT100 `AnsiRenderer`. Currently it parses line-buffered commands (`stdin.read_line` + Enter) despite rendering keybinding-style hints (`[n]`, `[1-4]`, `[tab]`), and covers `profile`, `analyze`, `rescan`, and `apply` (Quarantine), without interactive Quarantine list/restore or Target switching.
- **Core Tension:** Half-interactive TUI tooling incurs maintenance and test overhead without delivering the speed of a true keyboard console or the scriptability of a CLI.
- **Options on the Table:**
  - **Option A — Full Raw-Key Operator Console:** Adopt raw terminal mode (e.g., `crossterm` / `ratatui` or pure-Rust termios/Win32 console input) with single-keypress navigation, interactive Quarantine restore/purge, and Disk Analyzer drill-down, while keeping `--plain` for non-TTY logs.
    - *Pros:* Genuine SSH/server ergonomics; clear separation from CLI.
    - *Cons:* Adds terminal raw-mode state & cross-OS key-event complexity (and potential crate dependencies checked by `deny.toml`).
  - **Option B — Lightweight Live Progress & Review Viewer:** Reposition `sweeprs-tui` explicitly as a zero-dependency live event viewer (`--ansi` / `--plain`) attached to CLI runs, removing pseudo-interactive prompt expectations.
    - *Pros:* Minimal dependency surface, near-zero maintenance cost, 100% deterministic.
    - *Cons:* Terminal users without a desktop must use CLI subcommands for Quarantine/Analyze workflows.
- **Questions for Community:**
  1. Do server/SSH operators want a full `htop`-style `sweeprs-tui`, or is a fast CLI + JSON pipeline sufficient?
  2. If Option A is chosen, what is the acceptable dependency budget under [deny.toml](../deny.toml)?

---

### RFC-002: Unified User-Facing Category Taxonomy & `ScanPreset`

- **Status:** **Decided** — see [ADR 0007](adr/0007-canonical-category-taxonomy.md): `TargetKind` is the canonical taxonomy; presets/groupings are frontend compositions over it (Health Check prefix bucketing already replaced by `TargetKind`).
- **Current State:** Rule grouping currently diverges across surfaces:
  - CLI (`--category`) filters by `TargetKind` (`cache`, `temp`, `log`, `build_artifact`, etc.).
  - GUI *Custom Clean* groups rules into `Junk`, `Browser`, and `Advisories` via `CatalogDomain`.
  - GUI *Health Check* buckets candidates by `rule_id` prefix (`browsers.*`, `dev.*`, `editors.*`) into 4 visual cards.
- **Core Tension:** Prefix-based bucketing in a frontend (`cand.rule_id.starts_with("browsers.")`) creates silent coupling between rule ID naming and UI presentation.
- **Proposed Direction:**
  - Introduce a single canonical user-facing grouping (or `ScanPreset` metadata) in `sweeprs-rules` / `sweeprs-core` so CLI, TUI, and GUI classify rules from data rather than string-prefix heuristics.
  - Keep `TargetKind` for technical/policy classification (`MaintenanceAdvisory` vs `Cache`) and use the canonical category for human presentation.
- **Questions for Community:**
  1. Should `ScanPreset` (`HealthCheck` vs `CustomClean`) live in `sweeprs-core` or `sweeprs-rules`?
  2. Which 4–6 top-level categories are clearest for both Windows CCleaner veterans and Linux/macOS power users?

---

### RFC-003: Virtual Targets (`docker:<name>`, `podman:<name>`, `wsl:<distro>`) — `TargetCapability` & Real Guest Inspection

- **Current State:** [`crates/sweeprs-platform/src/targets/`](../crates/sweeprs-platform/src/targets/mod.rs) discovers `host`, `wsl:<distro>`, `docker:<name>`, `podman:<name>`, and `path:<dir>`. Today, `host` and `path:<dir>` inspect real filesystems directly, whereas `docker:<name>`, `podman:<name>`, and `wsl:<distro>` construct an isolated `TargetProfile` paired with an `advisory_guidance` warning (no remote rootfs execution/mounting yet).
- **Core Tension:** Listing a container or WSL distro in a target dropdown can mislead users into assuming `sweeprs` is actively scanning inside that guest's filesystem unless its capability is explicit.
- **Proposed Direction:**
  1. Split `targets.rs` into per-runtime modules (`targets/{mod.rs, host.rs, scoped_path.rs, wsl.rs, container.rs}`).
  2. Add an explicit `TargetCapability` contract (`FullInspectAndClean` vs `ProfileAndAdvisoryOnly`) surfaced in CLI, TUI, and GUI.
  3. Evaluate safe, auditable Phase 5 backends for real guest inspection:
     - **WSL from Windows:** Scoped inspection via `\\wsl.localhost\<distro>\...` vs invoking a guest `sweeprs` binary over `wsl.exe -d <distro> -- sweeprs ...`.
     - **Containers:** Running `sweeprs` inside the container via `docker exec` / ephemeral mount vs host-side `docker system prune` advisories.
- **Questions for Community:**
  1. Which guest-inspection model preserves `O_NOFOLLOW` / `st_dev` / TOCTOU guarantees without introducing brittle shell wrappers?

---

### RFC-004: `UserPreferences` vs `SafetyPolicy` Boundary Across Frontends

- **Status:** **Partially landed** — universal user/operator settings now live in `SweeprsConfig` (`sweeprs-core/src/config.rs`, resolved once in `sweeprs-platform/src/config.rs`) shared by CLI/TUI/MCP/GUI, with hard caps staying in `SafetyPolicy`/`policy.toml`; OS scheduler templates exist for systemd, launchd, and Windows Task Scheduler under `packaging/`. Remaining: live verification of those timers on each OS.
- **Current State:** `SafetyPolicy` (`crates/sweeprs-core/src/policy.rs`) enforces hard security limits (`max_risk_tier`, `max_bytes_per_run`, `protected_prefixes`, `allow_permanent_delete`), overridable via `policy.toml`. `GuiPreferences` (`crates/sweeprs-gui-core/src/preferences.rs`) stores UX settings (theme, menu layout, trusted cookie sites, `min_age_hours_temp`, personal `include_paths`/`exclude_globs`).
- **Core Tension:** CLI and TUI currently accept per-invocation flags (`--policy-file`, `--quarantine-dir`) and do not read `UserPreferences`, while GUI users sometimes confuse preference filters with hard `SafetyPolicy` caps.
- **Questions for Community:**
  1. Should personal `include_paths` / `exclude_globs` and `trusted_cookie_sites` be promoted to a shared user config file read by CLI, TUI, and GUI alike, leaving `GuiPreferences` strictly for visual/tray state?
  2. Should `Settings > Scheduling` in the GUI gain native OS timer registration (`systemd --user`, `launchd`, Windows Task Scheduler) or remain explicitly documented as an external packaging/CLI concern?

---

### RFC-005: Workspace Unification (`apps/sweeprs-gui` Edition 2024 vs Core MSRV 1.78+) & `CODEOWNERS`

- **Status:** **Decided to defer unification** — the split workspace (core MSRV 1.78+ for distro packaging vs GUI-only Edition 2024/MSRV 1.92) is retained until a deliberate MSRV-bump milestone; `.github/CODEOWNERS` per layer is adopted. Revisit when the alpha release stabilizes.
- **Current State:** The core workspace targets Rust **1.78+ (Edition 2021)**, while `apps/sweeprs-gui` is excluded in root `Cargo.toml` because `cpui` requires **Edition 2024 (MSRV 1.92)**.
- **Questions for Community:**
  1. When should the workspace MSRV bump so `apps/sweeprs-gui` can join a unified workspace (or should core deliberately stay on an older MSRV for distro packaging like Debian/Alpine)?
  2. Would per-layer `.github/CODEOWNERS` (`crates/sweeprs-core/`, `crates/sweeprs-platform/`, `rules/`, `apps/sweeprs-gui/`, `packaging/`) help scale community PR reviews?

---

### RFC-006: Native OS Verification Matrix & Android `ShizukuBridge` (Phase 5)

- **Status:** **Ongoing, tracked in Issue #4** — Windows NTFS-junction live verification is done (regression test + manual evidence), Linux container conformance runs in CI, Shizuku is deferred by [ADR 0005](adr/0005-shizuku-advisory-only.md); physical Android and live macOS TCC/APFS runs still need hardware/VM contributors.
- **Current State:** All 125 offline workspace tests pass on Linux, and `apps/sweeprs-gui` builds and launches on Windows native with Common-Controls v6 manifest embedding. Live VM/hardware verification for macOS (TCC/APFS), Windows NTFS reparse edge cases, Linux distro containers (`debian`, `alpine`, `fedora`, `archlinux`), and physical Android `AdbBridge` / `ShizukuBridge` binder IPC remain open for Phase 5 ([ROADMAP.md](ROADMAP.md)).
- **Call for Maintainers & Testers:** Contributors with access to macOS hardware, Windows native setups, or physical Android devices can submit verified `verification_notes` updates for `rules/**/*.toml` and platform test fixtures.

---

### RFC-007: User-Context-First Copy & Mascot Roster (Presentation Only)

- **Current State:** [MASCOT_AND_COMMUNITY.md](MASCOT_AND_COMMUNITY.md) records the agreed direction:
  users buy relief in their own device context (a full Windows laptop drive, a creator desktop's
  caches and duplicates, a developer machine's reproducible artifacts, a Termux phone's scarce
  storage, a server's logs), not internal mechanism names. Today only Sweepy exists as a drawn
  character (pose variants in `apps/sweeprs-gui/assets/`, ANSI art in
  `crates/sweeprs-tui/src/mascot.rs`); GUI copy still leads with mechanism vocabulary in places
  (e.g. quarantine/dry-run wording in `health_check.rs`).
- **Core Tension:** Presenting the full engine vocabulary — and eventually a full character parade —
  to every user teaches the machine instead of solving the user's problem, and infantilizes contexts
  (terminal operators, servers) that need plain audit language.
- **Proposed Direction:**
  1. **Plain language first, expert layer second.** Default GUI copy states outcomes people feel
     ("can be freed safely", "stored first, so you can restore it later", "manual step"). Mechanism
     terms remain available in the detail layer and technical docs; no engine semantics change.
  2. **One relevant face per problem.** Sweepy stays the public protagonist. Proposed supporting
     fauna (functions only: guardian, rescuer, route guide, package carrier, duplicate collector)
     appear only for the problem they represent — never as a welcome parade.
  3. **Presentation layer only.** Roster/pose selection lives in the GUI app and TUI mascot module,
     driven by existing state (`GuiTab`, busy/report status, outcome categories). No mascot types,
     names, or policy hooks enter `sweeprs-core`; frontends must not borrow roster/engine helpers
     from each other.
  4. **Honest claims.** Cleanup copy never promises a generally "faster" machine; speed-adjacent
     outcomes are claimed only where the measured cause (startup load, freed space) is shown.
  5. **IP gate before assets.** Final names/designs require trademark sanity checks and proof that
     silhouettes, costumes, palettes, and phrases do not reproduce any existing children's-TV
     character. The community proposal template lives in
     [MASCOT_AND_COMMUNITY.md](MASCOT_AND_COMMUNITY.md) §17.
- **First slice (no behavior change):** Health Check welcome/summary copy rewrite in
  `apps/sweeprs-gui/src/views/health_check.rs` — same plan, same execution modes, same confirmations;
  only wording and disclosure order change. Verified by GUI build on Linux.
- **Questions for Community:**
  1. Should default GUI copy remain English-first with an Indonesian glossary (current proposal), or
     is an Indonesian localization pass a release requirement?
  2. Is "Windows laptop/desktop non-technical user" the correct primary door for the first release,
     with developer/terminal/agent contexts as supporting doors?
  3. Which supporting character should be drawn first after the copy slice: the bekantan companion
     (agent-squad lead) or a tab-context character (e.g. disk-usage builder)?

---

## 2. How to Propose or Weigh In

When opening a GitHub Discussion, Issue, or PR against any RFC above, please structure your proposal with:

1. **Problem Statement & Target Surface(s):** Which user persona (Desktop GUI, SSH/TUI Operator, CLI/CI, AI Agent) is affected?
2. **Core Invariants Preserved:** Confirm `#![forbid(unsafe_code)]`, vendor-free `sweeprs-core`, two-phase `plan_digest`, and symmetric `CleanupFilter` remain intact.
3. **Failure Modes & Edge Cases:** Address symlinks/reparse points, partial failures, cross-device quarantine moves, and permission errors.
4. **Exit Criteria:** Define the concrete tests or verification commands proving the change works.

See [AGENTS.md](../AGENTS.md), [CONTRIBUTING.md](../CONTRIBUTING.md), and [docs/adr/](adr/) for governance and ADR templates.
