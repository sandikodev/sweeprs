# `AGENTS.md` — Engineering Covenant for Human Maintainers & AI Assistants

> **Code is a shared language between engineers, not merely an intermediate artifact on the way to a compiled binary.**

This document governs how both **human maintainers** and **AI coding agents / LLM harnesses** design, write, review, and evolve `sweeprs`. Every contribution—human or agent-assisted—must treat maintainability, clarity, and architectural integrity as first-class requirements.

---

## 1. Core Architectural Invariants

1. **Vendor-Free Core (`sweeprs-core`):**
   - `sweeprs-core` declares `#![forbid(unsafe_code)]` and models **universal domain concepts** (`TargetProfile`, `PrivilegeLevel`, `BoundaryPosture`, `RiskTier`, `TargetKind::MaintenanceAdvisory`, `CleanupFilter`, `ExecutionPlan`, `SafetyPolicy`, `QuarantineManager`, and `EngineEvent`)—never OS/vendor names, distro IDs, or tool-specific mechanics (`linux`, `mac_os`, `macos`, `android`, `windows`, `wsl`, `termux`, `ntfs`, `reparse`, `vhdx`, `apt`, `pacman`, `homebrew`, `xcode`, `tcc`).
   - This vendor-free boundary is now enforced as a permanent invariant in CI (`.github/workflows/ci.yml` `vendor-free-core-check`). **Do not add vendor concepts or `unsafe` code to `crates/sweeprs-core/src/`.** Use neutral identifiers in core docstrings and tests (e.g., `"unix_host"`, `"sandbox_target"`, `"guest_target"`).
2. **Isolate Wrapping & Workarounds at the Edges:**
   - Real environments have messy constraints (WSL DrvFS mounts, Termux `$PREFIX` sandboxes, NTFS reparse points, macOS TCC, immutable Linux `/usr`).
   - Wrap and contain those constraints inside dedicated adapter/wrapper crates (`sweeprs-platform` or external adapters). Never leak platform workarounds into core domain contracts.
   - Every necessary workaround must be wrapped cleanly and carry a concise comment explaining **why** it exists and **when** it can be removed.
3. **Single Source of Truth:**
   - Never duplicate a policy invariant, path filter, OS config discovery, `default_quarantine_dir`, `format_bytes`, or engine builder across two crates (e.g., evaluating a filter in `scan` while omitting it in `apply`, or repeating config loaders in `mcp` and `gui-core`).
   - Universal user/operator settings live in `SweeprsConfig` (`sweeprs-core/src/config.rs`) and are resolved/loaded once in `sweeprs-platform/src/config.rs` (`config.toml` with legacy fallback).
4. **Strict Inward Dependency & Modularity Discipline:**
   - Dependencies point strictly inward: `Frontends (CLI / TUI / MCP / GUI) -> Platform / Rules -> Core`. Never import engine builders or helpers from another frontend (e.g., `cli` must not borrow engine wiring from `mcp`).
   - Keep production modules cohesive and readable (~300–500 production lines per file). Split large files into focused submodules rather than accumulating monoliths.

---

## 2. Anti-Patterns for AI Coding Agents (Guardrails Against LLM Failure Modes)

AI coding assistants tend to optimize for **checking off literal instructions** and **producing plausible-looking code** rather than exercising architectural restraint. Agents working in this repo must actively avoid:

1. **Literal Requirement Mirroring:** Do not blindly convert every noun in a prompt or brainstorm into a new struct field, enum variant, or `if/else` branch inside `sweeprs-core`. First ask: *is this a core invariant, an adapter detail, or a declarative rule?*
2. **Cosmetic Completeness:** Never ship placeholder stubs, mock-only logic, or verbose boilerplate disguised as production features. If an adapter or rule pack has not been executed against a real target environment, state that explicitly.
3. **Silent Asymmetric Behavior:** Any rule attribute that narrows scope during analysis (`exclude_globs`, `min_age_hours`, `include_hidden`, boundary checks) **must** be enforced identically during mutation (`Quarantine` / `PermanentDelete`).
4. **Speculative Over-Engineering:** Prefer small, cohesive functions, shallow nesting, and explicit data flow over premature frameworks or clever indirection. Code is a liability; keep only what earns its maintenance cost.
5. **Unverified Claims:** Never claim a crate builds, passes tests, or works on an OS unless the corresponding command (`cargo check`, `cargo test`, container run) was actually executed after the final edit and observed passing.

---

## 3. Engineer-to-Engineer Quality Bar

Before finishing any change, verify:
- **Legibility:** Can a Rust engineer unfamiliar with your chat session read the module top-to-bottom and understand its contracts, invariants, and failure modes?
- **Boundary Discipline:** Are dependencies pointing strictly inward (`CLI / MCP / TUI -> Platform / Rules -> Core`)?
- **Failure Modes:** Are TOCTOU/symlink races, partial failures, cross-device moves, and permission errors handled explicitly rather than ignored?
- **Documentation Sync:** Does any change to public traits, CLI flags, MCP tools, or rule schemas update [ARCHITECTURE.md](ARCHITECTURE.md), [docs/ENGINEERING_PLAYBOOK.md](docs/ENGINEERING_PLAYBOOK.md), and the relevant `docs/` specs?
