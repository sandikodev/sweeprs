# Ideas, Proposals & Contribution Routing

`sweeprs` welcomes ideas from end-users, sysadmins, AI operators, distro packagers, and Rust systems engineers. Because `sweeprs` touches live filesystems and exposes tools to autonomous agents, **every proposal is routed to the lowest, safest architectural layer** that solves the problem without eroding core invariants.

Before opening an issue or pull request, read [AGENTS.md](../AGENTS.md) and [docs/ENGINEERING_PLAYBOOK.md](ENGINEERING_PLAYBOOK.md) and use the decision tree below to place your idea in the right home.

---

## 1. Architectural Routing Decision Tree

```text
What are you proposing?
│
├── 1. A universal safety rule, engine lifecycle change, or trait/DTO contract?
│      (e.g., ExecutionPlan, SafetyPolicy, QuarantineManager, CleanupFilter, EngineEvent)
│      └──► Core Invariant (`crates/sweeprs-core/`)  [ADR REQUIRED: `docs/adr/`]
│
├── 2. OS/distro/sandbox detection, path isolation, or native filesystem/bridge guard?
│      (e.g., FreeBSD/BSD support, new init system, container marker, ADB/reparse guard)
│      └──► Platform Adapter (`crates/sweeprs-platform/`)
│
├── 3. A new application, browser, language, or distro cleanup target or advisory?
│      (e.g., JetBrains cache, Yarn/Bun cache, Nix/Flatpak advisory, new Linux distro)
│      └──► Declarative Rule (`rules/**/*.toml`)
│
├── 4. Human or agent UX, output formatting, MCP ergonomics, or skill workflow?
│      (e.g., CLI flags, TUI keybindings/views, MCP prompts, `skills/*/SKILL.md`)
│      └──► Frontend / Agent Surface (`sweeprs-cli`, `sweeprs-mcp`, `sweeprs-tui`, `skills/`)
│
└── 5. OS installers, distro packages, release artifacts, or scheduled service units?
       (e.g., `.deb`/`.rpm`/AUR/Homebrew/Scoop/Winget, systemd timers, launchd plists)
       └──► Distribution Packaging (`packaging/` — starter templates)
```

### Layer-by-Layer Routing Matrix

| Proposal Type | Target Location | Issue / PR Entry Point | ADR Needed? |
| :--- | :--- | :--- | :--- |
| Universal domain contract or policy invariant | `crates/sweeprs-core/src/` | [01-feature-or-adapter-proposal.yml](../.github/ISSUE_TEMPLATE/01-feature-or-adapter-proposal.yml) | **Yes** (`docs/adr/`) |
| OS/distro/sandbox adapter or FFI guard | `crates/sweeprs-platform/src/` | [01-feature-or-adapter-proposal.yml](../.github/ISSUE_TEMPLATE/01-feature-or-adapter-proposal.yml) | If changing `PlatformAdapter` trait |
| Cleanup target, exclusion glob, or `advisory_only` rule | `rules/**/*.toml` | [02-rule-pack-submission.yml](../.github/ISSUE_TEMPLATE/02-rule-pack-submission.yml) | No |
| CLI, MCP tool/prompt, TUI view, or `SKILL.md` | `crates/sweeprs-{cli,mcp,tui}/`, `skills/` | [01-feature-or-adapter-proposal.yml](../.github/ISSUE_TEMPLATE/01-feature-or-adapter-proposal.yml) | If changing wire contracts |
| Mascot, brand asset, or community persona | `apps/sweeprs-gui/assets/`, `crates/sweeprs-tui/src/mascot.rs`, `docs/assets/`, `docs/MASCOT_AND_COMMUNITY.md` | [01-feature-or-adapter-proposal.yml](../.github/ISSUE_TEMPLATE/01-feature-or-adapter-proposal.yml) | No (never `sweeprs-core`) |
| Distro packaging, installers, service units *(starter templates)* | `packaging/` | [01-feature-or-adapter-proposal.yml](../.github/ISSUE_TEMPLATE/01-feature-or-adapter-proposal.yml) | No |
| Bug, false positive, boundary failure, or crash | Any crate or rule pack | [03-bug-report.yml](../.github/ISSUE_TEMPLATE/03-bug-report.yml) | No |
| Security vulnerability or boundary bypass | Private disclosure | [SECURITY.md](../SECURITY.md) | Post-fix if structural |

> **Note on Packaging Starter Templates:** Starter manifests under [`packaging/`](../packaging/) and guidance in [docs/DISTRIBUTION_AND_PACKAGING.md](DISTRIBUTION_AND_PACKAGING.md) are in the repository as `Starter Template` artifacts; live downstream distro submissions and signed releases remain tracked on [docs/ROADMAP.md](ROADMAP.md).

---

## 2. Where Not to Put Things (Common Misrouting)

Per [AGENTS.md](../AGENTS.md) and [docs/ENGINEERING_PLAYBOOK.md](ENGINEERING_PLAYBOOK.md), proposals are redirected when they cross architectural boundaries:

- **Do not add OS/vendor names to `sweeprs-core`.** If your idea requires naming an OS, distro, package manager, or vendor filesystem (`linux`, `mac_os`, `macos`, `android`, `windows`, `wsl`, `termux`, `ntfs`, `reparse`, `vhdx`, `apt`, `pacman`, `homebrew`, `xcode`, `tcc`), it belongs in `sweeprs-platform` or `rules/**/*.toml`, **never** `crates/sweeprs-core/src/` (enforced by CI `vendor-free-core-check`).
- **Do not implement cleanup targets in Rust when a TOML rule suffices.** New app/cache paths belong in `rules/**/*.toml`, not hardcoded in `sweeprs-platform` or `sweeprs-cli`.
- **Do not embed shell commands in rules or core.** Anything requiring external CLI tools (`journalctl --vacuum-*`, `Optimize-VHD`, `docker builder prune`, `rpm-ostree cleanup`) must be modeled as `advisory_only = true` (and `target_kind = "maintenance_advisory"` when host/disk maintenance applies).
- **Do not put policy logic only in CLI/MCP/TUI.** `SafetyPolicy` and `PlatformAdapter::authorize_path` are the single source of truth; frontends must not be the only gatekeeper.
- **Do not propose async runtimes (`tokio`) or heavy dependency trees.** The workspace is intentionally synchronous and governed by [deny.toml](../deny.toml).

---

## 3. Acceptance Criteria (Anchored in `AGENTS.md` & `ENGINEERING_PLAYBOOK.md`)

Every proposal and pull request is evaluated against these non-negotiable engineering criteria:

### 3.1 Core Purity & Dependency Discipline (`AGENTS.md` §1, `ENGINEERING_PLAYBOOK.md` §2)
- `crates/sweeprs-core` keeps `#![forbid(unsafe_code)]`, zero OS/vendor terms, and zero dependencies on sibling `sweeprs-*` crates or `tokio`.
- Dependencies point strictly inward: `CLI / MCP / TUI -> Platform / Rules -> Core`.
- Any change to `sweeprs-core` public traits, safety guarantees, or execution invariants includes an Architecture Decision Record in [docs/adr/](adr/) explaining *why* the invariant is universal.

### 3.2 Anti-LLM & Anti-Bloat Guardrails (`AGENTS.md` §2)
- **No literal requirement mirroring:** Ideas are distilled to the right abstraction layer rather than adding 1:1 flags/fields to `sweeprs-core`.
- **No cosmetic completeness:** No stub adapters, mock-only "support", or unverified claims. If an OS/device environment has not been executed live, state that explicitly.
- **Symmetric `scan` / `apply`:** Every scope filter (`exclude_globs`, `min_age_hours`, `include_hidden`, `SafetyPolicy`, `authorize_path`) must behave identically during analysis (`scan`) and mutation (`apply`).
- **Complexity budget & YAGNI:** Prefer small, cohesive functions and existing abstractions over speculative plugin frameworks or heavy dependencies ([deny.toml](../deny.toml)).

### 3.3 Systems Safety & Failure Modes (`ENGINEERING_PLAYBOOK.md` §3)
- **TOCTOU & link safety:** Never traverse symlinks or NTFS junctions/reparse points; prefer `O_NOFOLLOW` / `openat(2)` / `unlinkat(2)` and `st_dev` mount checks on Unix.
- **Atomicity & budgets:** Mutating operations respect `.sweeprs.lock`, `min_free_headroom_bytes`, `max_bytes_per_run`, and atomic manifest writes.
- **Workaround containment:** Platform quirks (e.g., WSL DrvFS, Termux `$PREFIX`, macOS TCC) are isolated in `sweeprs-platform` with concise comments explaining **why** the workaround exists and **when** it can be removed.

### 3.4 Verification & Documentation Sync (`AGENTS.md` §3, `RULE_AUTHORING_AND_GOVERNANCE.md` §5)
- Rule packs validate cleanly against [schemas/rule.schema.json](../schemas/rule.schema.json) and `RuleValidator`, carry mandatory `exclude_globs` (for non-advisory rules), and record **honest** `verification_notes`.
- Workspace builds and passes `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `vendor-free-core-check`, and `rules-and-docs-check`.
- Changes to traits, CLI flags, MCP tools, policies, or platform boundaries update [ARCHITECTURE.md](../ARCHITECTURE.md), [docs/ENGINEERING_PLAYBOOK.md](ENGINEERING_PLAYBOOK.md), [docs/PLATFORM_MATRIX.md](PLATFORM_MATRIX.md), [docs/AGENTIC_MCP_AND_SKILLS.md](AGENTIC_MCP_AND_SKILLS.md), and [docs/RULE_AUTHORING_AND_GOVERNANCE.md](RULE_AUTHORING_AND_GOVERNANCE.md) as applicable.

---

## 4. Proposal Lifecycle

1. **Check Existing Docs & Open Issues:** Review [docs/ROADMAP.md](ROADMAP.md), [docs/PLATFORM_MATRIX.md](PLATFORM_MATRIX.md), and [docs/RULE_AUTHORING_AND_GOVERNANCE.md](RULE_AUTHORING_AND_GOVERNANCE.md) to confirm your idea isn't already covered or explicitly out of scope (e.g., Windows Registry editing).
2. **File the Matching Issue Template:** Use the GitHub issue forms under `.github/ISSUE_TEMPLATE/` so maintainers can validate architectural routing before code is written.
3. **Draft an ADR (Core Changes Only):** For `sweeprs-core` contract changes, open a short ADR under [docs/adr/](adr/) first or alongside the proposal.
4. **Implement, Test & Sync Docs:** Follow [CONTRIBUTING.md](../CONTRIBUTING.md) and complete the checks in [.github/PULL_REQUEST_TEMPLATE.md](../.github/PULL_REQUEST_TEMPLATE.md).
