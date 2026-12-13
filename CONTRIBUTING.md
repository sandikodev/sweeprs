# Contributing to `sweeprs`

Thank you for helping make `sweeprs` safer, faster, and more useful! Whether you want to add a new cleanup rule pack in TOML, improve docs, build packaging templates, or hack on the Rust core and native GUI, you're in the right place.

- **License & Baseline:** `MIT OR Apache-2.0` · Rust **2021** edition (**MSRV 1.78+**) · Sync-first (`tokio` banned in [deny.toml](deny.toml)). *(The `cpui` desktop app in `apps/sweeprs-gui` uses Rust edition 2024 / 1.92+.)*
- **First-Time Contributors:** Adding a declarative rule pack (`rules/*.toml`) or improving docs/skills is the fastest way to get started.
- **Core / Platform Contributors:** Before touching engine or boundary code, read [AGENTS.md](AGENTS.md), [MAINTAINERS.md](MAINTAINERS.md) (project stewardship led by **sandikodev**), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [docs/ENGINEERING_PLAYBOOK.md](docs/ENGINEERING_PLAYBOOK.md), then route ideas via [docs/IDEAS_AND_PROPOSALS.md](docs/IDEAS_AND_PROPOSALS.md) and `.github/ISSUE_TEMPLATE/`.

---

## 1. Contribution Tracks

### Core SDK & Frontends (`crates/sweeprs-core`, `sweeprs-cli`, `sweeprs-tui`, `sweeprs-mcp`, `sweeprs-gui-core`, `apps/sweeprs-gui`)
- Keep `sweeprs-core` `#![forbid(unsafe_code)]`, dependency-free from sibling `sweeprs-*` crates, and 100% vendor-free per [AGENTS.md](AGENTS.md) and [ARCHITECTURE.md](ARCHITECTURE.md).
- Preserve two-phase `ExecutionPlan` (`plan_digest`) verification, symmetric `CleanupFilter` enforcement, `SafetyPolicy` + `authorize_path` gating, `sweeprs targets list` / `--target <SPEC>` (`host`, `path:<dir>`, `docker:<name>`, `podman:<name>`, `wsl:<distro>`), and `EngineEvent` streaming.
- Keep framework-agnostic desktop controller/tray logic in `crates/sweeprs-gui-core` (tested offline in the root workspace). Keep the native CPU-rendered desktop shell in `apps/sweeprs-gui/` (`cpui` + `tray-icon` / `ksni`, excluded from root `Cargo.toml` because it uses Rust edition 2024 / MSRV 1.92); see [apps/sweeprs-gui/README.md](apps/sweeprs-gui/README.md).
- Keep shared OS/FS inspection tools (`duplicates`, `inspector`) in `crates/sweeprs-platform` so CLI, TUI, and GUI consume the exact same tested implementation.
- Document any core trait, lifecycle, or domain contract change in a new ADR under [docs/adr/](docs/adr/).

### Platform Adapters (`crates/sweeprs-platform`)
- Implement `PlatformAdapter` (`TargetProfile`, `authorize_path`, shared `collect_matching_entries` traversal, symlink/reparse-point refusal) strictly per [docs/PLATFORM_MATRIX.md](docs/PLATFORM_MATRIX.md).
- Contain OS-specific workarounds at the adapter edge with `why`/`when` comments, and document a `// SAFETY:` invariant for any required FFI `unsafe` block.

### Community Rule Packs (`rules/`, `crates/sweeprs-rules`)
- Author declarative TOML packs validated against [schemas/rule.schema.json](schemas/rule.schema.json) and `RuleValidator`, following [docs/RULE_AUTHORING_AND_GOVERNANCE.md](docs/RULE_AUTHORING_AND_GOVERNANCE.md).
- Use canonical fields (`target_ids`, `family_tags`, `abi_allowlist`, `maintenance_advisory`), avoid embedded shell commands or root/home wildcards, and keep `verification_notes` strictly honest.

### Skills, Docs & Packaging (`skills/`, `docs/`, `packaging/`)
- Align `skills/*/SKILL.md` playbooks with `AnalyzeOnly` -> `Quarantine` and MCP contracts in [docs/AGENTIC_MCP_AND_SKILLS.md](docs/AGENTIC_MCP_AND_SKILLS.md).
- Synchronize [CATALOG.md](CATALOG.md), [docs/DISTRIBUTION_AND_PACKAGING.md](docs/DISTRIBUTION_AND_PACKAGING.md), and [packaging/](packaging/) (`arch`, `alpine`, `homebrew`, `winget`, `chocolatey`, `scoop`, `systemd`, `enterprise`) whenever adding rule packs, CLI/MCP surfaces, or target packaging templates.

---

## 2. Testing Commands & Expectations

Run local validation before opening a PR (add `--offline --locked` in cached environments):

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --offline
cargo check --workspace --locked --offline
cargo run -p sweeprs-cli --offline -- rules validate --path rules
```

Layer-specific test expectations:
- **Core (`sweeprs-core`)**: Use neutral mock target IDs (`"unix_host"`, `"sandbox_target"`, `"guest_target"`), verifying `plan_digest`/`TargetProfile` mismatch rejection, `advisory_only` scan visibility + `BlockedByPolicy` apply gating, `SafetyPolicy` caps, and `QuarantineManager` budgets/merge-restore/prune.
- **Platform (`sweeprs-platform`)**: Cover symlink/TOCTOU refusal, NTFS reparse guards, symmetric `CleanupFilter` execution across `measure_path`/`quarantine_path`/`delete_path`, `TargetProfile` detection fixtures, and `--target <SPEC>` (`host`, `path:<dir>`, `docker:<name>`, `podman:<name>`, `wsl:<distro>`).
- **GUI Core (`sweeprs-gui-core`)**: Cover `GuiAppController`, `GuiBootstrap`, `group_catalog_for_tab`, and `TrayCapability`/`TrayMenuModel` offline via `cargo test --workspace --offline` (while checking `apps/sweeprs-gui` separately via `cargo check --manifest-path apps/sweeprs-gui/Cargo.toml --offline`).
- **CI Gates ([.github/workflows/ci.yml](.github/workflows/ci.yml))**: Changes must pass `rust-matrix`, `vendor-free-core-check`, `rules-and-docs-check` (schema + relative markdown links), and `supply-chain` (`cargo-deny`).

---

## 3. Pull Request Checklist

Complete [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md) and confirm all items below:

- [ ] Code compiles cleanly on MSRV **Rust 1.78+** (`Edition 2021`) and is dual-licensed `MIT OR Apache-2.0`.
- [ ] `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` pass.
- [ ] `crates/sweeprs-core/src/` keeps `#![forbid(unsafe_code)]`, passes `vendor-free-core-check`, and adds no sibling-crate or `tokio` dependencies.
- [ ] New or edited `rules/**/*.toml` files validate against [schemas/rule.schema.json](schemas/rule.schema.json), comply with [docs/RULE_AUTHORING_AND_GOVERNANCE.md](docs/RULE_AUTHORING_AND_GOVERNANCE.md), and record honest `verification_notes`.
- [ ] Platform boundary changes update [docs/PLATFORM_MATRIX.md](docs/PLATFORM_MATRIX.md) and include unit or fixture tests.
- [ ] Updated docs, [CATALOG.md](CATALOG.md), and relative markdown links pass `rules-and-docs-check`.
