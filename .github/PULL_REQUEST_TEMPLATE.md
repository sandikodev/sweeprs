## Summary

<!-- Describe what this PR changes and why. Link the related issue or ADR if applicable. -->

## Architectural Routing

Select every layer touched by this PR (see `docs/IDEAS_AND_PROPOSALS.md` and `AGENTS.md`):

- [ ] **Core Invariant** (`crates/sweeprs-core`) — ADR added/updated in `docs/adr/`
- [ ] **Platform Adapter** (`crates/sweeprs-platform`) — boundary rules updated in `docs/PLATFORM_MATRIX.md`
- [ ] **Declarative Rules** (`rules/**/*.toml` / `crates/sweeprs-rules`) — complies with `docs/RULE_AUTHORING_AND_GOVERNANCE.md`
- [ ] **Frontend / Agent Surface** (`crates/sweeprs-cli`, `crates/sweeprs-mcp`, `crates/sweeprs-tui`, `skills/`)
- [ ] **Documentation / CI** (`README.md`, `docs/`, `.github/`)

## Engineering & Safety Checklist

- [ ] **Core Purity:** `crates/sweeprs-core/src/` keeps `#![forbid(unsafe_code)]`, introduces zero OS/vendor terms (`vendor-free-core-check`), and adds zero dependencies on sibling crates or `tokio`.
- [ ] **Supply-Chain & Offline Discipline:** `Cargo.toml` / `Cargo.lock` changes satisfy `deny.toml` (`cargo-deny`) and minimal-dependency rules.
- [ ] **Symmetric `scan` / `apply`:** Any `CleanupFilter` (`exclude_globs`, `min_age_hours`, `include_hidden`), `SafetyPolicy`, or `authorize_path` check applies identically during measurement, quarantine, and deletion.
- [ ] **TOCTOU & Link Safety:** Traversal/mutation uses non-following symlink/reparse checks (`O_NOFOLLOW` / `openat` / `st_dev` on Unix, reparse checks on Windows).
- [ ] **Honest Verification Notes:** All `verification_notes` in `rules/**/*.toml` and PR claims reflect commands actually executed after the final edit (no fabricated OS/device runs).
- [ ] **Documentation Sync:** Updated `ARCHITECTURE.md`, `docs/ENGINEERING_PLAYBOOK.md`, `docs/PLATFORM_MATRIX.md`, `docs/AGENTIC_MCP_AND_SKILLS.md`, and `docs/ROADMAP.md` where applicable.

## Verification Executed

List exact commands run after your final edit and their observed outcomes:

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] `rules-and-docs-check` (rule schema validation + relative markdown link check)
- [ ] `vendor-free-core-check`
