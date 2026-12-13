# Maintainers & Governance

`sweeprs` is an open-source, community-stewarded Rust project (`MIT OR Apache-2.0`) committed to auditable, deterministic, and reversible filesystem hygiene.

---

## 1. Project Stewardship & Attribution

| Role | Handle | Scope |
| :--- | :--- | :--- |
| **Project Initiator & Lead Steward** | **sandikodev** | Original architecture, core domain contracts (`sweeprs-core`), platform safety boundaries, initial CLI/MCP/TUI/GUI architecture, and release stewardship. |

All workspace crates (`Cargo.toml` and `apps/sweeprs-gui/src-tauri/Cargo.toml`) attribute `sandikodev` and track upstream development at <https://github.com/sandikodev/sweeprs>.

---

## 2. Transparent Community Ownership

- **Open Governance:** Design changes, new rule packs, platform adapters, and packaging targets are discussed publicly via GitHub issues, pull requests, and Architecture Decision Records ([docs/adr/](docs/adr/)).
- **No Proprietary Gatekeeping:** `sweeprs` is dual-licensed under `MIT OR Apache-2.0`. Core safety invariants—including `#![forbid(unsafe_code)]` and vendor-freedom in `crates/sweeprs-core`, two-phase `plan_digest` verification, and symmetric `CleanupFilter` execution—are documented in [AGENTS.md](AGENTS.md) and enforced automatically in [`.github/workflows/ci.yml`](.github/workflows/ci.yml).
- **Honest Verification Policy:** Target rules and packaging templates must never claim live OS verification without recorded evidence (see [docs/RULE_AUTHORING_AND_GOVERNANCE.md](docs/RULE_AUTHORING_AND_GOVERNANCE.md) and [docs/ROADMAP.md](docs/ROADMAP.md)).

---

## 3. Consensus & Decision Model

1. **Routine Changes (Docs, Rule Fixes, Tests, Packaging Templates):**
   - Require passing CI checks (`rust-matrix`, `vendor-free-core-check`, `rules-and-docs-check`, `supply-chain`) and approval from at least one maintainer with write access to the affected area.
2. **Boundary & Safety-Sensitive Changes (`sweeprs-core`, `sweeprs-platform`, `sweeprs-mcp`):**
   - Require explicit review against [AGENTS.md](AGENTS.md), [docs/ENGINEERING_PLAYBOOK.md](docs/ENGINEERING_PLAYBOOK.md), and [SECURITY.md](SECURITY.md), plus regression tests covering failure modes (symlinks, NTFS reparse points, isolated guest bridges, filter symmetry).
3. **Architectural & Contract Changes:**
   - Significant changes to core traits, wire schemas (`schema_version`), or dependency rules require a new ADR under [docs/adr/](docs/adr/) and lazy consensus among active maintainers (minimum 72-hour review window unless resolving an active security vulnerability).
   - If consensus stalls on a strategic or safety question, the Lead Steward (**sandikodev**) holds tie-breaking stewardship to preserve project invariants and security posture.

---

## 4. Co-Maintainer Onboarding

Contributors who demonstrate sustained, high-craft stewardship may be invited (or nominated) to become co-maintainers for specific areas (e.g., Core/Platform, Rule Packs, MCP/Skills, Packaging, or Desktop GUI):

1. **Track Record:** Consistent merged contributions following [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md), thoughtful PR reviews, and adherence to [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
2. **Area Ownership:** Demonstrated familiarity with the relevant threat model ([SECURITY.md](SECURITY.md)) and verification workflows (`cargo test --workspace --offline`, container conformance, or native OS testing).
3. **Nomination & Consensus:** Any existing maintainer may propose a candidate; confirmation requires consensus from existing maintainers and acknowledgment by the candidate.
4. **Onboarding Steps:**
   - Add the new maintainer handle, scope, and review focus to the table in Section 1 of this file.
   - Configure branch-protection / `CODEOWNERS` / security advisory access as appropriate.
   - Walk through release verification (`SHA256SUMS.txt`), `policy.toml` defaults, and security disclosure SLAs in [SECURITY.md](SECURITY.md).

---

## 5. Stepping Down & Continuity

Maintainers may step down to emeritus status at any time without obligation. If the Lead Steward is unreachable for an extended period (90+ days) during an urgent release or security event, active co-maintainers may coordinate continuity through repository governance consensus while upholding [AGENTS.md](AGENTS.md) and [SECURITY.md](SECURITY.md).
