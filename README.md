<div align="center">

<img src="docs/assets/sweepy-mascot.png" alt="Sweepy the Fox — sweeprs mascot" width="210" />

# `sweeprs`

**Fast, zero-bloat, cross-platform system cleaner in Rust — Native GUI, CLI, TUI & AI-Agent-Friendly MCP alternative to CCleaner.**

*Lightweight (~27 MB RAM), zero telemetry, and configurable to your system — built for everyday desktops, power users, WSL/containers, and AI agents.*

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-0f766e.svg)](LICENSE-MIT)
[![Rust](https://img.shields.io/badge/rust-1.78%2B%20core%20%7C%201.92%2B%20cpui-ea580c.svg)](Cargo.toml)
[![Core Safety](https://img.shields.io/badge/sweeprs--core-forbid(unsafe__code)-1e293b.svg)](crates/sweeprs-core/src/lib.rs)
[![Rule Packs](https://img.shields.io/badge/rule%20packs-13%20packs%20%7C%2057%20rules-0284c7.svg)](CATALOG.md)

**Project Initiator & Lead Steward:** [**sandikodev**](MAINTAINERS.md)

</div>

---

## Why `sweeprs`?

Traditional PC cleaners often bundle useful disk hygiene with upsells, telemetry, opaque registry edits, or risky one-click deletes. `sweeprs` rebuilds the entire cleanup experience on transparent, safety-first Rust:

- **Lightweight Native Desktop GUI (No Electron):** Familiar CCleaner-style workflow (*Health Check*, *Custom Clean*, *Disk Analyzer*, *Duplicate Finder*, *Startup & Apps*, *Quarantine*, *Virtual Targets*, and *Light/Dark/Auto* themes) rendered natively on CPU via [`cpui`](https://github.com/DEEIX-AI/cpui) — **zero WebView2/Chromium**, ~27 MB idle memory, and native system tray (`Windows`, `macOS`, `KDE`, `GNOME`, `XFCE`, `Hyprland`, `Sway`, `i3`).
- **System-Native Configuration:** All preferences (theme, layout, schedules, includes/exclusions, and optional Quarantine undo buffer) live cleanly in your OS's standard config directory (`~/.config/sweeprs/gui-preferences.toml` on Linux, `~/Library/Application Support/sweeprs/gui-preferences.toml` on macOS, `%APPDATA%\sweeprs\gui-preferences.toml` on Windows).
- **AI-Agent-Friendly (`MCP` + `SKILL.md`):** Built-in stdio JSON-RPC 2.0 Model Context Protocol server (`sweeprs mcp serve`) with policy guardrails and ready-to-use `SKILL.md` playbooks so AI assistants can audit and clean safely without rogue `rm -rf`.
- **One Engine, Four Interfaces:** Native GUI, CLI, interactive TUI, and MCP server all run on the exact same policy-gated engine (`CleanerEngine`, `SafetyPolicy`, `PlatformAdapter`) — zero duplicated rules or inconsistent behavior.
- **Works Across Hosts, WSL & Containers:** Safely target `host`, `wsl:<distro>`, `docker:<container>`, `podman:<container>`, or isolated `path:<dir>` sandboxes under strict privilege and filesystem boundaries.
- **Zero Telemetry & Open Governance:** 100% open source (`MIT OR Apache-2.0`), zero tracking, zero ads, and transparent community rule packs ([CATALOG.md](CATALOG.md), [CONTRIBUTING.md](CONTRIBUTING.md), [MAINTAINERS.md](MAINTAINERS.md)).

### Built for Every Workflow

| Who You Are | Recommended Interface | What You Get |
| :--- | :--- | :--- |
| **Desktop Users** | `sweeprs-gui` (Native `cpui`) | Visual Health Check, Custom Clean, Disk Analyzer, Duplicate Finder & System Tray |
| **Terminal & DevOps** | `sweeprs` (CLI) / `sweeprs-tui` | Scriptable JSON/JSONL pipelines, interactive VT100 TUI, WSL & container cleanup |
| **AI Agents & IDEs** | `sweeprs mcp serve` | Agent-friendly MCP tools, `policy.toml` safety caps & `SKILL.md` playbooks |

---

## Part I — Capabilities & Status

| Capability | Status | Details |
| :--- | :--- | :--- |
| **13 Embedded Rule Packs (57 Rules)** | **Works Today** | Covers Browsers, Text Editors & IDEs, Dev Toolchains, Flatpak/Snap, Containers, and OS packs (Linux, macOS, Termux, Windows native & WSL); see [CATALOG.md](CATALOG.md). |
| **Native Rust Desktop GUI (`apps/sweeprs-gui`)** | **Native `cpui` (v0.1.3)** | Pure CPU-rendered Rust UI (`winit` + `softbuffer` + `swash` + `AccessKit`) + `tray-icon` (Windows/macOS) & D-Bus `ksni` (Linux), Light/Dark/Auto themes, and full CCleaner-parity workflow (requires Rust 1.92+). |
| **Desktop GUI Core (`crates/sweeprs-gui-core`)** | **Works Today** | Framework-agnostic `GuiAppController`, `DuplicateFinder`, `StartupAndApps`, `GuiPreferences`, `TrayMenuModel`, and `DesktopEnvironment` detection. |
| **Boundary-Safe Disk Analyzer & Duplicate Finder** | **Works Today** | Read-only size ranking and SHA-256 duplicate detection without following symlinks/NTFS reparse points or crossing Unix filesystems (`st_dev`). |
| **Digest-Bound Cleanup & Quarantine** | **Works Today** | `scan` $\rightarrow$ SHA-256 `plan_digest` $\rightarrow$ `apply --mode quarantine` with atomic manifests, directory-merge `restore`, `purge`, and TTL `prune`. |
| **AI Agent MCP Server & Skills** | **Works Today** | Synchronous stdio JSON-RPC 2.0 server (`sweeprs mcp serve`) exposing tools, resources, and prompts, paired with [skills/](skills/) playbooks. |
| **Enterprise / Operator `policy.toml`** | **Works Today** | Auto-discovers `policy.toml` / `policy.json` (or `--policy-file`) to enforce `max_risk_tier`, `max_bytes_per_run`, protected prefixes, and `--allow-host-bridge`. |
| **Interactive Terminal UI (`sweeprs-tui`)** | **Works Today** | Pure-Rust VT100 `AnsiRenderer` and `PlainTextRenderer` (`--ansi` / `--plain` / `NO_COLOR`). |
| **Release CI & Packaging Templates** | **Starter Templates** | Tag workflow ([release.yml](.github/workflows/release.yml)), NSIS setup script ([sweeprs-setup.nsi](apps/sweeprs-gui/packaging/sweeprs-setup.nsi)), and manifests under [packaging/](packaging/) (`winget`, `choco`, `scoop`, `PKGBUILD`, `APKBUILD`, Homebrew, `systemd`). |
| **Blind Windows Registry Auto-Delete** | **Intentionally Out of Scope** | `sweeprs` never silently mutates OS stability-critical registry hives; system tuning relies on transparent inspection and `advisory_only` guidance. |

---

## Part II — Quickstart

<div align="center">
  <img src="docs/assets/demo-cli-tui.gif" alt="sweeprs CLI and MCP workflow demo" width="760" />
</div>

### 1. Build & Run the Native Desktop GUI (`cpui`)

Requires Rust **1.92+**:

```bash
git clone https://github.com/sandikodev/sweeprs.git
cd sweeprs

# Run the native CPU-rendered desktop app & system tray
cargo run --release --manifest-path apps/sweeprs-gui/Cargo.toml
```

See [apps/sweeprs-gui/README.md](apps/sweeprs-gui/README.md) for WSL-to-Windows cross-compilation (`x86_64-pc-windows-msvc` + NSIS installer) and Linux DE tray integration (`KDE`, `GNOME`, `XFCE`, `Hyprland`, `Sway`, `i3`).

### 2. Install & Run CLI / TUI / MCP

Requires Rust **1.78+**:

```bash
cargo install --path crates/sweeprs-cli
# Optional interactive terminal UI:
cargo install --path crates/sweeprs-tui
```

#### 30-Second Safe Cleanup

```bash
# 1. Preview what can be cleaned (read-only dry run -> outputs a plan + SHA-256 digest)
sweeprs scan --max-risk safe --out-plan /tmp/sweeprs-plan.json

# 2. Move matched files to recoverable Quarantine (never permanent delete by default)
sweeprs apply --plan-file /tmp/sweeprs-plan.json --digest sha256:<plan_digest> --mode quarantine

# 3. Inspect quarantined items, restore if needed, or prune old entries
sweeprs quarantine list
sweeprs quarantine restore <entry_id>
sweeprs quarantine prune --max-age-days 14
```

#### Explore Disk, Duplicates & Virtual Targets

```bash
# Detect current OS/sandbox profile & discover available virtual targets (host, WSL, Docker, Podman)
sweeprs profile
sweeprs targets list

# Scope a scan cleanly to a sandbox directory or virtual target
sweeprs --target path:/tmp/my-sandbox scan --max-risk safe --out-plan /tmp/sandbox-plan.json
# Other supported specs: --target host | --target docker:<name> | --target podman:<name> | --target wsl:<distro>

# Rank largest directories/files safely (never follows symlinks or NTFS reparse points)
sweeprs analyze ~ --max-depth 3 --top 15 --min-mb 10

# Find duplicate files (SHA-256) or inspect startup & installed apps
sweeprs duplicates ~ --min-kb 100
sweeprs startup
```

#### AI Agent MCP Server & Terminal UI

```bash
# Start synchronous stdio JSON-RPC 2.0 MCP server (for Claude, Cursor, Windsurf, etc.)
sweeprs mcp serve

# Or launch the interactive terminal UI
sweeprs-tui
```

For OS-specific `policy.toml` discovery order, see [docs/DISTRIBUTION_AND_PACKAGING.md](docs/DISTRIBUTION_AND_PACKAGING.md). For MCP contracts and agent `SKILL.md` playbooks ([safe-cleanup](skills/sweeprs-safe-cleanup/SKILL.md), [wsl-audit](skills/sweeprs-wsl-audit/SKILL.md), [rule-authoring](skills/sweeprs-rule-authoring/SKILL.md)), see [docs/AGENTIC_MCP_AND_SKILLS.md](docs/AGENTIC_MCP_AND_SKILLS.md).

---

## Part III — Architecture & Community Hub

<div align="center">
  <img src="docs/assets/architecture-flow.svg" alt="sweeprs Two-Phase Digest and Quarantine Safety Flow" width="100%" />
  <br/><br/>
  <img src="docs/assets/config-hierarchy.svg" alt="sweeprs Universal Configuration Architecture" width="100%" />
</div>

```text
apps/sweeprs-gui (cpui + tray-icon/ksni) ─┐
crates/sweeprs-cli (CLI)                  ├─► crates/sweeprs-gui-core (GUI state, TrayModel, Inspector, Duplicates)
crates/sweeprs-tui (VT100 Terminal UI)    ├─► crates/sweeprs-platform (OS Probes, Win32/WSL/macOS/Linux/Termux Guards)
crates/sweeprs-mcp (JSON-RPC 2.0)         ├─► crates/sweeprs-rules    (TOML Packs, Schema Validator, Catalog)
                                          └─► crates/sweeprs-core     (#![forbid(unsafe_code)], CleanerEngine, SafetyPolicy, Quarantine)
```

| Area | Document | Responsibility |
| :--- | :--- | :--- |
| **Application & Artifact Catalog** | [CATALOG.md](CATALOG.md) | Auto-generated catalog from `rules/` covering all 13 rule packs (57 rules) |
| **System Architecture** | [ARCHITECTURE.md](ARCHITECTURE.md) | Hexagonal workspace map, `CleanerEngine`, `plan_digest`, `SafetyPolicy`, and `QuarantineManager` |
| **Native GUI Design Doc** | [docs/DESIGN_CPUI_MIGRATION.md](docs/DESIGN_CPUI_MIGRATION.md) | Migration architecture from Tauri to `cpui`, 57-screen CCleaner v7 UX parity matrix, and safety limits |
| **Mascots, Community & User Contexts** | [docs/MASCOT_AND_COMMUNITY.md](docs/MASCOT_AND_COMMUNITY.md) | Sweepy and the proposed Indonesian-fauna ensemble, user-first device contexts, IP/originality guardrails, community roles, and the colorful-to-subtle visual evolution |
| **Desktop GUI Shell** | [apps/sweeprs-gui/README.md](apps/sweeprs-gui/README.md) | Native `cpui` binary + cross-DE tray integration + WSL-to-Windows cross-compilation & NSIS bundling |
| **Maintainers & Governance** | [MAINTAINERS.md](MAINTAINERS.md) | Attribution (`sandikodev`), community ownership, consensus model, and co-maintainer onboarding |
| **Engineering Covenant** | [AGENTS.md](AGENTS.md) | Core architectural invariants (`#![forbid(unsafe_code)]`, vendor-free core) and AI guardrails |
| **Engineering Playbook** | [docs/ENGINEERING_PLAYBOOK.md](docs/ENGINEERING_PLAYBOOK.md) | Systems mental models, TOCTOU/atomicity/budget blindspots, and review checklist |
| **Distribution & Packaging** | [docs/DISTRIBUTION_AND_PACKAGING.md](docs/DISTRIBUTION_AND_PACKAGING.md) | Cross-OS ABI targets, [packaging/](packaging/) templates, `policy.toml` precedence, and release workflows |
| **Proposals & Routing** | [docs/IDEAS_AND_PROPOSALS.md](docs/IDEAS_AND_PROPOSALS.md) | Decision tree routing ideas to Core (ADR), Platform, `rules/*.toml`, Frontends, or Packaging |
| **Community Discussions (RFCs)** | [docs/COMMUNITY_DISCUSSIONS.md](docs/COMMUNITY_DISCUSSIONS.md) | Open architectural, UX, and systems trade-offs (TUI direction, taxonomy, Virtual Targets, MSRV) |
| **Platform Matrix** | [docs/PLATFORM_MATRIX.md](docs/PLATFORM_MATRIX.md) | `TargetProfile`, ABI (`gnu`/`musl`/`bionic`/`msvc`/`system`), privilege, and isolation boundaries |
| **Rule Governance** | [docs/RULE_AUTHORING_AND_GOVERNANCE.md](docs/RULE_AUTHORING_AND_GOVERNANCE.md) | Rule schema ([schemas/rule.schema.json](schemas/rule.schema.json)), `RiskTier` rubric, prohibited patterns, and verification |
| **Agentic MCP & Skills** | [docs/AGENTIC_MCP_AND_SKILLS.md](docs/AGENTIC_MCP_AND_SKILLS.md) | JSON-RPC 2.0 MCP tools, `policy.toml`, and `SKILL.md` specs |
| **Roadmap & Conformance** | [docs/ROADMAP.md](docs/ROADMAP.md) | Completed baseline summary and remaining Phase 5 verification and publishing milestones |
| **Decision Records** | [docs/adr/](docs/adr/) | ADRs [0001](docs/adr/0001-vendor-free-core-and-sync-first-sdk.md), [0002](docs/adr/0002-two-phase-digest-and-quarantine-by-default.md), [0003](docs/adr/0003-symmetric-filtering-and-kernel-nofollow.md) |
| **Contributing & Security** | [CONTRIBUTING.md](CONTRIBUTING.md) / [SECURITY.md](SECURITY.md) | Contribution tracks, test expectations, PR checklist, and vulnerability/boundary threat model |

### Local Build, Hot-Reload & Cross-Host Development

`sweeprs` supports fast, isolated hot-reload development from **both** a Linux/WSL2 Ubuntu shell and a Windows PowerShell host pointing at the same WSL repository—without build artifact collisions:

- **Linux / WSL2 (`x86_64-unknown-linux-gnu`):** [`bacon.toml`](bacon.toml) and [`scripts/dev-linux.sh`](scripts/dev-linux.sh) define standard watcher jobs (`check`, `test`, `clippy`, `gui-check`, `gui-run`, `cli-profile`). *(Optional speedup: configure `clang` + `lld` or `mold` in your personal `~/.cargo/config.toml`.)*
- **Windows PowerShell (local clone or `\\wsl.localhost\<Distro>\...`):** [`scripts/dev-windows.cmd`](scripts/dev-windows.cmd) / [`scripts/dev-windows.ps1`](scripts/dev-windows.ps1) resolves the repo root automatically, isolates `CARGO_TARGET_DIR` to `%LOCALAPPDATA%\sweeprs-target-win` when run from a UNC/WSL path (avoiding `target/` collisions and slow 9P I/O), and uses `cargo watch --poll` on UNC shares so WSL edits trigger reliable rebuilds.

#### 1. Install Watcher (`bacon`, or `cargo-watch` for `\\wsl.localhost` polling)

```bash
# Linux / WSL2 Ubuntu (also ensure clang and lld are installed)
cargo install --locked bacon
```

```powershell
# Windows PowerShell (requires Visual Studio Build Tools with C++ / `link.exe` for MSVC builds)
cargo install --locked bacon
# Optional fallback if native FS notifications miss changes over \\wsl.localhost:
cargo install --locked cargo-watch
```

#### 2. Run Hot-Reload Dev Loops

```bash
# Linux / WSL2 Ubuntu
./scripts/dev-linux.sh check       # default: workspace cargo check on save
./scripts/dev-linux.sh test        # workspace cargo test on save
./scripts/dev-linux.sh clippy      # workspace clippy on save
./scripts/dev-linux.sh gui-check   # check apps/sweeprs-gui on save
./scripts/dev-linux.sh gui-run     # auto-restart native cpui GUI on save
./scripts/dev-linux.sh cli-profile # run `sweeprs profile` on save
```

```powershell
# Windows PowerShell (from a local clone or \\wsl.localhost\<Distro>\... UNC path)
# Using dev-windows.cmd avoids PowerShell UNC ExecutionPolicy prompts:
.\scripts\dev-windows.cmd -Job check
.\scripts\dev-windows.cmd -Job test
.\scripts\dev-windows.cmd -Job gui-run
```

> **Tip:** You can also run `bacon` directly inside the repo root on Linux (`bacon gui-run`, `bacon test`), or press `c` (check), `t` (test), `l` (clippy), or `g` (gui-run) inside the `bacon` TUI.

#### 3. Standard Verification Gates

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --offline
```
