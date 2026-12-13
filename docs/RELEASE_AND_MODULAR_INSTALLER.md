# Modular Release & Declarative Installer Specification

> **Status:** Pre-Alpha Engineering & Trial Specification. No public `v*` tag is published until explicit maintainer sign-off.

This document defines how `sweeprs` packages, verifies, and installs its modular components across **Linux**, **Windows**, and **macOS**—via **CLI installers**, **OS package managers**, **GUI Setup Wizard**, and **GUI Settings**.

---

## 1. Modular Artifact Architecture (2-Tier Bundles)

`sweeprs` separates **lightweight headless tooling** from **desktop GUI assets** so servers, containers, and AI agents never download desktop dependencies unless requested:

| Component ID | Artifact / Binary | Default in CLI Installer | Default in GUI Installer | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `cli` | `sweeprs` (`sweeprs-cli` + `sweeprs mcp serve`) | **Enabled** | **Enabled** | Core CLI, `analyze`, `duplicates`, `startup`, `quarantine`, and synchronous JSON-RPC 2.0 MCP server. |
| `tui` | `sweeprs-tui` | Optional | Optional | Interactive terminal UI (`--ansi` / `--plain`) for SSH and headless hosts. |
| `gui` | `sweeprs-gui` (`cpui` + system tray) | Optional | **Enabled** | Native CPU-rendered desktop GUI + OS tray (`tray-icon` / `ksni`). |
| `skills` | `sweeprs-skills.tar.gz` (`skills/sweeprs-*`) | Optional | Optional | Agentic `SKILL.md` playbooks installed into `~/.agents/skills/`. |

---

## 2. Target & Archive Naming Matrix

All release archives carry a deterministic tag (`vX.Y.Z` or `v0.0.0-<sha>` during `workflow_dispatch` trial runs) and must match `SHA256SUMS.txt`:

| Target Triple | Headless Bundle (`cli` + `tui`) | Desktop GUI Bundle (`gui`) | Notes |
| :--- | :--- | :--- | :--- |
| `x86_64-unknown-linux-gnu` | `sweeprs-<tag>-x86_64-unknown-linux-gnu.tar.gz` | `sweeprs-gui-<tag>-x86_64-unknown-linux-gnu.tar.gz` | glibc Linux desktop & server |
| `x86_64-unknown-linux-musl` | `sweeprs-<tag>-x86_64-unknown-linux-musl.tar.gz` | — | Static musl CLI/TUI for Alpine/containers |
| `aarch64-unknown-linux-musl` | `sweeprs-<tag>-aarch64-unknown-linux-musl.tar.gz` | — | Static ARM64 musl CLI/TUI |
| `x86_64-apple-darwin` | `sweeprs-<tag>-x86_64-apple-darwin.tar.gz` | `sweeprs-gui-<tag>-x86_64-apple-darwin.tar.gz` | Intel macOS |
| `aarch64-apple-darwin` | `sweeprs-<tag>-aarch64-apple-darwin.tar.gz` | `sweeprs-gui-<tag>-aarch64-apple-darwin.tar.gz` | Apple Silicon macOS |
| `x86_64-pc-windows-msvc` | `sweeprs-<tag>-x86_64-pc-windows-msvc.zip` | `sweeprs-gui-<tag>-x86_64-pc-windows-msvc.zip` + NSIS `.exe` | Windows 10/11 (Common-Controls v6 manifest embedded) |

---

## 3. Declarative CLI Installers (`scripts/install.sh` & `scripts/install.ps1`)

Both installers support declarative component selection, dry-run inspection, custom install prefix, and mandatory SHA-256 checksum verification against `SHA256SUMS.txt` before extracting binaries:

```bash
# Linux / macOS: default minimal (cli)
./scripts/install.sh --dry-run

# Declarative selection (cli + tui + gui + skills)
./scripts/install.sh --components cli,tui,gui,skills --prefix "$HOME/.local"
```

```powershell
# Windows PowerShell: declarative dry-run
.\scripts\install.ps1 -Components cli,gui,skills -DryRun
```

### Supported Flags

| Unix (`install.sh`) | Windows (`install.ps1`) | Default | Behavior |
| :--- | :--- | :--- | :--- |
| `--components <list>` | `-Components <list>` | `cli` | Comma-separated subset of `cli`, `tui`, `gui`, `skills`. |
| `--version <tag>` | `-Version <tag>` | `latest` | Release tag (e.g. `v0.1.0-alpha`) or `latest`. |
| `--prefix <dir>` | `-Prefix <dir>` | `~/.local` / `%LOCALAPPDATA%\Programs\sweeprs` | Target installation root. |
| `--dry-run` | `-DryRun` | `false` | Prints resolved URLs, checksum verification plan, and destination paths without network/disk writes. |

---

## 4. GUI Setup Wizard & Post-Install Runtime Capabilities

- **Windows NSIS Wizard ([apps/sweeprs-gui/packaging/sweeprs-setup.nsi](../apps/sweeprs-gui/packaging/sweeprs-setup.nsi)):** Packages `sweeprs-gui.exe` alongside optional CLI `PATH` registration and desktop/Start Menu shortcuts.
- **Runtime Settings (`Settings > General` & `Settings > Agentic / Integrations`):** After installation, users can manage active capabilities directly inside `sweeprs-gui`:
  - Toggle system tray & minimize-to-tray behavior.
  - Copy the exact JSON-RPC 2.0 MCP server configuration (`sweeprs mcp serve`) for Claude Desktop, Cursor, OpenCode, Zed, or Antigravity.
  - Install `skills/sweeprs-*` (`sweeprs-safe-cleanup`, `sweeprs-wsl-audit`, `sweeprs-rule-authoring`) into `~/.agents/skills/` directly from the UI.

---

## 5. Pre-Alpha Trial Runbook (Before Tagging)

Before creating any `v*` tag:

1. Run local workspace & GUI verification (`cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test --workspace`, `cargo run -p sweeprs-cli -- rules validate --path rules`).
2. Test `scripts/install.sh --dry-run --components cli,tui,gui,skills` and `scripts/install.ps1 -Components cli,tui,gui,skills -DryRun`.
3. Trigger GitHub Actions `.github/workflows/release.yml` via `workflow_dispatch` (which builds `v0.0.0-<sha>` artifacts without creating a public GitHub Release) and inspect all 6 target builds + `SHA256SUMS.txt`.
4. Only after explicit maintainer approval (`"oke rilis"`), create and push the signed tag (`git tag v0.1.0-alpha && git push origin v0.1.0-alpha`).
