# `sweeprs` Roadmap & Conformance Status

This roadmap tracks `sweeprs` (initiated and stewarded by **sandikodev**; see [MAINTAINERS.md](../MAINTAINERS.md)) from foundational Rust contracts to live cross-platform verification and distribution. Every phase follows the **Foundation-First** invariant in [AGENTS.md](../AGENTS.md): domain safety gates land before adapters, packaging, and UI surfaces.

---

## Completed Baseline (Phases 0–4)

Phases 0–4 are implemented and pass offline workspace tests on Linux. Architectural contracts live in [ARCHITECTURE.md](../ARCHITECTURE.md), and the full crate, CLI, MCP, skill, and 13-pack (57-rule) inventory lives in [CATALOG.md](../CATALOG.md).

| Phase | Scope | Landed Deliverables | Canonical Reference |
| :--- | :--- | :--- | :--- |
| **Phase 0** | Foundation & Vendor-Free Contracts | `sweeprs-core` (`#![forbid(unsafe_code)]`, zero vendor terms), `TargetProfile`, `SafetyPolicy`, `QuarantineManager`, `EngineEvent`, ADRs `0001`–`0003`, [deny.toml](../deny.toml) | [ARCHITECTURE.md](../ARCHITECTURE.md) |
| **Phase 1** | Core Engine, Filters & CLI | `DefaultCleanerEngine<P, R>`, symmetric `CleanupFilter`, `sweeprs-rules` + [schemas/rule.schema.json](../schemas/rule.schema.json), `sweeprs-cli` (`profile`, `rules`, `analyze`, `scan`, `apply`, `quarantine`) | [CATALOG.md](../CATALOG.md) |
| **Phase 2** | Platform Hardening & Target Routing | `HostPlatformAdapter` (`O_NOFOLLOW`/`openat`/`unlinkat`/`statvfs`/`flock`, Windows reparse guards, WSL `IsolatedGuest`, Termux `ScopedSandbox`, `policy.toml` discovery, mocked `AdbBridge`), `sweeprs targets list` / `--target <SPEC>` (`host`, `path:<dir>`, `docker:<name>`, `podman:<name>`, `wsl:<distro>`) | [PLATFORM_MATRIX.md](PLATFORM_MATRIX.md) |
| **Phase 3** | Agentic Ecosystem (MCP & Skills) | Sync stdio JSON-RPC 2.0 `sweeprs-mcp` (`9` tools incl. `disk_analyze`, `list_targets`, `scan_cleanup`, `apply_cleanup`, `3` resources, `3` prompts), `skills/sweeprs-*` playbooks | [AGENTIC_MCP_AND_SKILLS.md](AGENTIC_MCP_AND_SKILLS.md) |
| **Phase 4** | TUI, GUI Core & Automation | `sweeprs-tui` (`PlainTextRenderer` + pure-Rust VT100 `AnsiRenderer`), `crates/sweeprs-gui-core` (`GuiAppController`, `GuiBootstrap`, multi-DE `TrayMenuModel`, tested offline), `apps/sweeprs-gui` native CPU-rendered GUI (`cpui` + `tray-icon` / `ksni`), starter `systemd` / Windows (`winget`, `choco`, `scoop`, NSIS) packaging templates | [DISTRIBUTION_AND_PACKAGING.md](DISTRIBUTION_AND_PACKAGING.md) |

---

## Phase 5 — Verification, Distribution & Extensions (Remaining)

**Goal:** Promote starter rule packs and packaging templates from synthetic Linux fixtures to live multi-OS CI conformance, signed releases, hardware-verified Android transport, and optional desktop evaluation.

### 5.1 Live CI Hardware, VM & Container Runs
- Execute [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) on hosted runners: `rust-matrix` (Linux GNU/musl, macOS, Windows MSVC) and `container-conformance` (`debian:bookworm-slim`, `alpine:latest`, `fedora:latest`, `archlinux:latest`).
- Run live VM and hardware verification across macOS (TCC/APFS), Windows native (NTFS junctions), WSL2 (`IsolatedGuest` `/mnt/<drive>` boundary), and Android/Termux to replace starter `verification_notes` in `rules/**/*.toml` with concrete target evidence.
- Expand the cross-platform regression corpus for `O_NOFOLLOW` symlinks, NTFS reparse points, `min_age_hours`, `exclude_globs` scan/apply symmetry, and `advisory_only` candidates.

### 5.2 Distro Repository Publishing & Signed Releases
- Run tagged releases via [`.github/workflows/release.yml`](../.github/workflows/release.yml) to publish binaries and `SHA256SUMS.txt` across all 6 target triples.
- Add Apple `codesign`/`notarytool` notarization for macOS archives and Authenticode signing for Windows `.zip`/MSI artifacts.
- Fill `REPLACE_WITH_*` digests and publish downstream packages from [packaging/](../packaging/) (`PKGBUILD`, `APKBUILD`, Homebrew, Winget `sandikodev.sweeprs`, Chocolatey, Scoop, `.deb`/`.rpm`), plus `launchd` and Windows Task Scheduler quarantine-prune templates.

### 5.3 ADB & Shizuku Android Transport
- Validate `AdbBridge` allowlisted read-only probes (`getprop`, `pm path`) against physical Android devices over USB/wireless ADB rather than mock `CommandRunner` fixtures alone.
- Design and implement a binder IPC adapter for `ShizukuBridge` so `AndroidTransport::ShizukuBridge` can graduate from advisory-only to scoped, verified execution. Deferred by [ADR 0005](adr/0005-shizuku-advisory-only.md) until a physical device + binder-IPC ADR amendment exist; the transport stays advisory-only (`reachable: false`) until then.

### 5.4 Desktop GUI & Multi-DE Tray Verification (`apps/sweeprs-gui`)
- `crates/sweeprs-gui-core` (`GuiAppController`, `GuiBootstrap`, `TrayMenuModel`, `TrayCapability`) is implemented and passes `cargo test --workspace --offline`.
- [apps/sweeprs-gui](../apps/sweeprs-gui/README.md) provides a native CPU-rendered desktop GUI (`cpui` + `winit` + `softbuffer` + `swash` + `AccessKit`) and multi-DE system tray (`tray-icon` on Windows/macOS with Common-Controls v6 manifest, D-Bus `ksni` on Linux), excluded from root `Cargo.toml` because it uses Rust edition 2024 (MSRV 1.92). It compiles and launches on Windows native and compiles on Linux.
- Remaining gate: `.deb` packaging plus smoke-test tray hosts across GNOME (AppIndicator extension), KDE Plasma, XFCE, wlroots (`waybar`), and macOS. NSIS `.exe`, `.dmg`, and Linux `.AppImage` bundling is wired and was verified end-to-end by a non-tag `release.yml` trial run (artifacts produced, no GitHub Release published).

### 5.5 Target Verification & Publishing Matrix (Remaining Gates)

| Target / Track | Current Evidence | Phase 5 Remaining Gate |
| :--- | :--- | :--- |
| **Linux GNU & musl Containers** | Offline unit/E2E tests + CI workflow defined | Live `container-conformance` runs (`debian`, `alpine`, `fedora`, `archlinux`) |
| **macOS (`x86_64` / `arm64`)** | Static rule validation + mock adapter tests | Live VM/host TCC/APFS runs + `codesign`/`notarytool` + Homebrew publish |
| **Windows Native & WSL2** | Static rule validation + mock adapter tests | Live Win32 NTFS junction & WSL2 `/mnt/<drive>` runs + Authenticode + Winget/Choco/Scoop publish |
| **Android (Termux / ADB / Shizuku)** | Mock `CommandRunner` + Termux path tests | Physical ADB device runs + binder IPC adapter for `ShizukuBridge` |
| **Desktop GUI (`apps/sweeprs-gui`)** | `sweeprs-gui-core` offline tests pass; `cpui` binary compiles & launches on Windows; NSIS `.exe` / `.dmg` / `.AppImage` bundle successfully in a non-tag `release.yml` trial | Live multi-DE tray smoke tests + `.deb` bundling |
| **Distro Repos & Scheduled Timers** | Starter manifests in [packaging/](../packaging/) (`winget`, `choco`, `scoop`, `systemd`, etc.) | Live AUR / Alpine / `.deb` / `.rpm` / Windows manager submissions + `launchd` & Task Scheduler templates |

> **Honest Status Rule:** Starter `verification_notes` in `rules/**/*.toml` remain marked pending until live VM, container, or hardware runs succeed in CI or documented maintainer environments.

### Phase 5 Remaining Exit Criteria
- All CI jobs (`rust-matrix`, `vendor-free-core-check`, `rules-and-docs-check`, `supply-chain`, `container-conformance`) pass green on hosted runners.
- Non-Linux rule packs carry live OS/VM verification evidence in `verification_notes` per [RULE_AUTHORING_AND_GOVERNANCE.md](RULE_AUTHORING_AND_GOVERNANCE.md).
- Tagged releases publish checksummed, signed artifacts and active downstream distro packages.
- Physical Android `AdbBridge` probes pass and `ShizukuBridge` IPC architecture is either implemented or explicitly deferred via ADR.

---

## Explicitly Out of Scope

- **Windows Registry Cleaning:** Intentionally excluded; `sweeprs` focuses strictly on auditable filesystem hygiene.
- **Embedded Shell Scripts in Rules:** Rule files remain pure declarative TOML; external maintenance tools stay `advisory_only = true`.
