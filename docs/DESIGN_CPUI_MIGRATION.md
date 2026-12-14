# Design Document: Native Rust Desktop GUI Migration (`DEEIX-AI/cpui`) & CCleaner v7 Ergonomics

- **Author / Initiator:** `sandikodev` & contributors
- **Status:** Approved & In Implementation
- **Target Crates:** `crates/sweeprs-gui-core`, `apps/sweeprs-gui`

---

## 1. Context & Problem Statement

`sweeprs` initially scaffolded `apps/sweeprs-gui` using **Tauri v2** (WebView2 on Windows, WebKitGTK 4.1 + `libayatana-appindicator3` on Linux, plus HTML/JS frontend glue). While functional, Tauri introduced significant runtime and contributor friction:

1. **Heavy Binary & Runtime Dependency Chain:** 421+ crates, WebKitGTK/AppIndicator system header requirements on Linux, and WebView2 bootstrapper assumptions on Windows.
2. **State Synchronization Overhead:** Every UI state transition required JSON serialization across `#[tauri::command]` IPC bridges into JavaScript DOM rendering.
3. **CCleaner-Grade Interactive Ergonomics:** Achieving CCleaner v7's responsive tree checkboxes, live scan-result recalculation, sortable virtualized file tables, non-blocking circular scan progress, and unified Light/Dark/Auto theming is cleaner and faster in immediate-mode native Rust.

---

## 2. Solution: Native CPU-Rendered Rust GUI (`cpui`)

We replace the Tauri shell in `apps/sweeprs-gui` with **`cpui` (`0.1.3`, Apache-2.0)** — an immediate-mode CPU-rendered Rust GUI framework built on `winit`, `softbuffer`, `swash`, `cpui-icons`, and `AccessKit`:

- **Zero GPU / WebView Dependency:** Runs anywhere (bare-metal laptops, VMs, WSLg, X11, Wayland, Windows) with ~27 MB idle memory and instant startup.
- **Sync-First Architecture Preserved:** Zero `tokio` runtime in either workspace root (`deny.toml`) or `apps/sweeprs-gui`. Heavy filesystem operations run on dedicated OS worker threads communicating with the UI via `std::sync::mpsc` + `cpui::Waker`.
- **Cross-DE Native System Tray:**
  - **Windows & macOS:** `tray-icon` (`default-features = false`, `Shell_NotifyIcon` / `NSStatusItem`) driven directly on the event loop / tray thread + `cpui::Waker`.
  - **Linux (KDE, GNOME, XFCE, Hyprland, Sway, i3):** Pure-Rust D-Bus `StatusNotifierItem` via `ksni` (`default-features = false`, `features = ["blocking"]`) — eliminating C GTK / `libappindicator` build dependencies while cleanly downgrading on headless TTY sessions.
  - **Close-to-Tray Lifecycle:** `cpui::run_in_background` + `App::close_requested` minimizes/hides the window to the tray when `show_tray_icon` is active, and restores via tray click or menu action (`AppControl::open_window`).

---

## 3. Feature & UX Mapping from CCleaner v7.14

Based on visual inspection of CCleaner v7.14 across all workflows, `sweeprs` adopts its clean task-based hierarchy while stripping commercial upsells, paywalls, telemetry sharing, and unsafe auto-mutations (such as blind Windows Registry deletion or kernel driver updates):

| CCleaner v7 Section | `sweeprs` Equivalent (`GuiTab`) | Implementation & Safety Posture |
| --- | --- | --- |
| **Shell & Sidebar** | Collapsible Navy-Slate Rail + Light/Dark/Auto Theme | `Categorized` vs `Flat` menu mode, hamburger collapse (`≡`), live badge counts, target indicator, **zero upsell buttons**. |
| **Health Check** | `HealthCheck` | Sweepy hero screen $\rightarrow$ non-blocking circular progress ring $\rightarrow$ 4-card breakdown (*Junk & Temp*, *Browsers*, *Dev & Toolchains*, *System Advisories*) $\rightarrow$ 1-click **Quarantine Safe Items**. |
| **Custom Clean** | `CustomClean` | 3 sub-tabs (`Junk`, `Browser`, `Advisories`), accordion tree with **tri-state checkboxes**, `Select all` / `Reset`, **`Configure` modal** (*Trusted Cookie Domains*, *Files to Clean*, *Files to Ignore*, *24h Age Guard*), `Your scan results` sortable table with expandable file breakdown, sticky footer (`Check now` / `Check again` / `Clean up safely (stored first)` / `Erase permanently…`), and **running-browser prompt** (`Close running browsers?`). |
| **Tools: Disk Analyzer** | `DiskAnalyzer` | Drive/folder selector, file category breakdown (*Archives, Media, Logs/Temp, Dev Artifacts, Other*), ranked largest entries with proportional size bars, boundary-safe read-only walk. |
| **Tools: Duplicate Finder** | `DuplicateFinder` | Scope picker (`All user roots` / `Custom folder`), match criteria (*Name*, *Size*, *SHA-256 Content*), ignore filters (*Zero-byte*, *Hidden*), grouped duplicate clusters $\rightarrow$ **Quarantine selected** (`SafetyPolicy` enforced). |
| **Quarantine** *(sweeprs exclusive)* | `Quarantine` | Stage inspection, 1-click atomic `Restore` (directory merge + overwrite toggle), single-entry `Purge`, and `Prune older than N days`. |
| **Speed Up: Startup & Apps** | `StartupAndApps` | Multi-tab inspector (`Startup Apps`, `Scheduled / Services`, `Installed Packages`) inspecting Linux `.config/autostart`, macOS `LaunchAgents`, and Windows `HKCU Run` / `winget` / `scoop` / `dpkg` safely without destructive blind edits. |
| **Virtual Targets** *(sweeprs exclusive)* | `VirtualTargets` | Switch seamlessly between `host`, `wsl:<distro>`, `docker:<container>`, `podman:<container>`, and `path:<dir>` with `BoundaryPosture` & `PrivilegeLevel` inspection. |
| **Manage & Personalize** | `Settings` | 7 sub-tabs: `General` (Light/Dark/Auto theme cards, tray behavior), `Menu` (`Categorized` / `Flat`, landing tab), `Scheduling`, `Includes & Exclusions` (persisted user overrides), `Privacy` (zero-telemetry guarantee), `Policy` (effective `SafetyPolicy` readouts), `About` (Sweepy mascot, `sandikodev`, `MIT OR Apache-2.0`). |

---

## 4. Mascot & Visual Identity (`Sweepy the Fox`)

- **Asset Path:** [docs/assets/sweepy-mascot.png](assets/sweepy-mascot.png) (512×512 RGBA transparent PNG), [apps/sweeprs-gui/assets/sweepy-icon.png](../apps/sweeprs-gui/assets/sweepy-icon.png) (256×256), and [apps/sweeprs-gui/assets/sweepy.ico](../apps/sweeprs-gui/assets/sweepy.ico).
- **Licensing:** 100% original illustration created for `sweeprs`, distributed cleanly under `MIT OR Apache-2.0` with no third-party character copyright encumbrances.
- **Ensemble direction:** [docs/MASCOT_AND_COMMUNITY.md](MASCOT_AND_COMMUNITY.md) records the agreed user-context-first philosophy, proposed original Indonesian-fauna companions, IP guardrails, community roles, and the planned colorful-to-subtle visual evolution. Sweepy remains the public protagonist; supporting characters must appear only for the problem they represent and must never add engine semantics.

---

## 5. Boundary Invariants Preserved

1. **`sweeprs-core` Purity:** Remains `#![forbid(unsafe_code)]` and vendor-free (enforced by CI `vendor-free-core-check`).
2. **Single Source of Truth:** All file matching, symlink/reparse guards, age/glob filters, `plan_digest` verification, and quarantine operations execute inside `sweeprs-core`, `sweeprs-rules`, and `sweeprs-platform` via `sweeprs-gui-core`.
3. **Root Workspace Isolation:** `apps/sweeprs-gui` remains excluded from root `Cargo.toml` (`MSRV 1.78`) because `cpui` requires `Rust 1.89+` (`edition = 2024`), keeping headless/CLI/MCP builds ultra-fast and compatible with older distro toolchains.
