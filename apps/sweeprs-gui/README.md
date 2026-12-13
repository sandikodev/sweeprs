# sweeprs Native Desktop GUI & System Tray (`apps/sweeprs-gui`)

> **Build Status Note:** `apps/sweeprs-gui` is intentionally **excluded** from the root Cargo workspace (`exclude = ["apps/sweeprs-gui"]` in `Cargo.toml`) because it targets Rust **edition 2024** (`rust-version = "1.92"`) for `cpui`, while the core workspace targets Rust `1.78+`.

`sweeprs-gui` is a native CPU-rendered Rust desktop GUI and cross-DE system tray built on [`cpui`](https://github.com/DEEIX-AI/cpui) (`winit` + `softbuffer` + `swash` + `AccessKit`), wrapping [`sweeprs-gui-core`](../../crates/sweeprs-gui-core/Cargo.toml) and the single policy-gated `sweeprs-core` / `sweeprs-rules` / `sweeprs-platform` engine. Zero cleanup policy or filesystem traversal logic is duplicated in the UI layer.

---

## 1. Architecture & Safety Invariants

- **Pure-Rust CPU Rendering (`src/`):**
  - `src/state.rs` & `src/worker.rs` run `GuiAppController` (`sweeprs-gui-core`) on a background worker thread and stream `WorkerEvent` updates to the `cpui::App` loop.
  - `src/views/` implements CCleaner-inspired views (`Health Check`, `Custom Clean`, `Disk Analyzer`, `Duplicate Finder`, `Startup & Apps`, `Quarantine`, `Virtual Targets`, `Settings`) without WebView2, Chromium, or Node/JS bundlers.
  - Permanent deletion (`ExecutionMode::PermanentDelete`) is never triggered directly from scan results or tray actions; it requires an explicit `ExecutionPlan` + typing the exact SHA-256 `plan_digest` + confirmation checkbox.
- **Cross-DE System Tray (`src/tray_bridge.rs`):**
  - **Windows / macOS:** `tray-icon` (`0.28`) with an embedded Win32 Common-Controls v6 manifest ([`sweeprs-gui.manifest`](sweeprs-gui.manifest) via [`build.rs`](build.rs)) so `comctl32.dll` v6 entry points (`TaskDialogIndirect`, `SetWindowSubclass`) resolve cleanly on Windows.
  - **Linux:** D-Bus StatusNotifierItem (`ksni` `0.3`) supporting KDE Plasma, GNOME (with AppIndicator extension), XFCE, Hyprland, Sway, and i3.

---

## 2. System Prerequisites

### Linux (GNOME / KDE Plasma / XFCE / wlroots)

- Rust `1.92+` (`clang` + `lld` configured in `.cargo/config.toml` for fast incremental linking).
- Standard X11/Wayland/Fontconfig runtime libraries (`libxkbcommon`, `libfontconfig`, `dbus`).
- **GNOME Shell:** Enable the **AppIndicator and KStatusNotifierItem Support** extension (`gnome-shell-extension-appindicator`).
- **wlroots (Sway / Hyprland + Waybar):** Enable the `tray` module in Waybar.

### Windows (Native MSVC + NSIS)

- **Build Tools:** Visual Studio 2022 Build Tools (`Desktop development with C++` / `link.exe` + Windows SDK).
- **Installer (Optional):** NSIS (`makensis`, e.g. `winget install NSIS.NSIS`) for [`packaging/sweeprs-setup.nsi`](packaging/sweeprs-setup.nsi).

---

## 3. Running & Building

```bash
# Run directly on Linux / macOS / Windows
cargo run --manifest-path apps/sweeprs-gui/Cargo.toml

# Release build
cargo build --release --manifest-path apps/sweeprs-gui/Cargo.toml
```

For hot-reload development from **Linux/WSL2** (`./scripts/dev-linux.sh gui-run`) or **Windows PowerShell** targeting the WSL repository (`\\wsl.localhost\Ubuntu\home\dev\ccleaner-rust\scripts\dev-windows.cmd -Job gui-run`), see the root [README.md](../../README.md).

### Offline Workspace Verification

```bash
cargo test --workspace --offline
cargo check --manifest-path apps/sweeprs-gui/Cargo.toml --offline
```
