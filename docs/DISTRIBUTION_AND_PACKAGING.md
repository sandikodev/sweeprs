# Cross-OS Distribution, Packaging & Enterprise Policy Guide

This guide explains how `sweeprs` turns one vendor-free, sync-first Rust engine into native binaries and idiomatic packages across Linux (`glibc` and `musl`), macOS, Windows, Android Termux, and minimal OCI containers—without duplicating policy or splitting the codebase.

> **Status Note:** Release workflows and packaging templates described here are **starter templates** (`Starter Template`) aligned to the verified `sweeprs` CLI, `sweeprs-tui`, `sweeprs-gui-core`, `apps/sweeprs-gui` (`cpui`), and `PolicyOverride` implementations. Linux (`x86_64` GNU) workspace tests and Windows native `apps/sweeprs-gui` builds have been run locally; native macOS, ARM64, Termux package builds, and signed release bundles remain pending CI/runner execution.

---

## 1. The Common Cross-OS Thread: One Vendor-Free Core, Native ABI Targets

Most cross-platform system utilities accumulate runtime shims (Python/Node interpreters, shell wrappers, or async executor pools) that complicate OS packaging. `sweeprs` avoids this by design (see [ADR 0001](adr/0001-vendor-free-core-and-sync-first-sdk.md)):

1. **Zero async runtime (`tokio` banned in [deny.toml](../deny.toml)):** `sweeprs` runs synchronously on `std::fs` and explicit trait ports, keeping binary size small and eliminating runtime/thread-pool portability surprises.
2. **Embedded starter rules (`sweeprs-rules`):** All 13 starter rule packs (`rules/**/*.toml`) are compiled into the binary via `EMBEDDED_RULE_PACK_SOURCES`, so `sweeprs` and `sweeprs-tui` run zero-config from a single binary while still supporting external `--rules-dir` packs.
3. **Strict edge FFI isolation (`sweeprs-platform`):**
   - **Unix targets** depend only on `libc` (`O_NOFOLLOW`, `openat(2)`, `unlinkat(2)`, `statvfs(2)`, `flock(2)`).
   - **Windows targets** depend only on `windows-sys` (`FILE_ATTRIBUTE_REPARSE_POINT` and Win32 filesystem primitives).
   - **`sweeprs-core`** has `#![forbid(unsafe_code)]` and zero OS/vendor coupling.

### Supported Native ABI / Libc Target Matrix

| Target Triple | `TargetProfile.target_id` / `abi` | Linkage & Toolchain Notes | Artifact Format |
| :--- | :--- | :--- | :--- |
| `x86_64-unknown-linux-gnu` | `"linux"` / `"gnu"` | Dynamically linked against `glibc` (`libc.so.6`); ideal for distro packages (`.deb`, `.rpm`, Arch). | `.tar.gz` |
| `x86_64-unknown-linux-musl` | `"linux"` / `"musl"` | Fully static musl binary; runs unmodified on Alpine, `FROM scratch` OCI images, and older glibc hosts. | `.tar.gz` |
| `aarch64-unknown-linux-musl` | `"linux"` / `"musl"` | Static ARM64 Linux binary for ARM servers, SBCs, and multi-arch containers (`aarch64-linux-gnu-gcc` cross-linker). | `.tar.gz` |
| `x86_64-apple-darwin` | `"mac_os"` / `"system"` | Native Intel macOS Mach-O binary (`libSystem`). | `.tar.gz` |
| `aarch64-apple-darwin` | `"mac_os"` / `"system"` | Native Apple Silicon macOS Mach-O binary (`libSystem`). | `.tar.gz` |
| `x86_64-pc-windows-msvc` | `"windows_native"` / `"msvc"` | Native Win32 PE executable built with MSVC toolchain. | `.zip` |
| `aarch64-linux-android` *(Termux)* | `"android"` / `"bionic"` | Built directly inside Termux (`cargo build --release --locked`) or via Android NDK targeting Bionic `libc` inside `$PREFIX` `ScopedSandbox`. | Termux local / `.deb` |

> **macOS Universal Binary Note:** Release CI publishes separate `x86_64-apple-darwin` and `aarch64-apple-darwin` archives so Homebrew and direct downloads remain lean. Packagers needing a universal Mach-O binary can combine the two extracted binaries with `lipo -create -output sweeprs ...` (and similarly for `sweeprs-tui`).

---

## 2. Mapping into Native OS Packaging Cultures

Every ecosystem below consumes the exact same workspace binaries (`sweeprs` from `sweeprs-cli` and `sweeprs-tui` from `sweeprs-tui`) built with `--locked`:

### 2.1 Debian / Ubuntu (`.deb` & APT)
- **Target:** `x86_64-unknown-linux-gnu` or `aarch64-unknown-linux-gnu`.
- **Conventions:** Install binaries to `/usr/bin/sweeprs` and `/usr/bin/sweeprs-tui`, default enterprise policy example to `/etc/sweeprs/policy.toml` (marked as `conffile` so admin edits are preserved across upgrades), and optional `systemd` units to `/lib/systemd/system/`.
- **Build tooling:** `cargo deb` or standard `debian/rules` invoking `cargo build --release --locked --offline`.

### 2.2 Arch Linux (AUR `PKGBUILD`)
- **Starter Template:** [packaging/arch/PKGBUILD.example](../packaging/arch/PKGBUILD.example).
- **Conventions:** Builds from tagged source archive with `--locked` (or packages prebuilt release tarballs in `-bin` variants), installs binaries to `/usr/bin/`, license files to `/usr/share/licenses/sweeprs/`, and optional `systemd` timer units to `/usr/lib/systemd/system/`.

### 2.3 Fedora / RHEL (RPM)
- **Target:** `x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu`.
- **Conventions:** Install binaries to `%{_bindir}/sweeprs` and `%{_bindir}/sweeprs-tui`, `%config(noreplace) %{_sysconfdir}/sweeprs/policy.toml`, and `%{_unitdir}/sweeprs-prune.{service,timer}`.
- **Immutable Variants (Silverblue / Kinoite):** Users on immutable OSTree hosts can run the static `musl` binary from `~/.local/bin` or layer via `rpm-ostree`; `sweeprs` detects `/run/ostree-booted`, sets `TargetProfile.is_immutable = true`, and automatically blocks mutations under `/usr`, `/ostree`, and `/sysroot`.

### 2.4 Alpine Linux (`APKBUILD`)
- **Starter Template:** [packaging/alpine/APKBUILD.example](../packaging/alpine/APKBUILD.example).
- **Conventions:** Targets `musl` natively (`abi = "musl"`), verifies Cargo dependencies offline/locked, and installs into `/usr/bin/`. Works seamlessly with Alpine's OpenRC init system and `linux-alpine-musl` rules.

### 2.5 Nix Flake (`nixpkgs` / NixOS)
- **Conventions:** Package with `rustPlatform.buildRustPackage` using `cargoLock.lockFile = ./Cargo.lock;` (zero network access during build).
- **Immutable Protection:** On NixOS (`/etc/NIXOS` or `/nix/store`), `sweeprs` detects `is_immutable = true` and unconditionally blocks mutation of `/nix/store` and `/usr`.

### 2.6 macOS (Homebrew Formula)
- **Starter Template:** [packaging/homebrew/sweeprs.rb.example](../packaging/homebrew/sweeprs.rb.example).
- **Conventions:** Downloads verified release tarballs (per-architecture `arm64` / `x86_64` or source build via `std_cargo_args`), installs `sweeprs` and `sweeprs-tui` into `#{bin}`, and drops documentation into `#{doc}`.
- **Distribution Note:** For broad Gatekeeper distribution outside Homebrew source builds, binaries should be codesigned (`codesign`) and notarized (`notarytool`) using Apple Developer credentials before release publication.

### 2.7 Windows (`winget` / `choco` / `scoop` / Portable ZIP / MSI)
- **Starter Templates (Headless CLI + TUI):**
  - **`winget`:** [packaging/winget/sweeprs.yaml.example](../packaging/winget/sweeprs.yaml.example) (`PackageIdentifier: sandikodev.sweeprs`, `Publisher: sandikodev`, `PackageName: sweeprs`) maps the `x86_64-pc-windows-msvc` `.zip` archive as a `portable` package exposing `sweeprs` and `sweeprs-tui`.
  - **Chocolatey (`choco`):** [packaging/chocolatey/sweeprs.nuspec.example](../packaging/chocolatey/sweeprs.nuspec.example) and [packaging/chocolatey/tools/chocolateyinstall.ps1.example](../packaging/chocolatey/tools/chocolateyinstall.ps1.example) install the same release `.zip` via `Install-ChocolateyZipPackage`, letting Chocolatey shim `sweeprs.exe` and `sweeprs-tui.exe`.
  - **Scoop (`scoop`):** [packaging/scoop/sweeprs.json.example](../packaging/scoop/sweeprs.json.example) exposes `sweeprs.exe` and optional `sweeprs-tui.exe` (removable from `"bin"` for CLI-only buckets) with `checkver` / `autoupdate` wired to GitHub releases and `SHA256SUMS.txt`.
- **Enterprise Fleet & Signing:** Enterprise fleet deployments can wrap the headless binaries in WiX MSI installers and deploy `policy.toml` under `%ProgramData%\sweeprs\policy.toml`. Production Windows releases should Authenticode-sign `sweeprs.exe`, `sweeprs-tui.exe`, and any MSI/NSIS installers to prevent SmartScreen warnings.

### 2.8 Scheduled Quarantine Hygiene (`systemd` Service & Timer)
- **Starter Templates:** [packaging/systemd/sweeprs-prune.service.example](../packaging/systemd/sweeprs-prune.service.example) and [packaging/systemd/sweeprs-prune.timer.example](../packaging/systemd/sweeprs-prune.timer.example).
- **Purpose:** Keeps `QuarantineManager` storage bounded without manual intervention by running `sweeprs quarantine prune --max-age-days 14` daily with systemd sandboxing directives (`NoNewPrivileges=yes`, `PrivateTmp=yes`, `ProtectSystem=strict`).

### 2.9 Minimal OCI Container (`musl` Static Binary)
Because `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` link statically with zero shared libraries, container images can copy `sweeprs` directly into `scratch`, `gcr.io/distroless/static`, or `alpine:latest`:

```dockerfile
FROM scratch
COPY sweeprs /usr/local/bin/sweeprs
ENTRYPOINT ["/usr/local/bin/sweeprs"]
```

Inside containers, `PlatformDetector` sets `BoundaryPosture::Container`, restricting rules to `sandbox_compatible = true`.

### 2.10 Desktop GUI & Multi-DE System Tray Bundles (`apps/sweeprs-gui`)

The optional desktop frontend splits cleanly into two layers:

1. **Framework-Agnostic Controller (`crates/sweeprs-gui-core`):** Lives in the root Cargo workspace, passes `cargo test --workspace --offline`, and owns `GuiAppController`, `GuiBootstrap`, `GuiTab` catalog grouping, target switching (`host`, `path:<dir>`, `docker:<name>`, `podman:<name>`, `wsl:<distro>`), and `TrayMenuModel` / `TrayCapability` detection.
2. **Native `cpui` Desktop Shell (`apps/sweeprs-gui`):** Excluded from root `Cargo.toml` (`exclude = ["apps/sweeprs-gui"]`) with its own `[workspace]` table in [apps/sweeprs-gui/Cargo.toml](../apps/sweeprs-gui/Cargo.toml) because it uses Rust edition 2024 (`rust-version = "1.92"`). Uses `cpui` (`winit` + `softbuffer` + `swash` + `AccessKit`) with zero WebView/Chromium/Node dependencies (see [apps/sweeprs-gui/README.md](../apps/sweeprs-gui/README.md)).

Installer / tray packaging details ([apps/sweeprs-gui/packaging/sweeprs-setup.nsi](../apps/sweeprs-gui/packaging/sweeprs-setup.nsi)):

| OS | Installer / Bundle Formats | Runtime & Tray Dependencies |
| :--- | :--- | :--- |
| **Windows** | NSIS `.exe` (`sweeprs-setup.nsi`) / standalone `.exe` | Pure CPU rendering (no WebView2), `tray-icon` (`Shell_NotifyIcon`) with embedded Common-Controls v6 manifest (`build.rs`), Visual Studio C++ Build Tools + NSIS for building. The script stages all binaries/docs/icon in one directory and is invoked with absolute `/DSTAGE` and `/DDIST` (plus `/DVERSION`), because makensis resolves relative paths inconsistently across versions. |
| **macOS** | `.app` & `.dmg` | Pure CPU rendering, `tray-icon` (`NSStatusItem`), Xcode Command Line Tools (`codesign` / `notarytool` for distribution). |
| **Linux** | Binary / `.deb` / `.AppImage` | Pure CPU rendering (`libxkbcommon`, `libfontconfig`) and **StatusNotifierItem (SNI)** via pure-Rust D-Bus `ksni`. |

**Multi-DE Linux Tray Behavior (`DesktopEnvironment`):**
- **KDE Plasma & XFCE:** Native StatusNotifierItem (SNI) host works out of the box via `ksni`.
- **GNOME Shell:** Requires the **AppIndicator and KStatusNotifierItem Support** extension (`gnome-shell-extension-appindicator`) for SNI tray icons to appear in the top bar.
- **wlroots / Tiling WMs (Hyprland, Sway, i3):** Requires an SNI-capable bar (`waybar` tray module, `swaybar`, `polybar`); the tray menu always includes **Show / Hide Window** at the top so left-click-only AppIndicator bars remain ergonomic.
- **Headless / TTY Sessions:** Detected as `TrayBackendSupport::HeadlessNoTray`; tray initialization is skipped cleanly.

---

## 3. Enterprise `policy.toml` Configuration & Precedence

`sweeprs` loads operator and fleet guardrails via `PolicyOverride` ([crates/sweeprs-core/src/policy.rs](../crates/sweeprs-core/src/policy.rs)) and `discover_policy_override` ([crates/sweeprs-mcp/src/server.rs](../crates/sweeprs-mcp/src/server.rs)), using OS search paths defined in `default_system_policy_paths` ([crates/sweeprs-platform/src/lib.rs](../crates/sweeprs-platform/src/lib.rs)).

See [packaging/enterprise/policy.toml.example](../packaging/enterprise/policy.toml.example) for a complete annotated `PolicyOverride` (`schema_version = 1`) template.

### 3.1 Exact Precedence Rules

1. **CLI / MCP Explicit Override (Highest Priority):**
   - `--policy-file <PATH>` (accepted globally by `sweeprs` for `profile`, `scan`, `apply`, `analyze`, `quarantine`, and `mcp serve`).
   - When `--policy-file` is provided, **only** that file is loaded; system discovery paths are skipped, and a missing or invalid file fails closed immediately.
   - `--allow-host-bridge` overrides `allow_host_bridge = true` on top of the loaded `SafetyPolicy`.
2. **Automatic Discovery (`discover_policy_override`):**
   - When `--policy-file` is omitted, `sweeprs` iterates through `default_system_policy_paths(&profile)` in order and loads the **first existing file** (`policy.toml` is checked before `policy.json` in each directory).
   - **Important:** Files are not merged across tiers; the first discovered file supplies overrides over `SafetyPolicy::default_for(&profile)`. To enforce mandatory enterprise policy on multi-user systems, administrators can deploy the system policy path (`C:\ProgramData\sweeprs\policy.toml`, `/etc/sweeprs/policy.toml`, `/Library/Application Support/sweeprs/policy.toml`, or `$PREFIX/etc/sweeprs/policy.toml`) and pass `--policy-file` explicitly in managed wrapper scripts / MCP server configs.

### 3.2 Per-Target Search Order (`default_system_policy_paths`)

| `target_id` | Search Order (`policy.toml` then `policy.json` in each directory) |
| :--- | :--- |
| **`linux` / `windows_wsl`** | 1. `$XDG_CONFIG_HOME/sweeprs/`<br>2. `$HOME/.config/sweeprs/`<br>3. `/etc/sweeprs/` |
| **`mac_os`** | 1. `$XDG_CONFIG_HOME/sweeprs/`<br>2. `$HOME/Library/Application Support/sweeprs/`<br>3. `$HOME/.config/sweeprs/`<br>4. `/Library/Application Support/sweeprs/`<br>5. `/etc/sweeprs/` |
| **`windows_native`** | 1. `%APPDATA%\sweeprs\` (fallback `<home_dir>\AppData\Roaming\sweeprs\`)<br>2. `%ProgramData%\sweeprs\` (fallback `C:\ProgramData\sweeprs\`) |
| **`android` (Termux)** | 1. `$XDG_CONFIG_HOME/sweeprs/`<br>2. `$HOME/.config/sweeprs/`<br>3. `$PREFIX/etc/sweeprs/` (from `attributes["termux_prefix"]` / `$TERMUX_PREFIX` / `$PREFIX`) |

### 3.3 Supported `PolicyOverride` Keys (`schema_version = 1`)

| Key | Type | Effect on `SafetyPolicy` / `QuarantineManager` |
| :--- | :--- | :--- |
| `schema_version` | `u32` (default `1`) | Must be `1` (`CURRENT_SCHEMA_VERSION`); unsupported versions fail closed. |
| `max_risk_tier` | `"safe" \| "moderate" \| "caution" \| "destructive"` | Caps maximum permitted `RiskTier` during `scan` and `apply`. |
| `max_bytes_per_run` | `u64` (bytes) | Caps cumulative reclaimed/projected bytes per `apply` run. |
| `min_free_headroom_bytes` | `u64` (bytes) | Minimum free disk space preserved on the quarantine volume before staging (`BlockedByPolicy` if insufficient). |
| `allow_permanent_delete` | `bool` | Enables or disables `ExecutionMode::PermanentDelete`. |
| `allow_host_bridge` | `bool` | Permits accessing `host_bridge_prefixes` (e.g., `/mnt/<drive>`) inside `IsolatedGuest` environments. |
| `allow_privileged_override` | `bool` | Controls `BoundaryPosture::PrivilegedOverride` elevation allowances. |
| `enforce_confined_roots` | `bool` | Enforces `TargetProfile.confined_roots` sandbox boundaries. |
| `enforce_immutable_protection` | `bool` | Enforces immutable root protection (`/usr`, `/ostree`, `/nix/store`, `/sysroot`). |
| `extra_protected_prefixes` | `Vec<PathBuf>` | Appended to `SafetyPolicy.protected_prefixes` (never replaces built-in protections). |
| `quarantine_dir` | `PathBuf` | Overrides default user quarantine directory (`$XDG_DATA_HOME/sweeprs/quarantine` or `%LOCALAPPDATA%\sweeprs\quarantine`). |
| `quarantine_max_total_bytes` | `u64` (bytes) | Configures `QuarantineManager::new_with_budget` total staging cap. |

---

## 4. Release Artifacts & Checksum Verification

Tagging `vX.Y.Z` triggers [.github/workflows/release.yml](../.github/workflows/release.yml), which builds `sweeprs` and `sweeprs-tui` with `--release --locked` across all 6 target triples and publishes:

- `sweeprs-vX.Y.Z-<target>.tar.gz` (Unix/macOS) or `.zip` (Windows)
- `SHA256SUMS.txt` containing SHA-256 digests for every archive

See [packaging/README.md](../packaging/README.md) for local verification commands (`sha256sum -c` / `Get-FileHash`).
