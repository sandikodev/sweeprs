# `sweeprs` Platform Matrix and Behavioral Boundaries

This document defines the cross-platform detection model, policy defaults, and filesystem safety boundaries enforced by the vendor-free core (`TargetProfile`, `SafetyPolicy`, `CleanupFilter` in `sweeprs-core`) and implemented by `sweeprs-platform` (`PlatformAdapter`, including `authorize_path`).

## 1. Domain Model Mapping (`TargetProfile`)

At scan and apply time, `PlatformAdapter::detect_profile()` constructs a vendor-neutral `TargetProfile` describing the runtime environment:

| Field | Core Type | Purpose |
| :--- | :--- | :--- |
| `target_id` | `String` | Target runtime identifier supplied by `sweeprs-platform` (`"linux"`, `"mac_os"`, `"android"`, `"windows_native"`, `"windows_wsl"`) |
| `family_tags` | `Vec<String>` | Upstream family tags (e.g., `["ubuntu", "debian"]`, `["arch"]`, `["fedora", "rhel"]`, `["alpine"]`, `["macos", "darwin"]`, `["termux", "android"]`, `["windows"]`) |
| `abi` | `String` | Active ABI/libc identifier (`"gnu"`, `"musl"`, `"bionic"`, `"msvc"`, `"system"`, `"unknown"`) |
| `init_system` | `Option<String>` | Active init/service manager (`"systemd"`, `"openrc"`, `"runit"`, `"launchd"`, `"windows-scm"`, `"unknown"`) |
| `is_immutable` | `bool` | `true` on read-only system-tree OSes (Fedora Silverblue/Kinoite, NixOS, SteamOS) |
| `privilege` | `PrivilegeLevel` | `ScopedSandbox`, `User`, `Elevated`, `Root` (`satisfies(required)`) |
| `boundary` | `BoundaryPosture` | `DirectHost`, `IsolatedGuest`, `ScopedSandbox`, `Container`, `PrivilegedOverride` |
| `arch` | `String` | Target CPU architecture (e.g., `x86_64`, `aarch64`) |
| `home_dir` | `PathBuf` | Resolved user home directory |
| `temp_dir` | `PathBuf` | Resolved platform temporary directory |
| `cache_dir` | `PathBuf` | Resolved user cache root |
| `confined_roots` | `Vec<PathBuf>` | Allowed sandbox root boundaries (enforced when `SafetyPolicy.enforce_confined_roots = true`) |
| `denied_prefixes` | `Vec<PathBuf>` | Adapter-supplied protected/denied prefixes (e.g., SIP/TCC, `/system`, `/mnt/wsl`, immutable system roots, `C:\Windows`) |
| `attributes` | `BTreeMap<String, String>` | Adapter-supplied metadata (e.g., `host_bridge_prefixes`, `wsl_distro_name`, `termux_prefix`) |

`SafetyPolicy::default_for(&TargetProfile)` derives conservative environment boundaries automatically (`max_bytes_per_run = 10 GiB`, `allow_host_bridge = false`, `allow_privileged_override = false`, `enforce_immutable_protection = true`, `enforce_confined_roots = true`). During `scan` and `apply`, `DefaultCleanerEngine` enforces both `SafetyPolicy` and `PlatformAdapter::authorize_path(&path, &profile, &policy)` alongside symmetric `CleanupFilter` traversal.

---

## 2. Cross-Platform Summary Matrix

| `target_id` | `abi` | Default `BoundaryPosture` | Default `PrivilegeLevel` | Primary Rule Packs | Key Isolation & Safety Guard |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `"linux"` | `"gnu"` / `"musl"` | `DirectHost` (or `Container`) | `User` (optional `Root`) | `rules/common/dev-caches.toml`, `rules/linux/*.toml` | Immutable `/usr` & `/ostree` & `/nix/store` guard; `abi_allowlist` & `family_tags` filtering; `O_NOFOLLOW`/non-following symlink checks |
| `"mac_os"` | `"system"` | `DirectHost` | `User` | `rules/common/dev-caches.toml`, `rules/macos/system-dev.toml` | SIP & TCC privacy `denied_prefixes` (`Mail`, `Photos`, `Messages`, `Safari`, etc.); APFS / Time Machine snapshot advisories |
| `"android"` | `"bionic"` | `ScopedSandbox` | `ScopedSandbox` | `rules/common/dev-caches.toml`, `rules/android/termux.toml` | `confined_roots` scoped strictly to `$PREFIX` & `$HOME`; `allow_privileged_override = false` under `PrivilegedOverride` |
| `"windows_native"` | `"msvc"` | `DirectHost` | `User` (testable `Elevated`) | `rules/common/dev-caches.toml`, `rules/windows/native.toml` | No NTFS junction / reparse-point traversal; system caches require `Elevated` |
| `"windows_wsl"` | `"gnu"` / `"musl"` | `IsolatedGuest` | `User` (guest `Root` isolated) | `rules/common/dev-caches.toml`, `rules/windows/wsl-guest.toml` | `allow_host_bridge = false` blocks `attributes["host_bridge_prefixes"]` (`/mnt/<drive>`); `ext4.vhdx` compaction is `MaintenanceAdvisory` (`advisory_only = true`) |

---

## 3. Linux (`target_id = "linux"`)

### 3.1 ABI Diversity: GNU (`"gnu"`) vs. Alternative libc (`"musl"`)
- **GNU (`abi = "gnu"`):** Covers Debian, Ubuntu, Pop!_OS, Linux Mint (`rules/linux/debian-ubuntu.toml`), Arch Linux, EndeavourOS, Manjaro (`rules/linux/arch.toml`), and Fedora, RHEL, Rocky, AlmaLinux (`rules/linux/fedora-rhel.toml`).
- **musl (`abi = "musl"`):** Covers Alpine Linux, postmarketOS, and Void Linux musl (`rules/linux/alpine-musl.toml`).
- **Rule Matching:**
  - `RuleDefinition.abi_allowlist` (aliasing legacy `libc_allowlist`) restricts rules whose cache formats, package managers, or tooling assume a specific ABI (for example, `apk` cache in `/var/cache/apk`).
  - An empty `abi_allowlist` matches any `abi` on the allowed `target_ids`; a non-empty `abi_allowlist` requires a case-insensitive match against `TargetProfile.abi`.
  - `RuleDefinition.family_tags` (aliasing legacy `distro_families`) matches against `TargetProfile.family_tags` parsed from `/etc/os-release` (`ID` and `ID_LIKE`).

### 3.2 Init Systems (`systemd`, `openrc`, `runit`)
`TargetProfile.init_system` guides log and runtime-state cleanup behavior:
- **`systemd`** (Debian, Ubuntu, Arch, Fedora): System journals live under `/var/log/journal` or `/run/log/journal`. Rules targeting system logs MUST require `PrivilegeLevel::Root` and preserve active journal structure (never unlink live rotated files without age checks or `advisory_only` guidance such as `journalctl --vacuum-time` / `--vacuum-size`).
- **`openrc`** (Alpine, Gentoo, Artix OpenRC): Service logs reside under `/var/log/` (e.g., `/var/log/rc.log` and service-specific subdirectories); `/run/openrc` holds active service state and MUST NEVER be targeted.
- **`runit`** (Void Linux, Artix runit): Supervised `svlogd` directories under `/var/log/<service>/` contain active `current`, `lock`, and rotated `@*.s` / `@*.u` logs. Rules MUST exclude `current`, `lock`, and `*.pid` via `exclude_globs`.

### 3.3 Immutable Distributions (`is_immutable = true`)
Supported immutable systems include **Fedora Silverblue / Kinoite / Sericea**, **NixOS**, and **SteamOS**:
- Detection checks read-only root/ostree markers (`/run/ostree-booted`, `/etc/NIXOS`, `/nix/store`, `/etc/steamos-readonly`, `VARIANT_ID`) and sets `TargetProfile.is_immutable = true` and populates `denied_prefixes`.
- **Behavioral Boundaries:**
  - Any candidate targeting `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/ostree`, `/nix/store`, or `/sysroot` is unconditionally rejected by `SafetyPolicy::validate_candidate` (when `enforce_immutable_protection = true`) and `HostPlatformAdapter::authorize_path`.
  - Traditional mutable package caches (`/var/cache/dnf`, `/var/cache/apt`) do not apply or are absent; user-level caches (`~/.cache`, Flatpak user caches under `~/.var/app/*/cache`) remain eligible under `PrivilegeLevel::User`.
  - System image garbage collection (`rpm-ostree cleanup`, `nix-collect-garbage`) MUST be modeled as `advisory_only = true` rules, never executed via shell invocations.

### 3.4 Container Detection (`BoundaryPosture::Container`)
- Detection checks `/.dockerenv`, `/run/.containerenv`, container environment variables (`container=podman`/`docker`), and `/proc/1/cgroup` markers.
- When `BoundaryPosture::Container` (`is_isolated() == true`) is active:
  - Only rules with `sandbox_compatible = true` are eligible.
  - Host kernel, bootloader (`/boot`), systemd host journals, and block-device/VHD rules are skipped (`SkippedRule`).
  - Rules in `rules/linux/*.toml` intended for image-layer cleanup respect `min_age_hours` identically during `scan` and `apply`.

---

## 4. macOS (`target_id = "mac_os"`, `abi = "system"`)

`rules/macos/system-dev.toml` covers developer and user-space caches while strictly honoring Apple filesystem semantics and user privacy protections.

### 4.1 Supported Cleanup Scopes
- **User Caches**: Explicitly scoped subdirectories under `~/Library/Caches/*` (subject to mandatory `exclude_globs` for active Apple system daemons, locks, and crash/auth state).
- **User Logs**: `~/Library/Logs/Homebrew` and `~/Library/Logs/DiagnosticReports` (with `min_age_hours` to avoid deleting active session logs).
- **Xcode & Apple Developer Artifacts**:
  - `~/Library/Developer/Xcode/DerivedData` (`TargetKind::BuildArtifact`)
  - `~/Library/Developer/Xcode/iOS DeviceSupport` (gated at `RiskTier::Caution` with `advisory_only = true`)
  - `~/Library/Caches/org.swift.swiftpm` and `~/Library/Caches/CocoaPods`
- **Homebrew Caches**: `~/Library/Caches/Homebrew` (or `$HOMEBREW_CACHE`, `TargetKind::PackageCache`).

### 4.2 APFS & Time Machine Snapshot Warnings
- On APFS volumes with local Time Machine snapshots enabled, unlinking or quarantining large directories (such as `DerivedData` or simulator runtimes) moves blocks into snapshot retention rather than freeing disk space immediately.
- Rules and platform reports surface clear `verification_notes` / `PlatformWarning` advisories explaining that space may only become reclaimable after Time Machine local snapshots expire or are thinned by macOS.

### 4.3 TCC Privacy Boundary & SIP (`denied_prefixes`)
macOS Transparency, Consent, and Control (TCC) gates access to sensitive user data directories. Accessing these paths triggers OS consent dialogs or compromises private user data. `sweeprs-platform` populates `TargetProfile.denied_prefixes` with SIP roots (`/System`, `/usr`, `/bin`, `/sbin`) and TCC-protected locations, strictly forbidding scanning or cleaning:
- `~/Library/Mail`
- `~/Pictures/Photos Library.photoslibrary` and `~/Library/Photos`
- `~/Library/Messages`
- `~/Library/Safari` and `~/Library/Containers/com.apple.Safari`
- `~/Library/Calendars`, `~/Library/Contacts`, `~/Library/Reminders`, `~/Library/Notes`
- `~/Desktop`, `~/Documents`, `~/Downloads`

Any rule or candidate resolving inside these prefixes is blocked by `SafetyPolicy::validate_candidate` and `HostPlatformAdapter::authorize_path`.

---

## 5. Android (`target_id = "android"`, `abi = "bionic"`)

Android execution prioritizes unprivileged sandbox isolation via Termux (`rules/android/termux.toml`).

### 5.1 Termux Primary Sandbox (`BoundaryPosture::ScopedSandbox`)
- **Detection**: Presence of `$TERMUX_VERSION`, `com.termux` in `$PREFIX`/`$TERMUX_PREFIX`, or `com.termux` in `$HOME`, mapped to `TargetProfile.attributes["termux_prefix"]`, `TargetProfile.confined_roots = [home_dir, prefix]`, `PrivilegeLevel::ScopedSandbox`, `BoundaryPosture::ScopedSandbox`, and `abi = "bionic"`.
- **Allowed Scope**:
  - `$PREFIX/var/cache/apt/archives` (`TargetKind::PackageCache`)
  - `$PREFIX/tmp` and `$HOME/.cache` (`TargetKind::Temp`, `TargetKind::Cache`)
  - Language/toolchain caches under `$HOME` (e.g., `.cargo/registry/cache`, `.npm`, `.cache/pip`)
- **Restrictions**:
  - Only rules with `sandbox_compatible = true` and `requires_privilege = PrivilegeLevel::ScopedSandbox` or `User` may run.
  - `SafetyPolicy.enforce_confined_roots = true` and `HostPlatformAdapter::authorize_path` forbid reaching outside `$PREFIX` and `$HOME` into `/data/data/<other-app>`, `/sdcard`, `/system`, `/vendor`, `/apex`, or `/data/adb`.

### 5.2 Rooted / Privileged Override (`BoundaryPosture::PrivilegedOverride`) — Discouraged
- When running as root (`UID 0`) outside a Termux sandbox, `sweeprs-platform` sets `BoundaryPosture::PrivilegedOverride`.
- **`SafetyPolicy::default_for` sets `allow_privileged_override = false`, `allow_permanent_delete = false`, and `max_risk_tier = RiskTier::Safe`**.
- Under `BoundaryPosture::PrivilegedOverride`, any candidate above `RiskTier::Safe` or outside user roots is blocked (`OutcomeStatus::BlockedByPolicy`) unless an explicit non-default policy sets `allow_privileged_override = true`.

---

## 6. Windows Native (`target_id = "windows_native"`, `abi = "msvc"`)

`rules/windows/native.toml` governs native `cmd.exe` / PowerShell environments on Windows hosts.

### 6.1 Environment & Path Resolution
- **User Temp**: `%TEMP%` / `%TMP%` (resolved via `TargetProfile.temp_dir`, typically `C:\Users\<user>\AppData\Local\Temp`)
- **Local AppData**: `%LOCALAPPDATA%` (`TargetProfile.cache_dir`) for user-scoped browser, package, and toolchain caches (e.g., `%LOCALAPPDATA%\NuGet\v3-cache`, `%LOCALAPPDATA%\CrashDumps`, `%LOCALAPPDATA%\Temp`).
- **Environment Normalization**: Rules use canonical placeholder tokens without assuming `C:\` as the fixed drive letter.

### 6.2 NTFS Junction and Reparse-Point Safety
Windows relies heavily on NTFS junctions, directory symbolic links, and cloud-files/OneDrive reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`).
- **Mandatory Rule**: `PlatformAdapter` MUST inspect `FILE_ATTRIBUTE_REPARSE_POINT` and `symlink_metadata` (without following links) on every ancestor, directory, and file entry during `authorize_path`, `resolve_paths`, `measure_path`, `quarantine_path`, and `delete_path`.
- **No Traversal**: Junctions, mount points, and symlinks MUST NEVER be traversed recursively. If a target path or intermediate component resolves through a reparse point, `SafetyPolicy` / `HostPlatformAdapter::authorize_path` MUST reject the candidate (`OutcomeStatus::BlockedByPolicy` / `CoreError::UnsafePath`).

### 6.3 Elevation Boundaries (`User` vs. `Elevated`)
- **Standard `PrivilegeLevel::User`**: Allowed to scan and clean `%TEMP%` and user-owned `%LOCALAPPDATA%` caches.
- **Elevated `PrivilegeLevel::Elevated`**: Required for machine-wide caches (`RiskTier::Caution`); note that `sweeprs-platform` conservatively defaults live elevation probing to `PrivilegeLevel::User` without `unsafe` Win32 token FFI (with `SWEEPRS_TEST_ELEVATED=1` for deterministic testing).
- Under standard `User` privilege, elevated rules are automatically filtered out as `SkippedRule` rather than failing midway during `apply()`.

---

## 7. Windows over Sandboxed / Isolated WSL (`target_id = "windows_wsl"`)

`rules/windows/wsl-guest.toml` governs Linux distributions running inside Windows Subsystem for Linux (WSL1 / WSL2).

### 7.1 Guest Detection
`PlatformAdapter` identifies `target_id = "windows_wsl"` via:
- `/proc/version` containing `Microsoft` or `WSL` (e.g., `microsoft-standard-WSL2`)
- Presence of `/proc/sys/fs/binfmt_misc/WSLInterop` or `/run/WSL`
- `WSL_DISTRO_NAME` environment variable mapped to `TargetProfile.attributes["wsl_distro_name"]`
- `TargetProfile.boundary` set to `BoundaryPosture::IsolatedGuest`
- `TargetProfile.attributes["host_bridge_prefixes"]` populated with `/mnt/a`..`/mnt/z`, `/mnt/wsl`, `/mnt/wslg` (with `/mnt/wsl` and `/mnt/wslg` also added to `denied_prefixes`)
- `TargetProfile.abi` detected from the guest distro (`"gnu"` or `"musl"`)

### 7.2 Strict Default Host Isolation (`allow_host_bridge = false`)
By default, a `sweeprs` agent running inside a WSL guest is treated as **strictly isolated from the Windows host**:
- **`SafetyPolicy::default_for` sets `allow_host_bridge = false`**.
- Any path under `/mnt/c`, `/mnt/<drive-letter>`, or any declared `host_bridge_prefixes` is **unconditionally blocked** (`OutcomeStatus::BlockedByPolicy`) during both `scan` and `apply`.
- WSL guest agents MUST NOT invoke `powershell.exe`, `cmd.exe`, or `wsl.exe` across WSL interop to mutate the Windows host filesystem.
- Guest cleanup is confined strictly to the Linux guest filesystem (e.g., `/tmp`, `/var/cache/apt/archives`, `~/.cache`).

### 7.3 Host-Side Advisory for `ext4.vhdx` Compaction (`TargetKind::MaintenanceAdvisory`)
On WSL2, deleting gigabytes of caches inside the Linux guest marks blocks free inside the guest `ext4` filesystem, **but the backing virtual hard disk (`ext4.vhdx`) on the Windows host does not shrink automatically** without host-side compaction.
- `rules/windows/wsl-guest.toml` includes a dedicated `TargetKind::MaintenanceAdvisory` rule (`windows.wsl.vhd-compact`) with `advisory_only = true` and `reversible = true` (non-mutating).
- During `scan`, `advisory_only` candidates are emitted in `ExecutionPlan.candidates` with `advisory_only: true` so operators and agents see the advisory and footprint directly; during `apply`, they are safely blocked with `OutcomeStatus::BlockedByPolicy`.
- `sweeprs` surfaces host-side compaction guidance rather than executing host commands:
  1. From Windows PowerShell (Administrator), shut down all running WSL instances:
     ```powershell
     wsl --shutdown
     ```
  2. Compact the distro's `ext4.vhdx` (location varies by distro package under `%LOCALAPPDATA%\Packages\...\LocalState\ext4.vhdx`):
     ```powershell
     Optimize-VHD -Path "$env:LOCALAPPDATA\Packages\<DistroPackage>\LocalState\ext4.vhdx" -Mode Full
     ```
     *(Or use `diskpart` -> `select vdisk file="..."` -> `attach vdisk readonly` -> `compact vdisk` -> `detach vdisk` on Windows Home editions without the Hyper-V `Optimize-VHD` cmdlet.)*
