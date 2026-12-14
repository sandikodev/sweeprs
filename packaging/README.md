# `sweeprs` Packaging & Operations Starter Templates

> **Status: `Starter Template`** — Replace `REPLACE_WITH_*` placeholders (release URLs and SHA-256 digests) before publishing downstream packages.

See [docs/DISTRIBUTION_AND_PACKAGING.md](../docs/DISTRIBUTION_AND_PACKAGING.md) for cross-OS ABI targets, `policy.toml` discovery precedence, release archive conventions ([.github/workflows/release.yml](../.github/workflows/release.yml)), `SHA256SUMS.txt` verification, and desktop GUI installer bundles ([apps/sweeprs-gui/README.md](../apps/sweeprs-gui/README.md)). Project stewardship is documented in [MAINTAINERS.md](../MAINTAINERS.md).

## Directory Index

| File | Ecosystem | Purpose |
| :--- | :--- | :--- |
| [arch/PKGBUILD.example](arch/PKGBUILD.example) | Arch Linux (AUR) | Source build (`--locked --offline`) installing `sweeprs`, `sweeprs-tui`, docs, and license files. |
| [alpine/APKBUILD.example](alpine/APKBUILD.example) | Alpine Linux (`abuild`) | Native `musl` build (`--locked --offline`) for `sweeprs` and `sweeprs-tui`. |
| [homebrew/sweeprs.rb.example](homebrew/sweeprs.rb.example) | macOS / Linuxbrew | Homebrew formula template supporting `arm64` and `x86_64` tarballs or source builds. |
| [winget/sweeprs.yaml.example](winget/sweeprs.yaml.example) | Windows (`winget`) | Portable package manifest (`sandikodev.sweeprs`) for `sweeprs.exe` and `sweeprs-tui.exe`. |
| [chocolatey/sweeprs.nuspec.example](chocolatey/sweeprs.nuspec.example) | Windows (`choco`) | Chocolatey NuGet package metadata (`id: sweeprs`) targeting `sandikodev/sweeprs` releases. |
| [chocolatey/tools/chocolateyinstall.ps1.example](chocolatey/tools/chocolateyinstall.ps1.example) | Windows (`choco`) | Chocolatey PowerShell installer script (`Install-ChocolateyZipPackage`) shimming `sweeprs.exe` and `sweeprs-tui.exe`. |
| [scoop/sweeprs.json.example](scoop/sweeprs.json.example) | Windows (`scoop`) | Scoop bucket manifest (`bin`: `sweeprs.exe` + optional `sweeprs-tui.exe`) with `checkver`/`autoupdate` via `SHA256SUMS.txt`. |
| [systemd/sweeprs-prune.service.example](systemd/sweeprs-prune.service.example) | Linux (`systemd`) | Hardened oneshot service running `sweeprs quarantine prune --max-age-days 14`. |
| [systemd/sweeprs-prune.timer.example](systemd/sweeprs-prune.timer.example) | Linux (`systemd`) | Daily randomized timer activating `sweeprs-prune.service`. |
| [launchd/com.sandikodev.sweeprs.prune.plist.example](launchd/com.sandikodev.sweeprs.prune.plist.example) | macOS (`launchd`) | Daily 03:15 user agent running `sweeprs quarantine prune --max-age-days 14`. |
| [task-scheduler/Register-SweeprsPruneTask.ps1.example](task-scheduler/Register-SweeprsPruneTask.ps1.example) | Windows (Task Scheduler) | Registers a daily `sweeprs-prune` scheduled task (03:15, low priority) for quarantine TTL pruning. |
| [enterprise/policy.toml.example](enterprise/policy.toml.example) | Cross-OS Enterprise | Annotated `PolicyOverride` (`schema_version = 1`) template for fleet policy paths. |

## Desktop GUI Installer Bundles (`apps/sweeprs-gui`)

The native CPU-rendered desktop GUI (`cpui`) and multi-DE tray shell lives in [apps/sweeprs-gui/README.md](../apps/sweeprs-gui/README.md) (configured in [apps/sweeprs-gui/Cargo.toml](../apps/sweeprs-gui/Cargo.toml), intentionally excluded from the root Cargo workspace because it uses Rust edition 2024). Its NSIS script [sweeprs-setup.nsi](../apps/sweeprs-gui/packaging/sweeprs-setup.nsi) takes `/DVERSION` plus absolute `/DSTAGE` (directory holding the two CLI/TUI binaries, `sweeprs-gui.exe`, `README.md`, `CATALOG.md`, `sweepy.ico`) and `/DDIST` (output directory), and is built by [release.yml](../.github/workflows/release.yml) into `sweeprs-setup-<tag>.exe`, alongside the macOS `.dmg` (via `hdiutil`) and Linux x86_64 `.AppImage` (via `appimagetool`) GUI bundles. All release artifacts are listed in `SHA256SUMS.txt`.
