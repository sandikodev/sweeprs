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
| [enterprise/policy.toml.example](enterprise/policy.toml.example) | Cross-OS Enterprise | Annotated `PolicyOverride` (`schema_version = 1`) template for fleet policy paths. |

## Desktop GUI Installer Bundles (`apps/sweeprs-gui`)

The optional Tauri v2 desktop GUI and multi-DE tray shell lives in [apps/sweeprs-gui/README.md](../apps/sweeprs-gui/README.md) (intentionally excluded from the root Cargo workspace so offline/headless CLI builds never fetch `tauri`). Its [tauri.conf.json](../apps/sweeprs-gui/src-tauri/tauri.conf.json) configures native `.msi` (WiX) / NSIS `.exe` installers on Windows, `.app` / `.dmg` bundles on macOS, and `.deb` / `.AppImage` bundles on Linux (`libwebkit2gtk-4.1-dev` + `libayatana-appindicator3-dev` / SNI tray). Desktop bundle builds require desktop Tauri prerequisites and have not yet been live-compiled in the offline Linux sandbox.
