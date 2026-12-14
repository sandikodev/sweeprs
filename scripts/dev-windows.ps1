<#
.SYNOPSIS
    Hot-reload Cargo dev runner for Windows PowerShell targeting the WSL repo.
.DESCRIPTION
    Isolates Windows build artifacts in $env:LOCALAPPDATA\sweeprs-target-win so
    Linux (WSL) and Windows builds never collide in `target/` and Windows I/O
    stays fast on the local SSD instead of writing over \\wsl.localhost.
.EXAMPLE
    .\scripts\dev-windows.ps1 -Job gui-run
    .\scripts\dev-windows.ps1 -Job test
#>
param(
    [ValidateSet("check", "test", "clippy", "gui-check", "gui-run", "cli-profile")]
    [string]$Job = "check",

    [string]$RepoPath = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path,

    [string]$TargetDir = ""
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path (Join-Path $RepoPath "Cargo.toml"))) {
    throw "Repo not found at: $RepoPath"
}

# Incremental compilation needs a session lock file, which the UNC/9P
# (\\wsl.localhost) filesystem cannot provide ("Incorrect function", os error 1
# in target/debug/incremental). Disable it for Windows dev jobs: slightly
# slower rebuilds, but reliable on shared filesystems. Remove when builds
# always run with a local CARGO_TARGET_DIR on NTFS.
$env:CARGO_INCREMENTAL = "0"

# Resolve-Path can return UNC paths in \\?\UNC\... form; treat any
# wsl.localhost path as UNC so the target dir is always isolated locally.
$isUncPath = $RepoPath.StartsWith("\\") -or ($RepoPath -like "*wsl.localhost*")
if ($TargetDir) {
    $env:CARGO_TARGET_DIR = $TargetDir
    Write-Host "Using CARGO_TARGET_DIR=$env:CARGO_TARGET_DIR" -ForegroundColor Cyan
}
elseif ($isUncPath) {
    $env:CARGO_TARGET_DIR = (Join-Path $env:LOCALAPPDATA "sweeprs-target-win")
    Write-Host "UNC/WSL repo detected; isolating CARGO_TARGET_DIR=$env:CARGO_TARGET_DIR" -ForegroundColor Cyan
}

Push-Location $RepoPath
try {
    $hasCargoWatch = [bool](Get-Command cargo-watch -ErrorAction SilentlyContinue)
    $hasBacon = [bool](Get-Command bacon -ErrorAction SilentlyContinue)

    # Prefer `cargo watch --poll` on UNC/WSL shares (\\wsl.localhost\...) because
    # native Win32 ReadDirectoryChangesW watchers (used by bacon) often miss 9P events.
    if ($hasCargoWatch -and ($isUncPath -or -not $hasBacon)) {
        $pollFlag = if ($isUncPath) { "--poll" } else { "" }
        # cargo-watch spawns the -x command through cmd.exe, which cannot keep
        # a UNC working directory and resets it to a Windows directory; relative
        # manifest paths then resolve nowhere. Use absolute manifest paths.
        $guiManifest = Join-Path $RepoPath "apps/sweeprs-gui/Cargo.toml"
        $rootManifest = Join-Path $RepoPath "Cargo.toml"
        switch ($Job) {
            "check"       { & cargo watch $pollFlag -w crates -w apps/sweeprs-gui -x "check --manifest-path `"$rootManifest`" --workspace --all-targets" }
            "test"        { & cargo watch $pollFlag -w crates -w rules -x "test --manifest-path `"$rootManifest`" --workspace" }
            "clippy"      { & cargo watch $pollFlag -w crates -w apps/sweeprs-gui -x "clippy --manifest-path `"$rootManifest`" --workspace --all-targets" }
            "gui-check"   { & cargo watch $pollFlag -w crates -w apps/sweeprs-gui -x "check --manifest-path `"$guiManifest`"" }
            "gui-run"     { & cargo watch $pollFlag -w crates -w apps/sweeprs-gui -x "run --manifest-path `"$guiManifest`"" }
            "cli-profile" { & cargo watch $pollFlag -w crates -x "run --manifest-path `"$rootManifest`" -p sweeprs-cli -- profile" }
        }
    }
    elseif ($hasBacon) {
        & bacon $Job
    }
    else {
        Write-Warning "Neither 'cargo-watch' nor 'bacon' is installed on Windows."
        Write-Host "Install with:" -ForegroundColor Yellow
        Write-Host "  cargo install --locked cargo-watch"
        Write-Host "  cargo install --locked bacon"
        exit 1
    }
}
finally {
    Pop-Location
}
