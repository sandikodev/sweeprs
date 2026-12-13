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

$isUncPath = $RepoPath.StartsWith("\\")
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
        switch ($Job) {
            "check"       { & cargo watch $pollFlag -w crates -w apps/sweeprs-gui -x "check --workspace --all-targets" }
            "test"        { & cargo watch $pollFlag -w crates -w rules -x "test --workspace" }
            "clippy"      { & cargo watch $pollFlag -w crates -w apps/sweeprs-gui -x "clippy --workspace --all-targets" }
            "gui-check"   { & cargo watch $pollFlag -w crates -w apps/sweeprs-gui -x "check --manifest-path apps/sweeprs-gui/Cargo.toml" }
            "gui-run"     { & cargo watch $pollFlag -w crates -w apps/sweeprs-gui -x "run --manifest-path apps/sweeprs-gui/Cargo.toml" }
            "cli-profile" { & cargo watch $pollFlag -w crates -x "run -p sweeprs-cli -- profile" }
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
