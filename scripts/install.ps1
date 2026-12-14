<#
.SYNOPSIS
    Modular installer for sweeprs on Windows (x86_64-pc-windows-msvc).
.EXAMPLE
    .\scripts\install.ps1 -Components cli,gui,skills -DryRun
#>
param(
    [string[]]$Components = @("cli"),
    [string]$Version = "latest",
    [string]$Prefix = (Join-Path $env:LOCALAPPDATA "Programs\sweeprs"),
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$Repo = "sandikodev/sweeprs"
$Target = "x86_64-pc-windows-msvc"

$FlatComponents = @()
foreach ($item in $Components) {
    foreach ($part in ($item -split ",")) {
        $trimmed = $part.Trim().ToLowerInvariant()
        if ($trimmed) {
            if ($trimmed -notin @("cli", "tui", "gui", "skills")) {
                throw "Invalid component '$trimmed'. Expected: cli, tui, gui, skills."
            }
            $FlatComponents += $trimmed
        }
    }
}

$BaseUrl = "https://github.com/$Repo/releases"
$DlPrefix = if ($Version -eq "latest") { "$BaseUrl/latest/download" } else { "$BaseUrl/download/$Version" }
# Optional mirror/local override (also used by installer E2E tests):
# replaces the whole download prefix, SHA256SUMS.txt is fetched from there too.
if ($env:SWEEPRS_DOWNLOAD_BASE) {
    $DlPrefix = $env:SWEEPRS_DOWNLOAD_BASE.TrimEnd('/')
}
$BinDir = Join-Path $Prefix "bin"
$SkillsDir = Join-Path $env:USERPROFILE ".agents\skills"

Write-Host "sweeprs modular installer (Windows)" -ForegroundColor Cyan
Write-Host "  target     : $Target"
Write-Host "  version    : $Version"
Write-Host "  components : $($FlatComponents -join ', ')"
Write-Host "  bin dir    : $BinDir"
Write-Host "  skills dir : $SkillsDir"

if ($DryRun) {
    Write-Host "[dry-run] Would fetch SHA256SUMS.txt from: $DlPrefix/SHA256SUMS.txt"
    if ($FlatComponents -contains "cli" -or $FlatComponents -contains "tui") {
        Write-Host "[dry-run] Would fetch headless bundle: $DlPrefix/sweeprs-$Version-$Target.zip"
    }
    if ($FlatComponents -contains "gui") {
        Write-Host "[dry-run] Would fetch desktop GUI bundle: $DlPrefix/sweeprs-gui-$Version-$Target.zip"
    }
    if ($FlatComponents -contains "skills") {
        Write-Host "[dry-run] Would fetch agent skills pack: $DlPrefix/sweeprs-skills-$Version.tar.gz"
    }
    return
}

$TmpDir = Join-Path $env:TEMP ("sweeprs-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null
try {
    $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"
    Invoke-WebRequest -Uri "$DlPrefix/SHA256SUMS.txt" -OutFile $SumsPath -UseBasicParsing
    $SumsLines = Get-Content $SumsPath

    function Verify-ArtifactHash([string]$FilePath) {
        $Name = Split-Path $FilePath -Leaf
        $Match = $SumsLines | Where-Object { $_ -match "\s+$([Regex]::Escape($Name))$" } | Select-Object -First 1
        if (-not $Match) { throw "Checksum entry not found for $Name" }
        $Expected = ($Match -split "\s+")[0].ToLowerInvariant()
        $Actual = (Get-FileHash -Path $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($Actual -ne $Expected) {
            throw "SHA-256 mismatch for $Name (expected $Expected, got $Actual)"
        }
    }

    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null

    if ($FlatComponents -contains "cli" -or $FlatComponents -contains "tui") {
        $ZipName = "sweeprs-$Version-$Target.zip"
        $ZipPath = Join-Path $TmpDir $ZipName
        Invoke-WebRequest -Uri "$DlPrefix/$ZipName" -OutFile $ZipPath -UseBasicParsing
        Verify-ArtifactHash $ZipPath
        Expand-Archive -Path $ZipPath -DestinationPath $TmpDir -Force
        if (($FlatComponents -contains "cli") -and (Test-Path (Join-Path $TmpDir "sweeprs.exe"))) {
            Copy-Item (Join-Path $TmpDir "sweeprs.exe") (Join-Path $BinDir "sweeprs.exe") -Force
        }
        if (($FlatComponents -contains "tui") -and (Test-Path (Join-Path $TmpDir "sweeprs-tui.exe"))) {
            Copy-Item (Join-Path $TmpDir "sweeprs-tui.exe") (Join-Path $BinDir "sweeprs-tui.exe") -Force
        }
    }

    if ($FlatComponents -contains "gui") {
        $GuiZip = "sweeprs-gui-$Version-$Target.zip"
        $GuiPath = Join-Path $TmpDir $GuiZip
        Invoke-WebRequest -Uri "$DlPrefix/$GuiZip" -OutFile $GuiPath -UseBasicParsing
        Verify-ArtifactHash $GuiPath
        Expand-Archive -Path $GuiPath -DestinationPath $TmpDir -Force
        if (Test-Path (Join-Path $TmpDir "sweeprs-gui.exe")) {
            Copy-Item (Join-Path $TmpDir "sweeprs-gui.exe") (Join-Path $BinDir "sweeprs-gui.exe") -Force
        }
    }

    if ($FlatComponents -contains "skills") {
        $SkillsArchive = "sweeprs-skills-$Version.tar.gz"
        $SkillsPath = Join-Path $TmpDir $SkillsArchive
        Invoke-WebRequest -Uri "$DlPrefix/$SkillsArchive" -OutFile $SkillsPath -UseBasicParsing
        Verify-ArtifactHash $SkillsPath
        New-Item -ItemType Directory -Force -Path $SkillsDir | Out-Null
        tar -xzf $SkillsPath -C $SkillsDir
    }

    Write-Host "Installation complete at $BinDir" -ForegroundColor Green
}
finally {
    Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}
