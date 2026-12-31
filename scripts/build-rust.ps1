<#
.SYNOPSIS
    One-click build script for the pure Rust track of Cipher Book (src/cipherbook).
.PARAMETER Mode
    Build target: exe (default, standalone .exe), zip (portable archive), or both.
.PARAMETER SkipTests
    Skip running automated workspace tests before packaging.
#>
[CmdletBinding()]
param(
    [ValidateSet("exe", "zip", "both")]
    [string]$Mode = "exe",
    [switch]$SkipTests
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$RustRoot = Join-Path $ProjectRoot "src\cipherbook"
$AppAssetsDir = Join-Path $RustRoot "crates\cipherbook-app\assets"
$AppIcoPath = Join-Path $AppAssetsDir "app_icon.ico"
$DistDir = Join-Path $ProjectRoot "dist"
if (-not (Test-Path $DistDir)) {
    New-Item -ItemType Directory -Path $DistDir | Out-Null
}

# Ensure multi-resolution app_icon.ico is available for PE resource embedding
if (-not (Test-Path $AppIcoPath)) {
    $Python = if ($env:CONDA_PREFIX -and (Test-Path (Join-Path $env:CONDA_PREFIX "python.exe"))) {
        Join-Path $env:CONDA_PREFIX "python.exe"
    } elseif (Test-Path "C:\ENV\miniconda\envs\cipherbook\python.exe") {
        "C:\ENV\miniconda\envs\cipherbook\python.exe"
    } else {
        (Get-Command python -ErrorAction Stop).Source
    }
    Write-Host "==> Generating multi-resolution app_icon.ico..." -ForegroundColor Cyan
    & $Python (Join-Path $ProjectRoot "scripts\generate_icon.py")
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $AppIcoPath)) {
        throw "Failed to generate $AppIcoPath."
    }
}

$Cargo = if (Get-Command cargo -ErrorAction SilentlyContinue) {
    "cargo"
} else {
    Join-Path $env:USERPROFILE ".cargo\bin\cargo.exe"
}
if (-not (Test-Path $Cargo) -and $Cargo -ne "cargo") {
    throw "Cargo toolchain not found. Install Rust via rustup first."
}

if (-not $SkipTests) {
    Write-Host "==> Running Rust workspace tests..." -ForegroundColor Cyan
    & $Cargo test --manifest-path (Join-Path $RustRoot "Cargo.toml") --workspace
    if ($LASTEXITCODE -ne 0) {
        throw "Rust tests failed. Aborting build."
    }
}

Write-Host "==> Building release standalone CipherBook.exe..." -ForegroundColor Cyan
& $Cargo build --manifest-path (Join-Path $RustRoot "Cargo.toml") --release -p cipherbook-app
if ($LASTEXITCODE -ne 0) {
    throw "Rust release build failed."
}

$BuiltExe = Join-Path $RustRoot "target\release\CipherBook.exe"
$TargetExe = Join-Path $DistDir "CipherBook.exe"
$Artifacts = @()

if ($Mode -eq "exe" -or $Mode -eq "both") {
    Copy-Item -LiteralPath $BuiltExe -Destination $TargetExe -Force
    $Artifacts += $TargetExe
}

if ($Mode -eq "zip" -or $Mode -eq "both") {
    $StageDir = Join-Path $DistDir "CipherBook"
    if (Test-Path $StageDir) {
        Remove-Item -LiteralPath $StageDir -Recurse -Force
    }
    New-Item -ItemType Directory -Path $StageDir | Out-Null
    Copy-Item -LiteralPath $BuiltExe -Destination (Join-Path $StageDir "CipherBook.exe") -Force
    $ZipPath = Join-Path $DistDir "CipherBook-win64.zip"
    if (Test-Path $ZipPath) {
        Remove-Item -LiteralPath $ZipPath -Force
    }
    Compress-Archive -Path $StageDir -DestinationPath $ZipPath -Force
    $Artifacts += $ZipPath
}

Write-Host "`n==> Rust build complete:" -ForegroundColor Green
foreach ($a in $Artifacts) {
    $sizeMB = [math]::Round((Get-Item $a).Length / 1MB, 2)
    Write-Host "    $a ($sizeMB MB)"
}
