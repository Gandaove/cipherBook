<#
.SYNOPSIS
    One-click build script for the Python / Qt 6 track of Cipher Book (src/cipherbook_py).
.PARAMETER Mode
    Build target: exe (default, standalone .exe), zip (portable archive), or both.
.PARAMETER CondaEnv
    Optional Conda environment name (defaults to active CONDA_PREFIX or cipherbook).
.PARAMETER SkipTests
    Skip running pytest before packaging.
#>
[CmdletBinding()]
param(
    [ValidateSet("exe", "zip", "both")]
    [string]$Mode = "exe",
    [string]$CondaEnv = "",
    [switch]$SkipTests
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$PyRoot = Join-Path $ProjectRoot "src\cipherbook_py"
$DistDir = Join-Path $ProjectRoot "dist"
if (-not (Test-Path $DistDir)) {
    New-Item -ItemType Directory -Path $DistDir | Out-Null
}

function Resolve-CondaPython([string]$EnvName) {
    if ($EnvName) {
        $resolved = (& conda run -n $EnvName python -c "import sys; print(sys.executable)" 2>$null | Select-Object -Last 1).Trim()
        if ($LASTEXITCODE -ne 0 -or -not $resolved -or -not (Test-Path $resolved)) {
            throw "Failed to resolve Python from Conda environment '$EnvName'."
        }
        return $resolved
    }
    if ($env:CONDA_PREFIX) {
        $activePython = Join-Path $env:CONDA_PREFIX "python.exe"
        if (Test-Path $activePython) { return $activePython }
    }
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    throw "Python 3.13+ not found."
}

$Python = Resolve-CondaPython $CondaEnv
Write-Host "==> Using Python: $Python" -ForegroundColor Cyan

Set-Location $PyRoot
if (-not $SkipTests) {
    Write-Host "==> Running Python unit tests (pytest)..." -ForegroundColor Cyan
    $env:QT_QPA_PLATFORM = "offscreen"
    & $Python -m pytest -q
    if ($LASTEXITCODE -ne 0) {
        throw "Python tests failed. Aborting build."
    }
}

& $Python (Join-Path $ProjectRoot "scripts\generate_icon.py")
if ($LASTEXITCODE -ne 0) { throw "Icon generation failed." }

function Invoke-PyInstallerBuild([string]$BuildMode) {
    $env:CIPHERBOOK_BUILD_MODE = $BuildMode
    & $Python -m PyInstaller --clean --noconfirm --distpath $DistDir (Join-Path $PyRoot "cipherbook.spec")
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed for mode '$BuildMode'." }
}

if ($Mode -eq "zip" -or $Mode -eq "both") {
    $FolderDist = Join-Path $DistDir "CipherBook"
    if (Test-Path $FolderDist) { Remove-Item -LiteralPath $FolderDist -Recurse -Force }
    Invoke-PyInstallerBuild "zip"
    $ZipPath = Join-Path $DistDir "CipherBook-py-win64.zip"
    if (Test-Path $ZipPath) { Remove-Item -LiteralPath $ZipPath -Force }
    Compress-Archive -Path $FolderDist -DestinationPath $ZipPath -Force
}

if ($Mode -eq "exe" -or $Mode -eq "both") {
    Invoke-PyInstallerBuild "exe"
}

Write-Host "`n==> Python build complete in $DistDir" -ForegroundColor Green
