<#
.SYNOPSIS
    One-click build script for Cipher Book (Windows standalone EXE or portable ZIP).
.PARAMETER Mode
    Build target: exe (default, single standalone .exe), zip (portable folder archive), or both.
.PARAMETER CondaEnv
    Optional Conda environment name to use (defaults to the active Conda environment or python on PATH).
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
Set-Location $ProjectRoot

function Resolve-CondaPython([string]$EnvName) {
    if ($EnvName) {
        $condaCmd = Get-Command conda -ErrorAction SilentlyContinue
        if (-not $condaCmd) {
            throw "Conda command not found in PATH while -CondaEnv '$EnvName' was specified."
        }
        $resolved = (& conda run -n $EnvName python -c "import sys; print(sys.executable)" 2>$null | Select-Object -Last 1).Trim()
        if ($LASTEXITCODE -ne 0 -or -not $resolved -or -not (Test-Path $resolved)) {
            throw "Failed to resolve Python from Conda environment '$EnvName'. Create it first with: conda env create -f environment.yml"
        }
        return $resolved
    }

    if ($env:CONDA_PREFIX) {
        $activePython = Join-Path $env:CONDA_PREFIX "python.exe"
        if (Test-Path $activePython) {
            return $activePython
        }
    }

    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }

    throw "Python 3.13+ not found. Please create and activate the Conda environment:`n  conda env create -f environment.yml`n  conda activate cipherbook"
}

$Python = Resolve-CondaPython $CondaEnv
Write-Host "==> Using Python: $Python" -ForegroundColor Cyan

# Check Python version >= 3.13
$verCheck = & $Python -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}'); sys.exit(0 if sys.version_info >= (3, 13) else 1)"
if ($LASTEXITCODE -ne 0) {
    throw "Python 3.13 or higher is required (detected $verCheck). Create a Conda env with: conda create -n cipherbook python=3.13 -y"
}

# Ensure PyInstaller is installed
& $Python -c "import PyInstaller" 2>$null
if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller is not installed in this Conda environment. Run: pip install -e '.[dev]'"
}

if (-not $SkipTests) {
    Write-Host "==> Running unit tests (pytest)..." -ForegroundColor Cyan
    & $Python -m pytest -q
    if ($LASTEXITCODE -ne 0) {
        throw "Unit tests failed. Aborting build."
    }
}

Write-Host "==> Generating multi-resolution Windows icon..." -ForegroundColor Cyan
& $Python (Join-Path $ProjectRoot "scripts\generate_icon.py")
if ($LASTEXITCODE -ne 0) {
    throw "Icon generation failed."
}

$DistDir = Join-Path $ProjectRoot "dist"
if (-not (Test-Path $DistDir)) {
    New-Item -ItemType Directory -Path $DistDir | Out-Null
}

function Invoke-PyInstallerBuild([string]$BuildMode) {
    Write-Host "==> Building target: $BuildMode ..." -ForegroundColor Cyan
    $env:CIPHERBOOK_BUILD_MODE = $BuildMode
    & $Python -m PyInstaller --clean --noconfirm (Join-Path $ProjectRoot "cipherbook.spec")
    if ($LASTEXITCODE -ne 0) {
        throw "PyInstaller build failed for mode '$BuildMode'."
    }
}

$Artifacts = @()

if ($Mode -eq "zip" -or $Mode -eq "both") {
    $FolderDist = Join-Path $DistDir "CipherBook"
    if (Test-Path $FolderDist) {
        Remove-Item -LiteralPath $FolderDist -Recurse -Force
    }
    Invoke-PyInstallerBuild "zip"
    $ZipPath = Join-Path $DistDir "CipherBook-win64.zip"
    if (Test-Path $ZipPath) {
        Remove-Item -LiteralPath $ZipPath -Force
    }
    Compress-Archive -Path $FolderDist -DestinationPath $ZipPath -Force
    $Artifacts += $ZipPath
}

if ($Mode -eq "exe" -or $Mode -eq "both") {
    $ExePath = Join-Path $DistDir "CipherBook.exe"
    if (Test-Path $ExePath) {
        Remove-Item -LiteralPath $ExePath -Force
    }
    Invoke-PyInstallerBuild "exe"
    $Artifacts += $ExePath
}

Write-Host ""
Write-Host "Build completed successfully!" -ForegroundColor Green
foreach ($item in $Artifacts) {
    if (Test-Path $item) {
        $sizeMb = [Math]::Round((Get-Item $item).Length / 1MB, 2)
        Write-Host ("  - {0} ({1} MB)" -f $item, $sizeMb) -ForegroundColor White
    }
}
