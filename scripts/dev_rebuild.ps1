param(
    [switch]$Rust,
    [switch]$SkipAudit,
    [switch]$SkipOverlay,
    [switch]$Launch,
    [string]$GeckoRoot = "C:\Users\wfwf3\zerion-build\mullvad-browser",
    [string]$MozillaBuildDir = "C:\mozilla-build"
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$DistDir = Join-Path $GeckoRoot "obj-zerion-win64\dist\zerion"
$DistDist = Join-Path $DistDir "distribution"
$DistExt = Join-Path $DistDist "extensions"
$OverlayDist = Join-Path $RepoRoot "gecko-overlay\distribution"
$OverlayExt = Join-Path $OverlayDist "extensions"
$VaultExe = Join-Path $RepoRoot "zerion-vault-host\target\release\zerion-vault-host.exe"
$UpdaterExe = Join-Path $RepoRoot "zerion-updater\target\release\zerion-updater.exe"

Get-Process -Name "zerion", "zerion-vault-host", "zerion-updater" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 350

if (-not $SkipAudit) {
    Write-Host "[1/6] Running static audit..."
    python (Join-Path $RepoRoot "tests\static_audit.py")
    if ($LASTEXITCODE -ne 0) {
        throw "static_audit.py failed"
    }
}

if ($Rust) {
    Write-Host "[2/6] Building Rust binaries..."
    Push-Location (Join-Path $RepoRoot "zerion-vault-host")
    cargo build --release
    if ($LASTEXITCODE -ne 0) {
        Pop-Location
        throw "zerion-vault-host build failed"
    }
    Pop-Location
    Push-Location (Join-Path $RepoRoot "zerion-updater")
    cargo build --release
    if ($LASTEXITCODE -ne 0) {
        Pop-Location
        throw "zerion-updater build failed"
    }
    Pop-Location
}

if (-not $SkipOverlay) {
    Write-Host "[3/6] Applying Zerion overlay..."
    python (Join-Path $RepoRoot "scripts\apply_zerion_overlay.py") $GeckoRoot
    if ($LASTEXITCODE -ne 0) {
        throw "apply_zerion_overlay.py failed"
    }
}

Write-Host "[4/6] Running mach build-backend, build faster, and package..."
$ShellBat = Join-Path $MozillaBuildDir "start-shell.bat"
if (-not (Test-Path $ShellBat)) {
    throw "MozillaBuild not found at $ShellBat"
}
$UnixGecko = ($GeckoRoot -replace "\\", "/") -replace "^([A-Za-z]):", '/$1'
$env:MSYS2_PATH_TYPE = "inherit"
& $ShellBat -no-start -defterm -c "cd '$UnixGecko' && ./mach build-backend && ./mach build faster && ./mach package"
if ($LASTEXITCODE -ne 0) {
    throw "mach rebuild failed with exit code $LASTEXITCODE"
}

Write-Host "[5/6] Staging binaries, policies, extensions, and language packs..."
if (-not (Test-Path $DistDir)) {
    throw "Dist directory missing: $DistDir"
}
New-Item -ItemType Directory -Force -Path $DistExt | Out-Null
if (Test-Path $VaultExe) {
    Copy-Item -Force $VaultExe (Join-Path $DistDir "zerion-vault-host.exe")
}
if (Test-Path $UpdaterExe) {
    Copy-Item -Force $UpdaterExe (Join-Path $DistDir "zerion-updater.exe")
}
Copy-Item -Force (Join-Path $OverlayDist "policies.json") (Join-Path $DistDist "policies.json")
Get-ChildItem -Path $OverlayExt -Filter "*.xpi" | ForEach-Object {
    Copy-Item -Force $_.FullName (Join-Path $DistExt $_.Name)
}
$StaleNoScript = Join-Path $DistExt "{d19a89b9-76c1-4a61-bcd4-49e8de916403}.xpi"
if (Test-Path $StaleNoScript) {
    Remove-Item -Force $StaleNoScript
}

$StagedUpdater = Join-Path $DistDir "zerion-updater.exe"
if (Test-Path $StagedUpdater) {
    & $StagedUpdater --register-hosts --install-dir $DistDir
    if ($LASTEXITCODE -ne 0) {
        throw "Native host registration failed"
    }
}

$OmniPath = Join-Path $DistDir "browser\omni.ja"
if (-not (Test-Path $OmniPath)) {
    throw "browser\omni.ja missing after package"
}
$OmniSize = (Get-Item $OmniPath).Length
$LangpackCount = (Get-ChildItem -Path $DistExt -Filter "langpack-*.xpi").Count
Write-Host "[6/6] Ready: omni.ja=$OmniSize bytes, langpacks=$LangpackCount"

if ($Launch) {
    $ExePath = Join-Path $DistDir "zerion.exe"
    Start-Process -FilePath $ExePath | Out-Null
    Write-Host "Launched $ExePath"
}
