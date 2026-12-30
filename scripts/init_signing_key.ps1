param(
    [string]$OfflineKeyDir = "$env:USERPROFILE\.zerion-signing-offline"
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$UpdaterDir = Join-Path $RepoRoot "zerion-updater"
$TrustedKeys = Join-Path $UpdaterDir "src\trusted_keys.rs"

Push-Location $UpdaterDir
cargo build --release
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "cargo build zerion-updater failed" }
$UpdaterExe = Join-Path $UpdaterDir "target\release\zerion-updater.exe"
& $UpdaterExe --keygen --out $OfflineKeyDir --pin-into $TrustedKeys
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "keygen failed" }
cargo test
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "cargo test failed" }
cargo build --release
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "rebuild with pinned key failed" }
Pop-Location
Write-Host "Offline signing key generated outside repo at $OfflineKeyDir and public key pinned in $TrustedKeys"
