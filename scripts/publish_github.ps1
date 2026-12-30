param(
    [string]$Version = "4.0.0",
    [string]$Tag = "v4.0.0",
    [string]$Repo = "zerion512/zerion-browser",
    [string]$OfflineKey = "$env:USERPROFILE\.zerion-signing-offline\zerion-release-ed25519.key",
    [string]$Notes = "Zerion 4.0.0 for Windows x64."
)

$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$RelDir = Join-Path $Root "release"
$UpdaterExe = Join-Path $Root "zerion-updater\target\release\zerion-updater.exe"

python (Join-Path $Root "tests\static_audit.py")
if ($LASTEXITCODE -ne 0) { throw "static_audit failed" }

python (Join-Path $Root "tests\test_vault_protocol.py")
if ($LASTEXITCODE -ne 0) { throw "test_vault_protocol failed" }

if (-not (Test-Path $OfflineKey)) {
    throw "Offline signing key not found at $OfflineKey. Run scripts\init_signing_key.ps1 first."
}
if (-not (Test-Path $UpdaterExe)) {
    throw "zerion-updater.exe not built yet."
}

& $UpdaterExe --sign --key $OfflineKey --version $Version --tag $Tag --dir $RelDir --notes $Notes
if ($LASTEXITCODE -ne 0) { throw "release signing failed" }

Push-Location $Root
if (-not (Test-Path ".git")) {
    git init
    git branch -M main
}
$origin = git remote get-url origin 2>$null
if (-not $origin) {
    git remote add origin "https://github.com/$Repo.git"
}
git add -A
git diff --cached --quiet
if ($LASTEXITCODE -ne 0) {
    git commit -m "Zerion $Tag"
}
git push -u origin main

$assets = @()
foreach ($name in @(
    "Zerion-$Version-Setup.exe",
    "Zerion-$Version-x64.msi",
    "Zerion-$Version-win64-portable.zip",
    "zerion-update-manifest.json",
    "zerion-update-manifest.json.sig",
    "SHA256SUMS.txt"
)) {
    $f = Join-Path $RelDir $name
    if (Test-Path $f) { $assets += $f }
}
if ($assets.Count -lt 3) {
    throw "Missing signed release assets in $RelDir"
}

gh release view $Tag --repo $Repo 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) {
    gh release upload $Tag @assets --repo $Repo --clobber
} else {
    gh release create $Tag @assets --repo $Repo --title "Zerion $Tag" --notes $Notes
}
Pop-Location
Write-Host "Published signed release $Tag to https://github.com/$Repo/releases/tag/$Tag"
