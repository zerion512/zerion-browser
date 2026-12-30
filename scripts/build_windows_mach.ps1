param(
    [string]$WorkDir = "$env:USERPROFILE\zerion-build",
    [string]$MozillaBuildDir = "C:\mozilla-build"
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$UpstreamDir = Join-Path $WorkDir "mullvad-browser"
$VaultHostDir = Join-Path $RepoRoot "zerion-vault-host"

New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null

Write-Host "[1/6] Running static audit..."
python (Join-Path $RepoRoot "tests\static_audit.py")
if ($LASTEXITCODE -ne 0) { throw "static_audit failed" }

Write-Host "[2/6] Building zerion-vault-host.exe..."
Push-Location $VaultHostDir
cargo test
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "cargo test failed" }
cargo build --release
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "cargo build failed" }
Pop-Location
$VaultExe = Join-Path $VaultHostDir "target\release\zerion-vault-host.exe"

Write-Host "[3/6] Verifying source tree..."
$BuildMeta = Get-Content -Raw (Join-Path $RepoRoot "build.json") | ConvertFrom-Json
if (-not (Test-Path $UpstreamDir)) {
    git clone --branch $BuildMeta.source.tag --depth 1 $BuildMeta.source.repo $UpstreamDir
    if ($LASTEXITCODE -ne 0) { throw "git clone failed" }
}
python (Join-Path $RepoRoot "scripts\verify_upstream.py") $UpstreamDir
if ($LASTEXITCODE -ne 0) { throw "verify_upstream failed" }

Write-Host "[4/6] Applying Zerion overlay..."
python (Join-Path $RepoRoot "scripts\apply_zerion_overlay.py") $UpstreamDir
if ($LASTEXITCODE -ne 0) { throw "apply_zerion_overlay failed" }

Write-Host "[5/6] Compiling Windows x64..."
$ShellBat = Join-Path $MozillaBuildDir "start-shell.bat"
if (-not (Test-Path $ShellBat)) {
    throw "MozillaBuild not found at $ShellBat"
}
$UnixUpstream = ($UpstreamDir -replace "\\", "/") -replace "^([A-Za-z]):", '/$1'
& $ShellBat -no-start -defterm -c "cd '$UnixUpstream' && ./mach build -j4 && ./mach package"
if ($LASTEXITCODE -ne 0) {
    throw "mach build/package failed with exit code $LASTEXITCODE"
}

Write-Host "[6/6] Staging zerion-vault-host.exe and checksums..."
$DistBin = Join-Path $UpstreamDir "obj-zerion-win64\dist\zerion"
if (Test-Path $DistBin) {
    Copy-Item -Force $VaultExe (Join-Path $DistBin "zerion-vault-host.exe")
    & (Join-Path $RepoRoot "scripts\register_native_host.ps1") -InstallDir $DistBin
}
$PkgDir = Join-Path $UpstreamDir "obj-zerion-win64\dist\install\sea"
if (Test-Path $PkgDir) {
    $SumFile = Join-Path $PkgDir "SHA256SUMS.txt"
    if (Test-Path $SumFile) { Remove-Item -Force $SumFile }
    Get-ChildItem $PkgDir -Filter "*.exe" | ForEach-Object {
        $h = Get-FileHash $_.FullName -Algorithm SHA256
        "$($h.Hash.ToLower())  $($_.Name)" | Out-File -Append -Encoding ascii $SumFile
    }
}
Write-Host "Build completed."
