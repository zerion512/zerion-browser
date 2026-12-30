param(
    [Parameter(Mandatory = $true)]
    [string]$DistDir,
    [Parameter(Mandatory = $true)]
    [string]$OutMsi
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$WxsPath = Join-Path $RepoRoot "scripts\zerion_installer.wxs"
$IconFile = Join-Path $RepoRoot "gecko-overlay\browser\branding\zerion\firefox.ico"

$WixCmd = Get-Command wix -ErrorAction SilentlyContinue
if ($WixCmd) {
    $verOut = (& $WixCmd.Source --version 2>&1) -join " "
    if ($verOut -match "^7\." -or $verOut -match "WIX7015") {
        dotnet tool uninstall --global wix | Out-Null
        $WixCmd = $null
    }
}

if (-not $WixCmd) {
    $DotnetCmd = Get-Command dotnet -ErrorAction SilentlyContinue
    if ($DotnetCmd) {
        dotnet tool install --global wix --version 5.0.2 | Out-Null
        $env:PATH = "$env:USERPROFILE\.dotnet\tools;$env:PATH"
        $WixCmd = Get-Command wix -ErrorAction SilentlyContinue
    }
}

if (-not $WixCmd) {
    throw "WiX Toolset 5.0.2 ('wix') not found. Install via: dotnet tool install --global wix --version 5.0.2"
}

$FullDist = (Resolve-Path $DistDir).Path
& $WixCmd.Source build $WxsPath `
    -arch x64 `
    -d "DistDir=$FullDist" `
    -d "IconFile=$IconFile" `
    -o $OutMsi
if ($LASTEXITCODE -ne 0) {
    throw "wix build failed with exit code $LASTEXITCODE"
}
Write-Host "BUILT MSI: $OutMsi"
