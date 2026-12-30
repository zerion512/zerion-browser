param(
    [Parameter(Mandatory = $true)]
    [string]$InstallDir
)

$ErrorActionPreference = "Stop"
$FullDir = (Resolve-Path $InstallDir).Path
$Hosts = @(
    @{ Name = "com.zerion.vault"; Desc = "Zerion Vault Host"; Exe = "zerion-vault-host.exe" },
    @{ Name = "com.zerion.updater"; Desc = "Zerion Verified Updater"; Exe = "zerion-updater.exe" }
)

foreach ($h in $Hosts) {
    $ExePath = Join-Path $FullDir $h.Exe
    if (-not (Test-Path $ExePath)) {
        continue
    }
    $ManifestPath = Join-Path $FullDir "$($h.Name).json"
    $Manifest = @{
        name               = $h.Name
        description        = $h.Desc
        path               = $ExePath
        type               = "stdio"
        allowed_extensions = @("zerion-vault@zerion.local")
    } | ConvertTo-Json -Depth 4

    [System.IO.File]::WriteAllText($ManifestPath, $Manifest, (New-Object System.Text.UTF8Encoding($false)))
    $RegPath = "HKCU:\Software\Mozilla\NativeMessagingHosts\$($h.Name)"
    New-Item -Path $RegPath -Force | Out-Null
    Set-ItemProperty -Path $RegPath -Name "(default)" -Value $ManifestPath
    Write-Host "Registered $($h.Name) -> $ManifestPath"
}

$ZerionExe = Join-Path $FullDir "zerion.exe"
if (Test-Path $ZerionExe) {
    $Icon = "$ZerionExe,0"
    $OpenUrl = "`"$ZerionExe`" -osint -url `"%1`""
    $OpenPlain = "`"$ZerionExe`""

    $ProgIds = @(
        @{ Id = "ZerionURL"; Desc = "Zerion URL"; IsUrl = $true },
        @{ Id = "ZerionHTML"; Desc = "Zerion HTML Document"; IsUrl = $false },
        @{ Id = "ZerionPDF"; Desc = "Zerion PDF Document"; IsUrl = $false }
    )
    foreach ($p in $ProgIds) {
        $Base = "HKCU:\Software\Classes\$($p.Id)"
        New-Item -Path $Base -Force | Out-Null
        Set-ItemProperty -Path $Base -Name "(default)" -Value $p.Desc
        Set-ItemProperty -Path $Base -Name "FriendlyTypeName" -Value $p.Desc
        Set-ItemProperty -Path $Base -Name "EditFlags" -Value 2 -Type DWord
        if ($p.IsUrl) {
            Set-ItemProperty -Path $Base -Name "URL Protocol" -Value ""
        }
        New-Item -Path "$Base\DefaultIcon" -Force | Out-Null
        Set-ItemProperty -Path "$Base\DefaultIcon" -Name "(default)" -Value $Icon
        New-Item -Path "$Base\shell\open\command" -Force | Out-Null
        Set-ItemProperty -Path "$Base\shell\open\command" -Name "(default)" -Value $OpenUrl
    }

    $AppKey = "HKCU:\Software\Classes\Applications\zerion.exe"
    New-Item -Path "$AppKey\DefaultIcon" -Force | Out-Null
    New-Item -Path "$AppKey\shell\open\command" -Force | Out-Null
    New-Item -Path "$AppKey\SupportedTypes" -Force | Out-Null
    Set-ItemProperty -Path $AppKey -Name "FriendlyAppName" -Value "Zerion"
    Set-ItemProperty -Path "$AppKey\DefaultIcon" -Name "(default)" -Value $Icon
    Set-ItemProperty -Path "$AppKey\shell\open\command" -Name "(default)" -Value $OpenUrl
    foreach ($ext in @(".htm", ".html", ".shtml", ".xht", ".xhtml", ".svg", ".webp", ".avif", ".pdf")) {
        Set-ItemProperty -Path "$AppKey\SupportedTypes" -Name $ext -Value ""
    }

    $Smi = "HKCU:\Software\Clients\StartMenuInternet\Zerion"
    New-Item -Path "$Smi\DefaultIcon" -Force | Out-Null
    New-Item -Path "$Smi\shell\open\command" -Force | Out-Null
    New-Item -Path "$Smi\Capabilities\StartMenu" -Force | Out-Null
    New-Item -Path "$Smi\Capabilities\URLAssociations" -Force | Out-Null
    New-Item -Path "$Smi\Capabilities\FileAssociations" -Force | Out-Null
    Set-ItemProperty -Path $Smi -Name "(default)" -Value "Zerion"
    Set-ItemProperty -Path "$Smi\DefaultIcon" -Name "(default)" -Value $Icon
    Set-ItemProperty -Path "$Smi\shell\open\command" -Name "(default)" -Value $OpenPlain
    Set-ItemProperty -Path "$Smi\Capabilities" -Name "ApplicationName" -Value "Zerion"
    Set-ItemProperty -Path "$Smi\Capabilities" -Name "ApplicationDescription" -Value "Zerion is a private, hardened desktop browser."
    Set-ItemProperty -Path "$Smi\Capabilities" -Name "ApplicationIcon" -Value $Icon
    Set-ItemProperty -Path "$Smi\Capabilities\StartMenu" -Name "StartMenuInternet" -Value "Zerion"
    Set-ItemProperty -Path "$Smi\Capabilities\URLAssociations" -Name "http" -Value "ZerionURL"
    Set-ItemProperty -Path "$Smi\Capabilities\URLAssociations" -Name "https" -Value "ZerionURL"
    foreach ($ext in @(".htm", ".html", ".shtml", ".xht", ".xhtml", ".svg", ".webp", ".avif")) {
        Set-ItemProperty -Path "$Smi\Capabilities\FileAssociations" -Name $ext -Value "ZerionHTML"
    }
    Set-ItemProperty -Path "$Smi\Capabilities\FileAssociations" -Name ".pdf" -Value "ZerionPDF"

    New-Item -Path "HKCU:\Software\RegisteredApplications" -Force | Out-Null
    Set-ItemProperty -Path "HKCU:\Software\RegisteredApplications" -Name "Zerion" -Value "Software\Clients\StartMenuInternet\Zerion\Capabilities"
    Write-Host "Registered Zerion as Windows Default Apps candidate"
}
