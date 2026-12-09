<#
.SYNOPSIS
  Installs (or upgrades) WinHole as a Windows service.
.PARAMETER InstallDir
  Target folder. Default: C:\Program Files\WinHole
.PARAMETER SetSystemDns
  Point every active network adapter at WinHole (127.0.0.1 and ::1). The previous settings are saved
  and restored by uninstall.ps1 / restore-dns.ps1.
.PARAMETER AllowLan
  Open UDP/TCP 53 in Windows Firewall (Private profile) so other devices can use this PC as DNS.
  You also need "Listen": [ "0.0.0.0:53" ] in appsettings.json.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install.ps1 -SetSystemDns
#>
[CmdletBinding()]
param(
    [string]$InstallDir = "$env:ProgramFiles\WinHole",
    [switch]$SetSystemDns,
    [switch]$AllowLan,
    [switch]$OverwriteConfig
)
$ErrorActionPreference = 'Stop'
$ServiceName = 'WinHole'
$DataDir = Join-Path $env:ProgramData 'WinHole'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell (Run as administrator).'
}

$source = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not (Test-Path (Join-Path $source 'WinHole.exe'))) { throw "WinHole.exe not found next to install.ps1 ($source)." }

# Stop an existing installation before copying files.
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing -and $existing.Status -ne 'Stopped') {
    Write-Host 'Stopping existing WinHole service...'
    Stop-Service -Name $ServiceName -Force
    (Get-Service $ServiceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
}

# Warn if something else already owns port 53.
$owners = Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue |
    Where-Object { $_.OwningProcess -ne 0 } | Select-Object -ExpandProperty OwningProcess -Unique
foreach ($procId in $owners) {
    $p = Get-Process -Id $procId -ErrorAction SilentlyContinue
    Write-Warning "UDP port 53 is already used by PID $procId ($($p.ProcessName)). WinHole may fail to start. Common culprits: Internet Connection Sharing (SharedAccess), Hyper-V/WSL NAT, Docker."
}

Write-Host "Copying files to $InstallDir"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
Get-ChildItem -Path $source -File | Where-Object {
    $_.Name -ne 'appsettings.json' -or $OverwriteConfig -or -not (Test-Path (Join-Path $InstallDir 'appsettings.json'))
} | Copy-Item -Destination $InstallDir -Force

$exe = Join-Path $InstallDir 'WinHole.exe'
if (-not $existing) {
    Write-Host 'Registering service...'
    New-Service -Name $ServiceName -BinaryPathName "`"$exe`"" -DisplayName 'WinHole DNS sinkhole' `
        -Description 'Pi-hole style DNS ad/tracker blocker (local DNS server on port 53).' -StartupType Automatic | Out-Null
}
# Restart automatically on crashes: after 5 s, 5 s, then 30 s.
& sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/5000/restart/30000 | Out-Null

if ($AllowLan) {
    foreach ($proto in 'UDP', 'TCP') {
        $name = "WinHole DNS $proto"
        if (-not (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue)) {
            New-NetFirewallRule -DisplayName $name -Direction Inbound -Protocol $proto -LocalPort 53 `
                -Action Allow -Profile Private -Program $exe | Out-Null
        }
    }
    Write-Host 'Firewall: port 53 opened for the Private profile. Remember to set "Listen": [ "0.0.0.0:53" ] in appsettings.json.'
}

Write-Host 'Starting service...'
Start-Service -Name $ServiceName
Start-Sleep -Seconds 3
if ((Get-Service $ServiceName).Status -ne 'Running') {
    throw 'WinHole did not start. Check Event Viewer > Windows Logs > Application (source: WinHole).'
}

# Sanity check before touching system DNS.
try {
    $null = Resolve-DnsName -Name 'example.com' -Server 127.0.0.1 -DnsOnly -QuickTimeout -ErrorAction Stop
    Write-Host 'WinHole answers on 127.0.0.1:53.'
} catch {
    Write-Warning "WinHole is running but did not answer a test query: $($_.Exception.Message)"
    if ($SetSystemDns) { Write-Warning 'Skipping -SetSystemDns so you do not lose name resolution.'; $SetSystemDns = $false }
}

if ($SetSystemDns) {
    $backupFile = Join-Path $DataDir 'dns-backup.json'
    $adapters = Get-NetAdapter | Where-Object Status -eq 'Up'
    if (-not (Test-Path $backupFile)) {
        $backup = foreach ($a in $adapters) {
            [pscustomobject]@{
                InterfaceIndex = $a.ifIndex
                Name           = $a.Name
                IPv4           = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4).ServerAddresses)
                IPv6           = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv6).ServerAddresses)
            }
        }
        $backup | ConvertTo-Json -Depth 4 | Set-Content -Path $backupFile -Encoding UTF8
        Write-Host "Previous DNS settings saved to $backupFile"
    }
    foreach ($a in $adapters) {
        Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses @('127.0.0.1', '::1')
        Write-Host "DNS of '$($a.Name)' -> 127.0.0.1, ::1"
    }
    Clear-DnsClientCache
}

Write-Host ''
Write-Host 'WinHole installed.'
Write-Host "  Dashboard : http://127.0.0.1:8053"
Write-Host "  Config    : $InstallDir\appsettings.json (restart the service after editing)"
Write-Host "  Lists     : $DataDir\allowlist.txt, denylist.txt, regex-denylist.txt (reloaded automatically)"
Write-Host 'Tip: turn off "Secure DNS"/DNS-over-HTTPS in Chrome/Edge/Firefox, otherwise browsers bypass WinHole.'
