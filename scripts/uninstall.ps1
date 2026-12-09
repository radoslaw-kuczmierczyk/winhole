<#
.SYNOPSIS
  Removes the WinHole service, restores DNS settings and firewall rules.
.PARAMETER RemoveData
  Also delete %ProgramData%\WinHole (allowlist, denylist, downloaded lists).
#>
[CmdletBinding()]
param(
    [string]$InstallDir = "$env:ProgramFiles\WinHole",
    [switch]$RemoveData
)
$ErrorActionPreference = 'Stop'
$ServiceName = 'WinHole'

& (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'restore-dns.ps1')

if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    & sc.exe delete $ServiceName | Out-Null
    Write-Host 'Service removed.'
}
Get-NetFirewallRule -DisplayName 'WinHole DNS *' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
if (Test-Path $InstallDir) { Remove-Item -Recurse -Force $InstallDir; Write-Host "Removed $InstallDir" }
if ($RemoveData) { Remove-Item -Recurse -Force (Join-Path $env:ProgramData 'WinHole') -ErrorAction SilentlyContinue; Write-Host 'Data removed.' }
Write-Host 'WinHole uninstalled.'
