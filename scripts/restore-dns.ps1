<#
.SYNOPSIS
  Restores the DNS servers saved by install.ps1 -SetSystemDns (or resets adapters to DHCP-provided DNS).
  Use this if WinHole is stopped and you have no internet.
#>
$ErrorActionPreference = 'Stop'
$backupFile = Join-Path $env:ProgramData 'WinHole\dns-backup.json'
if (Test-Path $backupFile) {
    foreach ($b in @(Get-Content $backupFile -Raw | ConvertFrom-Json)) {
        $servers = @(@($b.IPv4) + @($b.IPv6) | Where-Object { $_ -and $_ -notin @('127.0.0.1', '::1') })
        if (-not (Get-NetAdapter -InterfaceIndex $b.InterfaceIndex -ErrorAction SilentlyContinue)) { continue }
        if ($servers.Count -gt 0) {
            Set-DnsClientServerAddress -InterfaceIndex $b.InterfaceIndex -ServerAddresses $servers
        } else {
            Set-DnsClientServerAddress -InterfaceIndex $b.InterfaceIndex -ResetServerAddresses
        }
        Write-Host "Restored DNS of '$($b.Name)'"
    }
    Remove-Item $backupFile
} else {
    foreach ($a in Get-NetAdapter | Where-Object Status -eq 'Up') {
        $current = (Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex).ServerAddresses
        if ($current -contains '127.0.0.1' -or $current -contains '::1') {
            Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses
            Write-Host "Reset DNS of '$($a.Name)' to automatic (DHCP)"
        }
    }
}
Clear-DnsClientCache
