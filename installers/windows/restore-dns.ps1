<#
.SYNOPSIS
The fallback for putting Windows' DNS back when Faro is uninstalled
(docs/BLOCKING.md §8.2). Run by the MSI's uninstall, as SYSTEM, right after
`faro-service.exe restore-dns`, which restores exactly what the service
saved (dns.json in the state directory). This catches what that couldn't:
the program failing to run, or a lost or unreadable dns.json.

.DESCRIPTION
  1. Removes Faro's NRPT rule,
     HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig\FaroWebFilter
     (faro_platform_windows::dns::nrpt::FARO_RULE), if it is still there, and
     refreshes machine policy so the DNS Client stops using it.
  2. Puts every adapter whose DNS servers are still exactly 127.0.0.1 (IPv4)
     or ::1 (IPv6), Faro's resolver, back to automatic (DHCP), as the macOS
     uninstaller's fallback does. Only the adapter fallback (spike K3) sets
     those; with NRPT, adapters are never changed.
  3. Flushes the DNS cache.

Every step is best effort, and the script always exits 0 so the uninstall
never fails on it; what it did goes to the MSI log.

The WFP filters need nothing: they live in the service's dynamic WFP
session and are gone once the service has stopped.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Continue'
Set-StrictMode -Version Latest

function Say([string]$msg) { Write-Host "restore-dns: $msg" }

$Rule = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig\FaroWebFilter'

try {
    # ---- 1. The NRPT rule -----------------------------------------------------
    if (Test-Path -LiteralPath $Rule) {
        Remove-Item -LiteralPath $Rule -Recurse -Force -ErrorAction Continue
        if (Test-Path -LiteralPath $Rule) {
            Say 'could not remove the NRPT rule'
        } else {
            Say 'removed the NRPT rule'
        }
        # The DNS Client re-reads the policy NRPT on a machine policy refresh.
        & "$env:SystemRoot\System32\gpupdate.exe" /target:computer /force /wait:60 | Out-Null
        Say "refreshed machine policy (gpupdate exit $LASTEXITCODE)"
    } else {
        Say 'no NRPT rule'
    }

    # ---- 2. Adapters still on Faro's resolver --------------------------------
    $netsh = "$env:SystemRoot\System32\netsh.exe"
    foreach ($fam in @(@('IPv4', 'ipv4', '127.0.0.1'), @('IPv6', 'ipv6', '::1'))) {
        $entries = @(Get-DnsClientServerAddress -AddressFamily $fam[0] -ErrorAction SilentlyContinue)
        foreach ($e in $entries) {
            try {
                $now = @($e.ServerAddresses)
                if ($now.Count -ne 1 -or $now[0] -ne $fam[2]) { continue }
                & $netsh interface $fam[1] set dnsservers "name=$($e.InterfaceIndex)" source=dhcp | Out-Null
                Say "$($e.InterfaceAlias) $($fam[0]): back to automatic (netsh exit $LASTEXITCODE)"
            } catch {
                Say "$($fam[0]) adapter: $_"
            }
        }
    }

    # ---- 3. The cache ---------------------------------------------------------
    & "$env:SystemRoot\System32\ipconfig.exe" /flushdns | Out-Null
    Say 'flushed the DNS cache'
} catch {
    Say "stopped: $_"
}
exit 0
