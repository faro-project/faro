<#
.SYNOPSIS
Undo what Faro's web filter changed in Windows' DNS settings
(docs/BLOCKING.md §8.2). Run by the MSI's uninstall, as SYSTEM, after the
service has stopped and before the state directory is removed.

.DESCRIPTION
  1. Removes Faro's NRPT rule,
     HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig\FaroWebFilter
     (faro_platform_windows::dns::nrpt::FARO_RULE), and refreshes machine
     policy so the DNS Client stops using it.
  2. If the adapter fallback was used, puts back each adapter's DNS servers
     from the backup (faro_platform_windows::layout::DNS_BACKUP, format in
     crates/faro-platform-windows/src/dns/backup.rs), but only where the
     adapter still points at Faro (127.0.0.1 / ::1): a setting the member
     changed since is left alone. Empty means automatic (DHCP).
  3. Flushes the DNS cache.

The service does the same on a clean stop and on Leave Faro
(dns::SystemDns::restore); this is for when it couldn't. Every step is
best effort, and the script always exits 0 so the uninstall never fails on
it; what it did goes to the MSI log.

The WFP filters need nothing: they live in the service's dynamic WFP
session and are gone once the service has stopped.
#>
[CmdletBinding()]
param(
    [string]$Backup = (Join-Path $env:ProgramData 'Faro\dns-backup.txt')
)
$ErrorActionPreference = 'Continue'
Set-StrictMode -Version Latest

function Say([string]$msg) { Write-Host "restore-dns: $msg" }

$Rule = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig\FaroWebFilter'
$Header = 'faro-dns-backup 1'
$GuidPattern = '^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$'
# As dns::backup::valid_servers: only what an address list can hold, since
# the addresses go to netsh.
$ServersPattern = '^[0-9A-Fa-f.:%,; ]*$'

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

    # ---- 2. Adapters ----------------------------------------------------------
    if (Test-Path -LiteralPath $Backup) {
        $lines = @(Get-Content -LiteralPath $Backup -ErrorAction Stop)
        if ($lines.Count -eq 0 -or $lines[0].Trim([char]0xFEFF).Trim() -ne $Header) {
            Say "the backup isn't one this script reads; adapters left as they are"
        } else {
            $netsh = "$env:SystemRoot\System32\netsh.exe"
            foreach ($line in @($lines | Select-Object -Skip 1)) {
                if ([string]::IsNullOrEmpty($line)) { continue }
                $f = $line.Split("`t")
                if ($f.Count -lt 2 -or $f.Count -gt 3) { continue }
                $guid = $f[0]; $family = $f[1]; $servers = if ($f.Count -eq 3) { $f[2].Trim() } else { '' }
                if ($guid -notmatch $GuidPattern -or ($family -ne '4' -and $family -ne '6') -or $servers -notmatch $ServersPattern) {
                    Say 'skipping a line that does not parse'
                    continue
                }
                try {
                    $adapter = @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceGuid -eq $guid })
                    if ($adapter.Count -ne 1) { Say "adapter $guid is gone"; continue }
                    $index = $adapter[0].ifIndex
                    $af = if ($family -eq '4') { 'IPv4' } else { 'IPv6' }
                    $faro = if ($family -eq '4') { '127.0.0.1' } else { '::1' }
                    $dns = @(Get-DnsClientServerAddress -InterfaceIndex $index -AddressFamily $af -ErrorAction SilentlyContinue)
                    $now = @($dns | ForEach-Object { $_.ServerAddresses })
                    if ($now.Count -ne 1 -or $now[0] -ne $faro) { Say "adapter $guid IPv${family}: not Faro's ($($now -join ', ')), left alone"; continue }
                    $ipv = "ipv$family"
                    $list = @($servers -split '[,; ]+' | Where-Object { $_ -ne '' })
                    if ($list.Count -eq 0) {
                        & $netsh interface $ipv set dnsservers "name=$index" source=dhcp | Out-Null
                    } else {
                        & $netsh interface $ipv set dnsservers "name=$index" source=static "address=$($list[0])" register=primary validate=no | Out-Null
                        for ($i = 1; $i -lt $list.Count; $i++) {
                            & $netsh interface $ipv add dnsservers "name=$index" "address=$($list[$i])" "index=$($i + 1)" validate=no | Out-Null
                        }
                    }
                    Say "adapter $guid IPv${family}: restored to $(if ($list.Count) { $list -join ', ' } else { 'automatic' }) (netsh exit $LASTEXITCODE)"
                } catch {
                    Say "adapter $guid IPv${family}: $_"
                }
            }
        }
    } else {
        Say 'no adapter backup'
    }

    # ---- 3. The cache ---------------------------------------------------------
    & "$env:SystemRoot\System32\ipconfig.exe" /flushdns | Out-Null
    Say 'flushed the DNS cache'
} catch {
    Say "stopped: $_"
}
exit 0
