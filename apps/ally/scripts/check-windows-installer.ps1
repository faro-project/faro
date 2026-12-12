<#
.SYNOPSIS
Installs Faro Ally's NSIS installer silently, checks what it set up for the
current user, uninstalls it and checks that it is gone (ALLY-APP.md §6.4.1).

.DESCRIPTION
  apps\ally\scripts\check-windows-installer.ps1 -Installer path\to\Faro-Ally-setup.exe

It checks, after the install: the program under the user's local app data
(no administrator needed, so none is used), the `faro-ally` link handler
under HKCU (not HKLM), the Start menu shortcut, and the uninstaller's entry
in Settings -> Apps under HKCU. After the uninstall: none of them.

Run it on a machine you can spare: it installs and removes the app for the
user who runs it. CI runs it on a fresh runner.
#>
[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$Installer)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$failed = $false
function Check([bool]$ok, [string]$what) {
    if ($ok) { Write-Output "ok:   $what" }
    else { Write-Output "FAIL: $what"; $script:failed = $true }
}

function Wait-Until([scriptblock]$done, [int]$seconds, [string]$what) {
    $end = (Get-Date).AddSeconds($seconds)
    while (-not (& $done)) {
        if ((Get-Date) -gt $end) { throw "timed out waiting for $what" }
        Start-Sleep -Milliseconds 500
    }
}

$installer = (Resolve-Path -LiteralPath $Installer).Path
$name = 'Faro Ally'
$installDir = Join-Path $env:LOCALAPPDATA $name
$shortcut = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\$name.lnk"
$link = 'HKCU:\Software\Classes\faro-ally'
$uninstallKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\' + $name
$machineLink = 'HKLM:\Software\Classes\faro-ally'

Check (-not (Test-Path -LiteralPath $installDir)) 'not installed before'
Check (-not (Test-Path -LiteralPath $machineLink)) 'no machine-wide link handler before'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Output "running as an administrator: $isAdmin (the installer must not need it)"

$p = Start-Process -FilePath $installer -ArgumentList '/S' -PassThru -Wait
Check ($p.ExitCode -eq 0) "silent install exited 0 (got $($p.ExitCode))"
Wait-Until { Test-Path -LiteralPath $installDir } 60 'the install folder'

$exe = Get-ChildItem -LiteralPath $installDir -Filter '*.exe' | Where-Object { $_.Name -notlike 'uninstall*' } | Select-Object -First 1
Check ($null -ne $exe) 'the program is in the local app data folder'
Check (Test-Path -LiteralPath (Join-Path $installDir 'uninstall.exe')) 'the uninstaller is there'
Check (Test-Path -LiteralPath $shortcut) 'the Start menu shortcut exists'
Check (Test-Path -LiteralPath $link) 'faro-ally:// is registered for the current user'
if (Test-Path -LiteralPath $link) {
    $command = (Get-ItemProperty -LiteralPath "$link\shell\open\command").'(default)'
    Write-Output "link handler: $command"
    Check ($command -like '*.exe*' -and $command -like '*%1*') 'the link handler runs the program with the link'
}
Check (Test-Path -LiteralPath $uninstallKey) 'Settings -> Apps has an entry for the current user'
Check (-not (Test-Path -LiteralPath $machineLink)) 'nothing was registered machine-wide'

# Shortcut: its target is the installed program. The AppUserModelID Windows
# needs for toast names is set by Tauri's installer from the identifier; a
# person checks it on a real PC (ALLY-APP.md §17.1, W2).
if (Test-Path -LiteralPath $shortcut) {
    $target = (New-Object -ComObject WScript.Shell).CreateShortcut($shortcut).TargetPath
    Check ($target -like "$installDir*") 'the shortcut starts the installed program'
}

$p = Start-Process -FilePath (Join-Path $installDir 'uninstall.exe') -ArgumentList '/S' -PassThru -Wait
Check ($p.ExitCode -eq 0) "silent uninstall exited 0 (got $($p.ExitCode))"
# The uninstaller copies itself away and finishes there, so wait for it.
try {
    Wait-Until { -not (Test-Path -LiteralPath $uninstallKey) } 60 'the uninstall'
} catch { }
Start-Sleep -Seconds 2
Check (-not (Test-Path -LiteralPath $shortcut)) 'the shortcut is gone'
Check (-not (Test-Path -LiteralPath $link)) 'the link handler is gone'
Check (-not (Test-Path -LiteralPath $uninstallKey)) 'the Settings entry is gone'
$leftover = if (Test-Path -LiteralPath $installDir) { @(Get-ChildItem -LiteralPath $installDir -Force -ErrorAction SilentlyContinue).Count } else { 0 }
Check ($leftover -eq 0) 'the install folder is empty or gone'

if ($failed) { exit 1 }
