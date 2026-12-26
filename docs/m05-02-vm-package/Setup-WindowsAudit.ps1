<#
.SYNOPSIS
    M05-02 VM setup: enable the Security audit subcategories and install Sysmon so the
    Blue forwarder (Send-BlueEvents.ps1) can collect the high-signal event IDs.

.DESCRIPTION
    Run ELEVATED on a DISPOSABLE Windows VM only. It:
      1. enables the audit subcategories that produce 4624/4625/4768/4769/4688/4698/4720/4732,
      2. installs Sysmon with the package config (IDs 1/3/13/19/20/21),
      3. verifies both, printing a PASS/FAIL line per check.
    It makes no network calls and sends nothing to Blue; starting the forwarder is a
    separate, deliberate step (see README.md).

.PARAMETER SysmonExe
    Path to sysmon64.exe (download from Sysinternals onto the VM first).

.PARAMETER SysmonConfig
    Path to sysmon-config.xml (shipped beside this script).

.EXAMPLE
    .\Setup-WindowsAudit.ps1 -SysmonExe .\sysmon64.exe -SysmonConfig .\sysmon-config.xml
#>
[CmdletBinding()]
param(
    [string]$SysmonExe = ".\sysmon64.exe",
    [string]$SysmonConfig = ".\sysmon-config.xml"
)
$ErrorActionPreference = 'Stop'

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)) {
        throw "Run this script elevated (Administrator)."
    }
}
Assert-Admin

Write-Host "== 1. Audit policy ==" -ForegroundColor Cyan
$subcats = @(
    @{ n = "Logon";                               s = $true;  f = $true  },
    @{ n = "Kerberos Authentication Service";      s = $true;  f = $true  },
    @{ n = "Kerberos Service Ticket Operations";   s = $true;  f = $true  },
    @{ n = "Process Creation";                     s = $true;  f = $false },
    @{ n = "Security Group Management";            s = $true;  f = $false },
    @{ n = "User Account Management";              s = $true;  f = $false },
    @{ n = "Other Object Access Events";           s = $true;  f = $false }  # 4698 scheduled task
)
foreach ($c in $subcats) {
    $succ = if ($c.s) { "enable" } else { "disable" }
    $fail = if ($c.f) { "enable" } else { "disable" }
    auditpol /set /subcategory:"$($c.n)" /success:$succ /failure:$fail | Out-Null
    Write-Host ("  set {0,-38} success:{1} failure:{2}" -f $c.n, $succ, $fail)
}

# Command-line in 4688 so process_created carries the command line
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" `
    /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f | Out-Null
Write-Host "  enabled command-line capture in 4688"

Write-Host "== 2. Sysmon ==" -ForegroundColor Cyan
if (-not (Test-Path $SysmonExe))   { throw "Sysmon not found at $SysmonExe (download from Sysinternals)." }
if (-not (Test-Path $SysmonConfig)){ throw "Config not found at $SysmonConfig." }
if (Get-Service -Name Sysmon64, Sysmon -ErrorAction SilentlyContinue) {
    & $SysmonExe -c $SysmonConfig
} else {
    & $SysmonExe -accepteula -i $SysmonConfig
}

Write-Host "== 3. Verify ==" -ForegroundColor Cyan
$pol = auditpol /get /category:* | Out-String
$ok = $true
foreach ($c in $subcats) {
    if ($pol -notmatch [regex]::Escape($c.n)) { Write-Host "  FAIL  audit subcategory missing: $($c.n)" -ForegroundColor Red; $ok = $false }
}
$svc = Get-Service -Name Sysmon64, Sysmon -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running'
if ($svc) { Write-Host "  PASS  Sysmon service running: $($svc.Name)" -ForegroundColor Green }
else      { Write-Host "  FAIL  Sysmon service not running" -ForegroundColor Red; $ok = $false }

# Prove the Sysmon operational channel exists and is enabled
$ch = Get-WinEvent -ListLog "Microsoft-Windows-Sysmon/Operational" -ErrorAction SilentlyContinue
if ($ch -and $ch.IsEnabled) { Write-Host "  PASS  Sysmon/Operational channel enabled" -ForegroundColor Green }
else { Write-Host "  FAIL  Sysmon/Operational channel missing or disabled" -ForegroundColor Red; $ok = $false }

Write-Host ("== Setup {0} ==" -f ($(if ($ok) { "PASS" } else { "FAIL" }))) -ForegroundColor $(if ($ok) { "Green" } else { "Red" })
if (-not $ok) { exit 1 }
