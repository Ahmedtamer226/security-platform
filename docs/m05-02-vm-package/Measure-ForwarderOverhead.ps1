<#
.SYNOPSIS
    Measure the CPU and memory overhead of the Blue forwarder process over a fixed window.

.DESCRIPTION
    Samples the forwarder's PowerShell process (and the Sysmon service) at a fixed interval
    while events are being generated, then prints the average/peak CPU percentage and
    working-set, and compares them to an agreed budget. Record the output verbatim in the
    evidence checklist. A number without an agreed threshold cannot be graded Verified, so
    pass the thresholds the team agreed.

.PARAMETER ForwarderPid
    PID of the running Send-BlueEvents.ps1 process (Get-Process powershell | ... to find it,
    or capture $PID inside the forwarder session).

.PARAMETER Seconds        Sampling window length.           (default 120)
.PARAMETER IntervalSec    Seconds between samples.           (default 2)
.PARAMETER CpuBudgetPct   Agreed average CPU % threshold.    (default 2)
.PARAMETER WsBudgetMB     Agreed working-set threshold (MB). (default 50)

.EXAMPLE
    .\Measure-ForwarderOverhead.ps1 -ForwarderPid 7312 -Seconds 180 -CpuBudgetPct 2 -WsBudgetMB 50
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][int]$ForwarderPid,
    [int]$Seconds = 120,
    [int]$IntervalSec = 2,
    [double]$CpuBudgetPct = 2,
    [double]$WsBudgetMB = 50
)
$ErrorActionPreference = 'Stop'
$cores = [Environment]::ProcessorCount
$proc  = Get-Process -Id $ForwarderPid   # throws if gone
$name  = $proc.ProcessName

Write-Host "Sampling PID $ForwarderPid ($name) for ${Seconds}s every ${IntervalSec}s on $cores cores..." -ForegroundColor Cyan
$samplesCpu = New-Object System.Collections.Generic.List[double]
$samplesWs  = New-Object System.Collections.Generic.List[double]
$lastCpu = (Get-Process -Id $ForwarderPid).TotalProcessorTime
$lastT   = Get-Date
$end = (Get-Date).AddSeconds($Seconds)

while ((Get-Date) -lt $end) {
    Start-Sleep -Seconds $IntervalSec
    $p = Get-Process -Id $ForwarderPid -ErrorAction Stop
    $now = Get-Date
    $cpuDeltaMs = ($p.TotalProcessorTime - $lastCpu).TotalMilliseconds
    $wallMs = ($now - $lastT).TotalMilliseconds
    $cpuPct = if ($wallMs -gt 0) { ($cpuDeltaMs / ($wallMs * $cores)) * 100 } else { 0 }
    $wsMB = $p.WorkingSet64 / 1MB
    $samplesCpu.Add([math]::Round($cpuPct, 3))
    $samplesWs.Add([math]::Round($wsMB, 2))
    $lastCpu = $p.TotalProcessorTime
    $lastT = $now
}

$avgCpu = ($samplesCpu | Measure-Object -Average).Average
$maxCpu = ($samplesCpu | Measure-Object -Maximum).Maximum
$avgWs  = ($samplesWs  | Measure-Object -Average).Average
$maxWs  = ($samplesWs  | Measure-Object -Maximum).Maximum

"`n==== M05-02 forwarder overhead ===="
"  samples        : {0}" -f $samplesCpu.Count
"  CPU avg / peak : {0:N2}% / {1:N2}%   (budget avg <= {2}% )" -f $avgCpu, $maxCpu, $CpuBudgetPct
"  WS  avg / peak : {0:N1} MB / {1:N1} MB (budget avg <= {2} MB)" -f $avgWs, $maxWs, $WsBudgetMB
$cpuOk = $avgCpu -le $CpuBudgetPct
$wsOk  = $avgWs  -le $WsBudgetMB
"  CPU budget     : {0}" -f ($(if ($cpuOk) { "PASS" } else { "FAIL" }))
"  WS  budget     : {0}" -f ($(if ($wsOk)  { "PASS" } else { "FAIL" }))
"==================================`n"
if (-not ($cpuOk -and $wsOk)) { exit 1 }
