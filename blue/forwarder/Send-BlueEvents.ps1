<#
M05-02 Windows forwarder: sends the high-signal Security and Sysmon events to Blue.

Run on a LAB Windows host, elevated (reading the Security log needs it):

    $env:BLUE_INGEST_TOKEN = '<collector token>'
    .\Send-BlueEvents.ps1 -Url http://<blue-host>:8003

It starts at the newest record (no history upload) and moves its bookmark only after Blue
accepted a batch, so an outage delays events instead of losing them. If the bookmarked
record is gone (log cleared, recreated or rolled over) it reads the log again from its
oldest record and warns; Blue drops the duplicates. No agent to install.
#>
[CmdletBinding()]
param(
    [string]$Url,
    [string]$StateFile = "$env:ProgramData\blue-forwarder\bookmarks.json",
    [int]$IntervalSec = 10,
    [int]$BatchSize = 200,
    [int]$MaxBatchBytes = 900000,  # Blue refuses requests over 1 MB
    [switch]$Once,
    [string]$ConvertXmlFile   # test hook: convert one event XML file and print the line
)
$ErrorActionPreference = 'Stop'

# Keep in step with HIGH_SIGNAL in blue_team/collectors/windows.py (a test checks this).
$Channels = @{
    'Security'                             = @(4624, 4625, 4768, 4769, 4688, 4698, 4720, 4732)
    'Microsoft-Windows-Sysmon/Operational' = @(1, 3, 13, 19, 20, 21)
}

function ConvertTo-BlueLine([string]$EventXml) {
    $doc = [xml]$EventXml
    $system = $doc.Event.System
    $data = [ordered]@{}
    foreach ($item in $doc.Event.EventData.Data) {
        if ($item.Name) { $data[$item.Name] = [string]$item.'#text' }
    }
    [ordered]@{
        TimeCreated = [string]$system.TimeCreated.SystemTime
        EventID     = [int]$system.SelectSingleNode("*[local-name()='EventID']").InnerText
        Computer    = [string]$system.Computer
        Channel     = [string]$system.Channel
        EventData   = $data
    } | ConvertTo-Json -Compress -Depth 4
}

if ($ConvertXmlFile) {
    ConvertTo-BlueLine (Get-Content -Raw -LiteralPath $ConvertXmlFile)
    return
}
if (-not $Url) { throw '-Url is required' }
if (-not $env:BLUE_INGEST_TOKEN) { throw 'Set BLUE_INGEST_TOKEN (the collector token)' }

$bookmarks = @{}
if (Test-Path -LiteralPath $StateFile) {
    (Get-Content -Raw -LiteralPath $StateFile | ConvertFrom-Json).PSObject.Properties | ForEach-Object {
        # Older state files stored only the record id.
        $bookmarks[$_.Name] = if ($_.Value -is [ValueType]) { @{ Id = [long]$_.Value; Time = $null } }
                              else { @{ Id = [long]$_.Value.Id; Time = $_.Value.Time } }
    }
}
New-Item -ItemType Directory -Force (Split-Path -Parent $StateFile) | Out-Null

function New-Bookmark($Record) {
    @{ Id = [long]$Record.RecordId; Time = $Record.TimeCreated.ToUniversalTime().ToString('o') }
}

# Is the bookmarked record still the one we saw? Record ids restart when a log is cleared.
function Test-Bookmark([string]$Channel, $Mark) {
    if ($Mark.Id -eq 0) { return $true }
    try { $record = Get-WinEvent -LogName $Channel -FilterXPath "*[System[EventRecordID=$($Mark.Id)]]" -MaxEvents 1 }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return $false }
        throw
    }
    if (-not $record) { return $false }
    return (-not $Mark.Time) -or ((New-Bookmark $record).Time -eq $Mark.Time)
}

do {
    foreach ($channel in $Channels.Keys) {
        try {
            if (-not $bookmarks.ContainsKey($channel)) {
                $bookmarks[$channel] = New-Bookmark (Get-WinEvent -LogName $channel -MaxEvents 1)
                continue
            }
            if (-not (Test-Bookmark $channel $bookmarks[$channel])) {
                Write-Warning "${channel}: bookmarked record $($bookmarks[$channel].Id) is gone (log cleared, recreated or rolled over). Reading from the oldest record; events removed before that cannot be recovered."
                $bookmarks[$channel] = @{ Id = 0; Time = $null }
            }
            $ids = ($Channels[$channel] | ForEach-Object { "EventID=$_" }) -join ' or '
            $xpath = "*[System[($ids) and EventRecordID > $($bookmarks[$channel].Id)]]"
            $events = @(Get-WinEvent -LogName $channel -FilterXPath $xpath -Oldest -MaxEvents $BatchSize)
        }
        catch {
            # "no events" is normal; a missing channel (no Sysmon) is reported once per pass
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
                Write-Warning "${channel}: $($_.Exception.Message)"
            }
            continue
        }
        if (-not $events) { continue }
        $lines = New-Object System.Collections.Generic.List[string]
        $size = 0
        $last = $null
        foreach ($event in $events) {
            $line = ConvertTo-BlueLine $event.ToXml()
            $size += [Text.Encoding]::UTF8.GetByteCount($line) + 1
            if ($size -gt $MaxBatchBytes -and $lines.Count -gt 0) { break }  # the rest goes next pass
            $lines.Add($line)
            $last = $event
        }
        try {
            Invoke-RestMethod -Method Post -Uri "$($Url.TrimEnd('/'))/api/v1/blue/events" `
                -Headers @{ 'X-Ingest-Token' = $env:BLUE_INGEST_TOKEN } -ContentType 'text/plain; charset=utf-8' `
                -Body ([Text.Encoding]::UTF8.GetBytes($lines -join "`n")) -TimeoutSec 30 | Out-Null
            $bookmarks[$channel] = New-Bookmark $last
        }
        catch { Write-Warning "Blue did not accept the batch, will retry: $($_.Exception.Message)" }
    }
    $bookmarks | ConvertTo-Json | Set-Content -LiteralPath $StateFile -Encoding ASCII
    if (-not $Once) { Start-Sleep -Seconds $IntervalSec }
} while (-not $Once)
