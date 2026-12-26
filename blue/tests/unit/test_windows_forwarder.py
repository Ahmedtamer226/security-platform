"""M05-02: the shipped PowerShell forwarder produces what the collector parses."""

from __future__ import annotations

import os
import re
import shutil
import subprocess

import pytest

from blue_team.collectors import windows

from ..conftest import BLUE_ROOT

SCRIPT = BLUE_ROOT / "forwarder" / "Send-BlueEvents.ps1"
XML = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>
<Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID>
<TimeCreated SystemTime='2026-12-15T10:00:00.1234567Z'/><Channel>Security</Channel>
<Computer>DC01.corp.lab</Computer></System><EventData>
<Data Name='TargetUserName'>Alice</Data><Data Name='IpAddress'>::ffff:172.22.0.71</Data>
</EventData></Event>"""


def test_forwarder_and_collector_cover_the_same_event_ids():
    text = SCRIPT.read_text(encoding="utf-8")
    table = text[text.index("$Channels = @{"):text.index("function ConvertTo-BlueLine")]
    sent = {(channel, int(i)) for channel, ids in re.findall(r"'([^']+)'\s*=\s*@\(([^)]*)\)", table)
            for i in ids.split(",")}
    assert sent == set(windows.HIGH_SIGNAL)


@pytest.mark.skipif(not shutil.which("powershell"), reason="needs Windows PowerShell")
def test_converted_event_is_parsed(tmp_path):
    (tmp_path / "event.xml").write_text(XML, encoding="utf-8")
    line = subprocess.run(
        [shutil.which("powershell"), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
         "-File", str(SCRIPT), "-ConvertXmlFile", str(tmp_path / "event.xml")],
        capture_output=True, text=True, timeout=60, check=True).stdout.strip()
    event = windows.parse(line)
    assert (event.action, event.user, event.src_ip, event.host_id) == ("logon_failure", "alice", "172.22.0.71", "dc01")


_FAKE_LOG = r"""
function New-Rec($id, $time) {
    $r = [pscustomobject]@{ RecordId = [long]$id; TimeCreated = [datetime]::Parse($time).ToUniversalTime() }
    $r | Add-Member -PassThru ScriptMethod ToXml {
        "<Event><System><EventID>4625</EventID><TimeCreated SystemTime='x'/><Channel>Security</Channel>" +
        "<Computer>DC01</Computer></System><EventData><Data Name='Rec'>$($this.RecordId)</Data></EventData></Event>" }
}
function Get-WinEvent { param($LogName, $FilterXPath, $MaxEvents, [switch]$Oldest)
    $log = @(1..3 | ForEach-Object { New-Rec $_ "2026-01-0${_}T00:00:00Z" })
    if ($LogName -ne 'Security') { throw 'no such channel' }
    if ($FilterXPath -match 'EventRecordID=(\d+)') { return $log | Where-Object RecordId -eq $Matches[1] }
    if ($FilterXPath -match 'EventRecordID > (\d+)') { return $log | Where-Object RecordId -gt $Matches[1] }
    $log[-1]
}
function Invoke-RestMethod { param($Method, $Uri, $Headers, $ContentType, $Body, $TimeoutSec)
    [IO.File]::WriteAllBytes($env:SENT, $Body) }
"""


@pytest.mark.skipif(not shutil.which("powershell"), reason="needs Windows PowerShell")
@pytest.mark.parametrize(("bookmark", "expected"), [
    ('{"Security": 900}', ["1", "2", "3"]),                                        # cleared: ids restarted
    ('{"Security": {"Id": 2, "Time": "2025-05-05T00:00:00Z"}}', ["1", "2", "3"]),  # recreated: same id, other record
    ('{"Security": 2}', ["3"]),                                                    # intact
])
def test_bookmark_recovers_when_the_log_is_cleared(tmp_path, bookmark, expected):
    state, sent = tmp_path / "bookmarks.json", tmp_path / "sent.txt"
    state.write_text(bookmark, encoding="ascii")
    (tmp_path / "run.ps1").write_text(
        _FAKE_LOG + f"\n& '{SCRIPT}' -Url http://blue.test -StateFile '{state}' -Once\n", encoding="utf-8")
    subprocess.run([shutil.which("powershell"), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                    "-File", str(tmp_path / "run.ps1")], capture_output=True, text=True, timeout=60, check=True,
                   env={**os.environ, "BLUE_INGEST_TOKEN": "t", "SENT": str(sent)})
    assert re.findall(r'"Rec":"(\d+)"', sent.read_text(encoding="utf-8")) == expected
