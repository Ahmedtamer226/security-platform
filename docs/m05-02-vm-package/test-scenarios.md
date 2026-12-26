# M05-02 — Test scenarios → expected events

Each row is one deliberate action on the VM, the event it must produce, the channel/ID the
forwarder reads, the normalized event Blue must emit, and the MITRE technique (where the
`HIGH_SIGNAL` table assigns one). Source of truth for the mapping:
`blue/src/blue_team/collectors/windows.py` (`HIGH_SIGNAL`).

| # | Action on the VM | Channel | Event ID | Normalized `event`/category | MITRE |
|---|------------------|---------|----------|------------------------------|-------|
| 1 | Interactive logon (sign in) | Security | **4624** | `logon_success` / authentication | — |
| 2 | One deliberate bad-password logon | Security | **4625** | `logon_failure` / authentication | **T1110** |
| 3 | Domain auth → TGT request (`klist purge`, then a domain action) | Security | **4768** | authentication (Kerberos AS) | — |
| 4 | Domain service-ticket request | Security | **4769** | authentication (Kerberos TGS) | — |
| 5 | Run any process from a prompt | Security | **4688** | `process_created` / process (with command line) | — |
| 6 | Create a scheduled task (`schtasks /create ...`) | Security | **4698** | persistence (scheduled task) | — |
| 7 | Create a local user (`net user test /add`) | Security | **4720** | user-account management | — |
| 8 | Add that user to a group (`net localgroup Administrators test /add`) | Security | **4732** | security-group management | — |
| 9 | Run a process (Sysmon view) | Sysmon/Operational | **1** | `process_created` / process | — |
| 10 | Open a TCP connection (`curl`, `Test-NetConnection`) | Sysmon/Operational | **3** | `network_connection` / network | — |
| 11 | Write a `Run` registry value (`reg add HKCU\...\Run`) | Sysmon/Operational | **13** | `registry_value_set` / persistence | — |
| 12 | Register a WMI `__EventFilter` | Sysmon/Operational | **19** | `wmi_filter` / persistence | **T1546.003** |
| 13 | Register a `CommandLineEventConsumer` | Sysmon/Operational | **20** | `wmi_consumer` / persistence | **T1546.003** |
| 14 | Register a `__FilterToConsumerBinding` | Sysmon/Operational | **21** | `wmi_binding` / persistence | **T1546.003** |

## Concrete commands (run on the VM after setup)

```powershell
# 1,5,9: logon is interactive; process create:
cmd /c "whoami"                                   # 4688 + Sysmon 1
# 2: bad password (expect it to fail)
runas /user:$env:USERNAME\nosuchuser cmd          # type a wrong password -> 4625
# 6: scheduled task
schtasks /create /tn m0502test /tr cmd.exe /sc once /st 23:59 /f    # 4698
# 7,8: local user + group
net user m0502 P@ssw0rd!23 /add                   # 4720
net localgroup Administrators m0502 /add          # 4732
# 10: network connection
Test-NetConnection 127.0.0.1 -Port 445            # Sysmon 3
# 11: Run key
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v m0502 /d calc.exe /f   # Sysmon 13
# 12-14: WMI persistence triple (T1546.003)
$f = Set-WmiInstance -Namespace root\subscription -Class __EventFilter -Arguments @{
  Name='m0502f'; EventNamespace='root\cimv2'; QueryLanguage='WQL';
  Query="SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_LocalTime'" }   # 19
$c = Set-WmiInstance -Namespace root\subscription -Class CommandLineEventConsumer -Arguments @{
  Name='m0502c'; CommandLineTemplate='calc.exe' }                                                            # 20
Set-WmiInstance -Namespace root\subscription -Class __FilterToConsumerBinding -Arguments @{
  Filter=$f; Consumer=$c }                                                                                    # 21
```

### Cleanup (restore the disposable VM)
```powershell
schtasks /delete /tn m0502test /f
net user m0502 /delete
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v m0502 /f
Get-WmiObject __EventFilter -Namespace root\subscription -Filter "Name='m0502f'" | Remove-WmiObject
Get-WmiObject CommandLineEventConsumer -Namespace root\subscription -Filter "Name='m0502c'" | Remove-WmiObject
Get-WmiObject __FilterToConsumerBinding -Namespace root\subscription | Where-Object { $_.Filter -match 'm0502f' } | Remove-WmiObject
```

## Pass criterion per row
For each scenario, the event appears in Blue's `/api/v1/blue/events` ingest log with the
right `event_id`, and the normalized record's fields (timestamp, user, process, registry/WMI
path) match what the Security/Sysmon log actually recorded — not a synthesized value.
