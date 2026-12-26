# Threat Hunt: RDP Password Spray to Attempted Data Exfiltration (RDP-Flare)

**Analyst:** Ayaan Sheikh
**Platform:** Microsoft Defender for Endpoint (Advanced Hunting), KQL
**Full report:** [Threat_Hunt_Report_RDP-Flare.pdf](Threat_Hunt_Report_RDP-Flare.pdf)

## Summary

An attacker password-sprayed an internet-facing Windows server over RDP, logged in with a real user account, and ran a PowerShell payload disguised as an update tool. Within about an hour they set up persistence, mapped the host and network, zipped data for theft, and tried twice to upload it to their server. **Both upload attempts failed.** Four days later the same account returned and deleted its persistence service to cover its tracks.

I reconstructed the full attack from initial access to cleanup across **8 stages**, mapped **13 MITRE ATT&CK techniques**, and wrote containment and detection recommendations.

| Item | Finding |
|---|---|
| Host | `slflarewinsysmo` (Azure Windows VM) |
| Initial access | RDP password spray from `159.26.106.84` (10 failed logons, then 5 successful) |
| Compromised account | `slflare` |
| Payload | `C:\Users\Public\msupdate.exe` (renamed PowerShell) |
| Persistence | Windows service `MSUpdateService` |
| C2 and exfil server | `185.92.220.87` (port 80 for C2, port 8081 for upload) |
| Data staged | `backup_sync.zip` |
| Outcome | Exfiltration failed; persistence removed by the attacker 4 days later |

## Attack timeline

| Time (UTC) | Stage | What happened |
|---|---|---|
| Day 1, 18:40 | Initial access | Password spray succeeds; attacker logs in as `slflare` over RDP |
| 18:44 | Testing | `calc.exe` launched from `cmd.exe` (test run) |
| 19:06 | Discovery | First recon command: `net user` |
| 19:38 | Execution and C2 | `msupdate.exe` runs `update_check.ps1` and calls `185.92.220.87:80` |
| 19:39 | Persistence | `sc create` registers `MSUpdateService` |
| 19:40 | Discovery | Scripted burst of host, privilege, and network recon commands |
| 19:41 | Collection | `backup_sync.zip` created in the user's Temp folder |
| 19:43 | Exfiltration | `curl` upload fails, then PowerShell fallback to `:8081/api/upload` fails |
| Day 5, 23:54 | Defense evasion | `sc delete MSUpdateService` removes the persistence service |

## Evidence by stage

### 1. Initial access: RDP password spray
`159.26.106.84` was the only external IP with both failures and successes: 10 failed logons, then 5 successful ones.

![Logon failures and successes by remote IP](images/01-initial-access-spray-by-ip.png)

![Successful network logon as slflare from the attacker IP](images/02-initial-access-successful-logon.png)

### 2. Execution: disguised payload
`msupdate.exe` ran from `C:\Users\Public` with PowerShell arguments (`-ExecutionPolicy Bypass -File update_check.ps1`), showing it was renamed PowerShell.

![msupdate.exe in the process events](images/03-execution-msupdate-process.png)

![Full command line of msupdate.exe](images/04-execution-command-line.png)

### 3. Persistence: fake Windows service
`sc.exe create "MSUpdateService"` registered a service that runs PowerShell at boot.

![sc.exe creating MSUpdateService](images/05-persistence-service-created.png)

### 4. Discovery: learning the environment
The first quiet command was `net user`, followed by a scripted burst of host, privilege, and network recon.

![net user as the first recon command](images/06-discovery-net-user.png)

![Privilege recon: whoami /all and net localgroup administrators](images/07-discovery-privilege-recon.png)

![Network recon: netstat, tasklist, wmic, query user](images/08-discovery-network-recon.png)

### 5. Collection: staging the data
PowerShell created `backup_sync.zip` in the user's Temp folder.

![backup_sync.zip created by PowerShell](images/09-collection-backup-zip.png)

### 6. Exfiltration: two failed uploads
The attacker tried `curl -X POST`, then switched to PowerShell `Invoke-WebRequest` to `185.92.220.87:8081/api/upload`. Both failed.

![curl upload attempt](images/10-exfil-curl-attempt.png)

![PowerShell Invoke-WebRequest upload attempt](images/11-exfil-powershell-attempt.png)

### 7. Defense evasion: cleanup four days later
The same account returned and ran `sc delete MSUpdateService`.

![sc delete MSUpdateService on day 5](images/12-defense-evasion-service-deleted.png)

## Key queries

**Find the attacker IP (failures followed by successes):**
```kql
DeviceLogonEvents
| where DeviceName contains "slflarewinsysmo"
| where Timestamp between (datetime(2025-09-16) .. datetime(2025-09-17))
| where isnotempty(RemoteIP)
| summarize Failures = countif(ActionType == "LogonFailed"),
            Successes = countif(ActionType == "LogonSuccess"),
            Accounts = make_set(AccountName) by RemoteIP
| order by Failures desc
```

**Find the disguised payload:**
```kql
DeviceProcessEvents
| where DeviceName contains "slflarewinsysmo"
| where AccountName =~ "slflare"
| where FileName contains "update"
| project Timestamp, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
```

**Find the staged archive:**
```kql
DeviceFileEvents
| where DeviceName contains "slflarewinsysmo"
| where FileName endswith ".zip"
| project Timestamp, ActionType, FileName, FolderPath, InitiatingProcessFileName
```

**Find the cleanup:**
```kql
DeviceProcessEvents
| where DeviceName contains "slflarewinsysmo"
| where Timestamp between (datetime(2025-09-17) .. datetime(2025-09-25))
| where ProcessCommandLine contains "MSUpdateService"
| project Timestamp, AccountName, FileName, ProcessCommandLine
```

## MITRE ATT&CK mapping

| Tactic | Technique | Evidence |
|---|---|---|
| Initial Access | T1110 Brute Force | Password spray from `159.26.106.84` |
| Initial Access | T1078 Valid Accounts | Login as the real account `slflare` |
| Execution | T1059 Command and Scripting Interpreter | `cmd.exe` used to launch commands |
| Execution | T1059.001 PowerShell | Renamed PowerShell running `update_check.ps1` |
| Persistence | T1543.003 Windows Service | `MSUpdateService` created with `sc.exe` |
| Discovery | T1087 Account Discovery | `net user` |
| Discovery | T1082 System Information Discovery | `systeminfo`, `tasklist` |
| Discovery | T1069 Permission Groups Discovery | `net localgroup administrators` |
| Discovery | T1049 System Network Connections Discovery | `ipconfig`, `netstat`, `query user` |
| Collection | T1560 Archive Collected Data | `backup_sync.zip` |
| Command and Control | T1071 Application Layer Protocol | HTTP callback to `185.92.220.87:80` |
| Exfiltration | T1041 Exfiltration Over C2 Channel | Upload attempts to `185.92.220.87:8081` |
| Defense Evasion | T1070 Indicator Removal | `sc delete MSUpdateService` |

## Indicators of compromise

| Type | Indicator |
|---|---|
| IP | `159.26.106.84` |
| IP:port | `185.92.220.87:80`, `185.92.220.87:8081` |
| Account | `slflare` |
| File | `C:\Users\Public\msupdate.exe` |
| File | `C:\Users\Public\update_check.ps1` |
| File | `C:\Users\SLFlare\AppData\Local\Temp\backup_sync.zip` |
| Service | `MSUpdateService` |

## Recommendations

1. **Contain:** block both attacker IPs at the firewall and NSG, and search other devices for connections to them.
2. **Reset the account:** reset the `slflare` password and review its group memberships.
3. **Close RDP exposure:** remove public RDP with NSG rules, require Network Level Authentication, and use a VPN or Azure Bastion.
4. **Stop password spraying:** set an account lockout threshold and enforce strong passwords or MFA.
5. **Clean up:** delete the payload, script, and archive, and confirm the service is gone.
6. **Detect next time:** add a Defender custom detection for PowerShell running from `C:\Users\Public`, renamed binaries using `-ExecutionPolicy Bypass`, and new services created by non-admin users.

## What I learned

- Most rows in a busy log are normal Windows noise. Filtering out the SYSTEM account and `C:\Windows` paths made the attacker stand out.
- The portal displayed Central time while queries ran in UTC, a 5-hour gap that matters when building a timeline.
- Attackers disguise everything as routine (`msupdate.exe`, `MSUpdateService`, `backup_sync.zip`). The folder path and command-line arguments give them away.
- Tracing parent and child processes shows what a person actually typed versus what Windows ran behind the scenes.

## Skills demonstrated

Threat hunting, KQL, Microsoft Defender for Endpoint, incident timeline reconstruction, MITRE ATT&CK mapping, IOC extraction, incident reporting, containment and detection recommendations
