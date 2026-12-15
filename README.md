# Splunk SOC Home Lab: Detecting Attacks on a Windows 10 Endpoint

A home Security Operations Centre (SOC) lab built on one Windows laptop. A Windows 10 "victim" virtual machine sends its security logs to Splunk. I attacked it, wrote Splunk detections for each attack, mapped them to MITRE ATT&CK, built a dashboard, and set up automatic alerting.

**Author:** Siddh ([@satwick69](https://github.com/satwick69))

---

## Lab architecture

```
 ┌──────────────────────────── Laptop (Windows 11, 8 GB RAM) ────────────────────────────┐
 │                                                                                        │
 │   Splunk Enterprise (Free licence)        Nmap 7.99 (attacker)      soc_alerter.py      │
 │   Web UI :8001 · receiving :9997          192.168.164.1             every 5 minutes     │
 │        ▲                                        │                   via Task Scheduler  │
 │        │ logs (NAT, 10.0.2.2:9997)              │ port scan                             │
 │        │                                        ▼ (host-only network)                   │
 │   ┌──────────────── VirtualBox VM: WIN10-VICTIM (Windows 10 Pro, 2 GB RAM) ──────────┐ │
 │   │  Sysmon (SwiftOnSecurity config) · PowerShell script block logging (4104)        │ │
 │   │  Windows audit policy: Filtering Platform Connection + Packet Drop (5157/5152)   │ │
 │   │  Splunk Universal Forwarder → index=windows                                       │ │
 │   │  IP 192.168.164.10 (host-only) + NAT                                              │ │
 │   └───────────────────────────────────────────────────────────────────────────────────┘ │
 └────────────────────────────────────────────────────────────────────────────────────────┘
```

| Component | Role |
|---|---|
| Splunk Enterprise 10.4 (Free licence) | SIEM: stores and searches the logs (`index=windows`) |
| Windows 10 Pro VM `WIN10-VICTIM` | The monitored endpoint that gets attacked |
| Sysmon + SwiftOnSecurity config | Detailed process and network logging |
| Splunk Universal Forwarder 10.4 | Ships Security, System, Sysmon and PowerShell logs to Splunk |
| Nmap 7.99 on the laptop | Attacker for the port scan |
| `soc_alerter.py` | Scheduled alerting (Splunk Free has no alerts) |

Logs collected from the VM: `WinEventLog:Security`, `WinEventLog:System`, `WinEventLog:Microsoft-Windows-Sysmon/Operational`, `WinEventLog:Microsoft-Windows-PowerShell/Operational`.

---

## Detections and MITRE ATT&CK mapping

| # | Detection | MITRE ATT&CK | Windows events | How it detects | Search |
|---|---|---|---|---|---|
| 1 | Brute force | [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force | 4625 | 5+ failed logons for one account from one source | [01](detections/01-brute-force-T1110.spl) |
| 2 | Brute force followed by success | [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force | 4625 → 4624 | 5+ failures and a success for the same account within 5 minutes | [02](detections/02-brute-force-success-T1110.spl) |
| 2b | Account lockout | [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force | 4740 | Windows locked an account after repeated wrong passwords | [02b](detections/02b-account-lockout-T1110.spl) |
| 3 | New user made administrator | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Create Account: Local, [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation | 4720 + 4732 | Same account created and added to Administrators (ignores accounts created by Windows setup) | [03](detections/03-new-admin-user-T1136-T1098.spl) |
| 4 | Encoded PowerShell | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) PowerShell, [T1027](https://attack.mitre.org/techniques/T1027/) Obfuscated Files or Information | Sysmon 1, 4104 | `-EncodedCommand` on the command line; 4104 shows the decoded script | [04](detections/04-encoded-powershell-T1059-T1027.spl) |
| 5 | Port scan | [T1046](https://attack.mitre.org/techniques/T1046/) Network Service Discovery | 5152, 5157 | One source touching 50+ different ports within 5 minutes | [05](detections/05-port-scan-T1046.spl) |

---

## Attack simulations and results

| # | Attack (run in the VM unless noted) | Result in Splunk |
|---|---|---|
| 1 | `1..15 \| % { net use \\127.0.0.1\IPC$ /user:hacker WrongPass$_ }` | `hacker` from 127.0.0.1: 15 failed logons |
| 2 | 6 wrong passwords then the correct one for a lab account `testuser` | `testuser`: 5 failures + 1 success in the same 5-minute window |
| 2b | Repeated wrong passwords for `labuser` (lockout policy triggered) | Event 4740: `labuser` locked out |
| 3 | `net user testuser <pw> /add` then `net localgroup Administrators testuser /add` | `testuser` created and added to Administrators by `labuser` |
| 4 | `powershell -EncodedCommand <Base64>` (harmless: prints a message, `whoami`, `hostname`) | Encoded command line (Sysmon 1) and decoded script (4104) |
| 5 | From the laptop: `nmap -Pn -sS -T4 --top-ports 1000 192.168.164.10` | 192.168.164.1 hit 1,000 unique ports, 2,000+ dropped packets |

Evidence: [screenshots/](screenshots/), [recordings/](recordings/), [evidence/05-nmap-port-scan.txt](evidence/05-nmap-port-scan.txt).

---

## Dashboard

[`dashboards/soc_detections.xml`](dashboards/soc_detections.xml) is a Splunk Simple XML dashboard with:
- a table of alerts fired (severity colour-coded),
- one counter per detection, labelled with its MITRE technique,
- a results table per detection,
- a chart of events from the victim over time.

![Dashboard](screenshots/15-soc-dashboard.jpg)

---

## Alerting without a paid licence

Splunk Free cannot run scheduled alerts, so [`alerting/soc_alerter.py`](alerting/soc_alerter.py) does the same job:

1. Windows Task Scheduler runs it every 5 minutes.
2. It runs each detection search through the Splunk REST API (port 8089).
3. Each **new** match is written to `index=alerts` (sourcetype `soc:alert`) with its severity and MITRE ID, and a Windows notification is shown. Matches already alerted are remembered so the same attack is not alerted twice.

Live test: a fresh brute force against a new user `intruder` was alerted automatically within 5 minutes.

![Alert pop-up](screenshots/16-alert-popup.png)

---

## Setup summary

1. Install Splunk Enterprise, create `index=windows`, enable receiving on port 9997.
2. Create the Windows 10 VM in VirtualBox (2 GB RAM, 2 CPUs, 40 GB disk, BIOS firmware).
3. In the VM, run [`tools/setup-victim.ps1`](tools/setup-victim.ps1) as Administrator. It installs Sysmon with the SwiftOnSecurity config, turns on PowerShell script block logging, installs the Universal Forwarder pointing at `10.0.2.2:9997`, and adds the forwarder's service account to **Event Log Readers** (needed to read the Sysmon log).
4. In the VM, enable firewall auditing for the port scan detection:
   ```
   auditpol /set /subcategory:"Filtering Platform Connection" /failure:enable
   auditpol /set /subcategory:"Filtering Platform Packet Drop" /failure:enable
   ```
5. Add a host-only network adapter to the VM so the laptop can reach it.
6. Load the dashboard XML into Splunk and schedule `soc_alerter.py`.

---

## Problems I hit and how I fixed them

| Problem | Cause | Fix |
|---|---|---|
| VM stuck on a black screen, then very slow install | WSL2 had Hyper-V on, so VirtualBox ran in slow "NEM" mode and EFI boot hung | Switched the VM to BIOS firmware, turned off Hyper-V and Memory Integrity for the lab |
| No Sysmon logs in Splunk (`errorCode=5`) | The forwarder runs as `NT SERVICE\SplunkForwarder`, which could not read the Sysmon log | Added that account to **Event Log Readers** |
| "Brute force + success" fired on normal logons | Search counted successes from any time | Required failures and success in the same 5-minute window |
| Extra `-` row in 4625 results | 4625 has two `Account_Name` values (subject and target) | Used `mvindex(Account_Name, 1)` |
| Port scan barely visible (7 events) | 5157 only logs ports with a listening program | Also enabled **Filtering Platform Packet Drop** (5152) |
| No Splunk alerts | Free licence, Developer licence not available | Built scheduled alerting with the REST API |
| Account locked during testing | Windows lockout policy after repeated failures | Turned this into a bonus detection (4740) |

---

## Skills shown

SIEM (Splunk SPL, dashboards, REST API) · Windows event logging (4624, 4625, 4720, 4732, 4740, 4104, 5152, 5157) · Sysmon · MITRE ATT&CK mapping · attack simulation · detection tuning and false positives · Python automation · VirtualBox networking.

## Next steps

- Active Directory lab: Kerberoasting detection (4769)
- Shuffle SOAR: automatic blocking with VirusTotal enrichment
- Written incident reports for each detection

## Credits and licences

- Sysmon configuration: [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) (MIT licence)
- Sysmon: Microsoft Sysinternals. Splunk and Nmap are products of their respective owners and are not included in this repository.
