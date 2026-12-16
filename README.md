# Splunk SOC Home Lab — Detection & Response Case Study

A home Security Operations Centre (SOC) lab built on a single laptop, used to run the **full detection-and-response workflow end to end**: stand up a monitored Windows environment, simulate real attacks against it, engineer Splunk detections that catch them, map each to MITRE ATT&CK, alert on them, and write an analyst incident report for every one.

The lab covers **two environments** — a Windows 10 endpoint and an Active Directory domain controller — and **9 detections** spanning endpoint and identity attacks.

**Author:** Siddh ([@satwick69](https://github.com/satwick69))

### What this demonstrates
- **Detection engineering** — turning attacker behaviour into tuned Splunk searches (including fixing real false positives).
- **Log analysis** — Windows Security, Sysmon, PowerShell and Kerberos events, and the exact fields that matter.
- **MITRE ATT&CK** — every detection mapped to a technique.
- **Incident response** — a [one-page write-up per detection](incident-reports/): triage, containment and prevention, the way an analyst works a real alert.
- **Automation & engineering** — Python alerting on the REST API, a dashboard, and the infrastructure/networking to make it all run.

### Contents
- [Lab architecture](#lab-architecture)
- [Detections and MITRE ATT&CK mapping](#detections-and-mitre-attck-mapping)
- [Attack simulations and results](#attack-simulations-and-results)
- [Incident reports](#incident-reports)
- [Dashboard](#dashboard)
- [Alerting without a paid licence](#alerting-without-a-paid-licence)
- [SOAR — automated response](#soar--automated-response)
- [Setup summary](#setup-summary)
- [Problems I hit and how I fixed them](#problems-i-hit-and-how-i-fixed-them)
- [Skills shown](#skills-shown)

---

## Lab architecture

```
 ┌──────────────────────────── Laptop (Windows 11, 8 GB RAM) ────────────────────────────┐
 │                                                                                        │
 │   Splunk Enterprise (Free licence)        Nmap 7.99 (attacker)      soc_alerter.py      │
 │   Web UI :8001 · receiving :9997          192.168.164.1             every 5 minutes     │
 │        ▲                                        │                   via Task Scheduler  │
 │        │ logs → index=windows                   │ port scan                             │
 │        │                                        ▼ (host-only network 192.168.164.0/24)  │
 │   ┌──────── VM: WIN10-VICTIM ────────┐   ┌──────── VM: DC01 (lab.local) ────────┐       │
 │   │ Windows 10 Pro · 2 GB RAM        │   │ Windows Server 2022 · domain controller│      │
 │   │ Sysmon (SwiftOnSecurity)         │   │ Sysmon · Kerberos ticket auditing      │      │
 │   │ PowerShell 4104 logging          │   │ weak svc_sql (SPN + RC4) · jdoe         │      │
 │   │ WFP auditing (5152/5157)         │   │ Universal Forwarder                    │      │
 │   │ Universal Forwarder              │   │ 192.168.164.5                          │      │
 │   │ 192.168.164.10                   │   └────────────────────────────────────────┘      │
 │   └──────────────────────────────────┘                                                  │
 └────────────────────────────────────────────────────────────────────────────────────────┘
```

| Component | Role |
|---|---|
| Splunk Enterprise 10.4 (Free licence) | SIEM: stores and searches the logs (`index=windows`, alerts in `index=alerts`) |
| Windows 10 Pro VM `WIN10-VICTIM` | Monitored endpoint that gets attacked |
| Windows Server 2022 VM `DC01` | Active Directory domain controller for `lab.local` (identity attacks) |
| Sysmon + SwiftOnSecurity config | Detailed process and network logging on both VMs |
| Splunk Universal Forwarder 10.4 | Ships Security, System, Sysmon and PowerShell logs to Splunk |
| Nmap 7.99 on the laptop | Attacker for the port scan |
| `soc_alerter.py` | Scheduled alerting (Splunk Free has no built-in alerts) |

Logs collected from the VM: `WinEventLog:Security`, `WinEventLog:System`, `WinEventLog:Microsoft-Windows-Sysmon/Operational`, `WinEventLog:Microsoft-Windows-PowerShell/Operational`.

---

## Detections and MITRE ATT&CK mapping

Every detection has a matching Splunk search (`detections/`) and a one-page [incident report](incident-reports/) with triage and response steps.

| # | Detection | MITRE ATT&CK | Events | Host | Search · Report |
|---|---|---|---|---|---|
| 1 | Brute force | [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force | 4625 | Endpoint | [search](detections/01-brute-force-T1110.spl) · [IR-01](incident-reports/IR-01-brute-force.md) |
| 2 | Brute force followed by success | [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force | 4625 → 4624 | Endpoint | [search](detections/02-brute-force-success-T1110.spl) · [IR-02](incident-reports/IR-02-brute-force-success.md) |
| 2b | Account lockout | [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force | 4740 | Endpoint | [search](detections/02b-account-lockout-T1110.spl) · (in IR-01) |
| 3 | New user made administrator | [T1136.001](https://attack.mitre.org/techniques/T1136/001/), [T1098](https://attack.mitre.org/techniques/T1098/) | 4720 + 4732 | Endpoint | [search](detections/03-new-admin-user-T1136-T1098.spl) · [IR-03](incident-reports/IR-03-new-admin-user.md) |
| 4 | Encoded PowerShell | [T1059.001](https://attack.mitre.org/techniques/T1059/001/), [T1027](https://attack.mitre.org/techniques/T1027/) | Sysmon 1, 4104 | Endpoint | [search](detections/04-encoded-powershell-T1059-T1027.spl) · [IR-04](incident-reports/IR-04-encoded-powershell.md) |
| 5 | Port scan | [T1046](https://attack.mitre.org/techniques/T1046/) Network Service Discovery | 5152, 5157 | Endpoint | [search](detections/05-port-scan-T1046.spl) · [IR-05](incident-reports/IR-05-port-scan.md) |
| 6 | Kerberoasting | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) Kerberoasting | 4769 | DC | [search](detections/06-kerberoasting-T1558-003.spl) · [IR-06](incident-reports/IR-06-kerberoasting.md) |
| 7 | Password spraying | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Password Spraying | 4625 | DC | [search](detections/07-password-spray-T1110-003.spl) · [IR-07](incident-reports/IR-07-password-spray.md) |
| 8 | Added to a privileged domain group | [T1098](https://attack.mitre.org/techniques/T1098/), [T1078.002](https://attack.mitre.org/techniques/T1078/002/) | 4728, 4756 | DC | [search](detections/08-privileged-group-change-T1098.spl) · [IR-08](incident-reports/IR-08-privileged-group-change.md) |
| 9 | Explicit-credential logon (lateral movement) | [T1078](https://attack.mitre.org/techniques/T1078/), [T1021](https://attack.mitre.org/techniques/T1021/) | 4648 | DC | [search](detections/09-explicit-cred-logon-T1078.spl) · [IR-09](incident-reports/IR-09-explicit-cred-logon.md) |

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
| 6 | On DC01: a domain account requests a service ticket for the `svc_sql` SPN (`New-Object System.IdentityModel.Tokens.KerberosRequestorSecurityToken`) | Event 4769 for `svc_sql` with RC4 (0x17) encryption |
| 7 | On DC01: two common passwords tried against 8 accounts (`net use ... /user:lab\<account>`) | One source (127.0.0.1) failing against 8 distinct accounts |
| 8 | On DC01: an account is added to the Domain Admins group (`Add-ADGroupMember 'Domain Admins' ...`) | Event 4728 showing the account, the group and who added it |
| 9 | On DC01: a process is run as another account's credentials (`net use ... /user:lab\jdoe`) | Event 4648 showing one account using another's credentials |

Evidence: [screenshots/](screenshots/), [recordings/](recordings/), [evidence/05-nmap-port-scan.txt](evidence/05-nmap-port-scan.txt).

---

## Incident reports

The analyst half of the project. For each detection there is a one-page report — **what happened, MITRE mapping, log evidence, triage steps, containment, and prevention** — the way a SOC analyst works a real alert. See [`incident-reports/`](incident-reports/) for all nine.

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

## SOAR — automated response

Detection tells you something happened; [`soar/soc_playbook.py`](soar/soc_playbook.py) decides what to do about it. It is a lightweight **SOAR** (Security Orchestration, Automation and Response) engine that runs the same workflow as a platform like Shuffle or Splunk SOAR:

**trigger** (an alert fired) → **enrich** (source IP class, related-activity count, privileged-account check) → **decide** (verdict + P1–P4 priority) → **respond** (run the matching playbook: blocklist the attacker IP, recommend a password reset / account disable / host isolation) → **record** (open a structured [case file](soar/cases/), write a `soc:response` event back to Splunk, notify the analyst).

Running it over the lab's alerts opens one case per detection, prioritised and with the automated action taken (the port scan case blocklists the scanning IP):

![SOAR response cases](screenshots/23-soar-response-cases.jpg)

It runs **automatically every 5 minutes** (Windows Task Scheduler, two minutes after the alerter), so detection → response is hands-free like a real SOC. It is **safe by default** — the only action that changes the host is an optional, reversible firewall block behind `--apply`. Full Shuffle SOAR needs Docker/Hyper-V, which would conflict with the VirtualBox VMs on this laptop, so these playbooks demonstrate the same skill without that conflict. See [`soar/README.md`](soar/README.md) for the playbook details.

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

### Active Directory (phase 2)

7. Create a Windows Server 2022 VM `DC01` (2 GB RAM, 40 GB disk, BIOS firmware).
8. Run [`tools/setup-dc.ps1`](tools/setup-dc.ps1) three times as Administrator (it reboots between steps). It promotes the server to a domain controller for **lab.local**, creates an employee account `jdoe` and a deliberately weak service account `svc_sql` (an SPN plus RC4-only encryption, the classic Kerberoasting target), turns on Kerberos ticket auditing, and installs Sysmon and the Universal Forwarder.
9. Simulate Kerberoasting: a domain account requests a service ticket for the `svc_sql` SPN, which fires Event 4769 with RC4 encryption.

**Why this is exploitable:** any domain user can request a service ticket for any account that has an SPN. Part of that ticket is encrypted with the service account's password. An attacker requests the ticket, takes it offline and cracks the password. Service tickets using **RC4 (0x17)** instead of **AES (0x12)** are the warning sign, so the detection alerts on 4769 events with RC4 encryption (excluding machine accounts and `krbtgt`).

![Kerberoasting detection](screenshots/18-dc01-kerberoasting-dashboard.jpg)

10. Simulate password spraying on the domain: a couple of common passwords are tried against many accounts at once. Unlike brute force (detection 1, which hammers one account and trips the lockout), spraying stays shallow per account to stay under the lockout threshold, so the detection looks for **one source failing against many different accounts** instead of many failures for one account.

![Password spraying detection](screenshots/20-password-spray-4625.jpg)

11. Detect privilege escalation in the domain: watch for any account added to a highly privileged group (**Domain Admins**, **Enterprise Admins**, **Schema Admins**, **Administrators**). Windows logs this on the domain controller as **Event 4728** (global group) or **4756** (universal group). Membership of these groups should change very rarely, so every addition is worth reviewing. The detection shows the account added, the group and who added it.

![Privileged group change](screenshots/21-privileged-group-change-4728.jpg)

12. Detect lateral movement: watch for **Event 4648** (a logon using explicit credentials) where one account runs something as a *different* account — the `runas` pattern attackers use with stolen credentials. Machine-account noise is filtered out so only real credential reuse remains.

![Explicit-credential logon](screenshots/22-explicit-cred-logon-4648.jpg)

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
| DC01's logs never reached Splunk | VirtualBox 7 disables NAT localhost reachability by default on new VMs, so DC01 couldn't reach the host at 10.0.2.2 | Enabled `--nat-localhostreachable1 on` for DC01 |
| Splunk stopped running searches | C: drive dropped below Splunk's 5 GB free-space minimum | Lowered `minFreeSpace` and freed disk |

---

## Skills shown

- **SIEM / detection engineering** — Splunk SPL, dashboards (Simple XML), REST API, false-positive tuning
- **Windows & AD log analysis** — Security, Sysmon, PowerShell and Kerberos events (4624, 4625, 4648, 4720, 4728, 4732, 4740, 4756, 4769, 4104, 5152, 5157)
- **Active Directory & Kerberos** — domain controller, SPNs, ticket encryption types
- **MITRE ATT&CK** — mapping behaviour to techniques across endpoint and identity
- **Incident response** — triage, containment and prevention write-ups per detection
- **SOAR / automated response** — a playbook engine that enriches, prioritises and responds to alerts and opens case files
- **Automation & infrastructure** — Python alerting and SOAR on the REST API, Task Scheduler, VirtualBox networking

## Next steps

- Migrate the SOAR playbooks into Shuffle (needs Docker/Hyper-V — out of scope on this laptop; see [`soar/README.md`](soar/README.md))
- More Active Directory attacks: AS-REP roasting, DCSync (require offensive tooling; intentionally left as future work)

## Credits and licences

- Sysmon configuration: [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) (MIT licence)
- Sysmon: Microsoft Sysinternals. Splunk and Nmap are products of their respective owners and are not included in this repository.
