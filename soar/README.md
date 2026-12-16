# SOAR — Automated Response Playbooks

This is the **response** half of the lab. Detection (`../detections/`) and alerting (`../alerting/`) tell you *something happened*; this layer decides *what to do about it* — automatically.

[`soc_playbook.py`](soc_playbook.py) is a lightweight **SOAR** (Security Orchestration, Automation and Response) engine. For every new alert the alerter wrote to Splunk, it runs the same workflow a platform like Shuffle or Splunk SOAR runs:

```
 trigger ──▶ enrich ──▶ decide ──▶ respond ──▶ record
 (alert)    (context)   (verdict)  (playbook)  (case + Splunk + notify)
```

1. **Trigger** — reads new alerts from `index=alerts` (`sourcetype=soc:alert`).
2. **Enrich** — pulls the entities (source IP, account, host), classifies the IP as loopback / internal / **external**, counts related activity from that source in the last 24h, and flags privileged/service accounts.
3. **Decide** — sets a verdict (`escalate` / `monitor`) and priority (**P1–P4**) from severity plus the enrichment (an external source or a privileged account raises it to P1).
4. **Respond** — runs the response playbook matched to the MITRE technique: automated actions (push the attacker IP to `blocklist.txt`) plus recommended analyst actions (reset password, disable account, rotate the service account, isolate the host).
5. **Record** — opens a structured **case** in [`cases/`](cases/) (JSON + Markdown), writes a response event back to Splunk (`sourcetype=soc:response`, shown on the dashboard), and notifies the analyst.

## Response playbooks

| Playbook | Triggered by | Automated action | Key recommended actions |
|---|---|---|---|
| `credential_attack` | brute force, spraying, lockout (T1110) | blocklist the source IP | reset password, check for a success, enable MFA |
| `recon` | port scan (T1046) | blocklist the scanning IP | identify the host, close exposed services |
| `account_manipulation` | new admin, privileged group change (T1136/T1098) | open high-priority case | disable the account, review who made the change |
| `kerberoasting` | RC4 service ticket (T1558.003) | flag account for rotation | rotate to a long password / gMSA, reduce privileges |
| `malicious_execution` | encoded PowerShell (T1059.001) | attach decoded script to case | isolate host, capture IOCs |
| `lateral_movement` | explicit-credential logon (T1078/T1021) | open case | reset used credentials, review source host |

## Safe by default

The only action that changes the machine is an **optional host-firewall block**, and it runs **only** with `--apply` (it creates a reversible `New-NetFirewallRule` and can be removed again). Without `--apply` the engine still records the planned block and appends the IP to `blocklist.txt`, so nothing is changed silently. No offensive tools, no production systems.

## Usage

```
python soc_playbook.py                 # respond to alerts from the last 60 minutes
python soc_playbook.py --lookback 24h  # replay over a longer window
python soc_playbook.py --demo          # one case per detection rule (clean sample)
python soc_playbook.py --apply         # also create a real (reversible) firewall block per IP
```

### Scheduled

It runs automatically via Windows Task Scheduler (task **SOC-Lab SOAR**, every 5 minutes, two minutes after the alerter) so detection → response is hands-free, like a real SOC. It runs in safe mode — no `--apply`, so nothing touches the host. Standard library only.

## Example

The [`cases/`](cases/) folder holds one sample case per detection, produced with `--demo`. Each case shows the enrichment, the priority reasoning, the automated action taken and the analyst checklist — for example the port-scan case blocklists `192.168.164.1` and notes 2,269 related events from that source in 24h.

![SOAR response cases in Splunk](../screenshots/23-soar-response-cases.jpg)

## Why not full Shuffle SOAR?

Shuffle runs on Docker, which on Windows needs Hyper-V — and this lab deliberately keeps Hyper-V **off** so VirtualBox can run the two VMs. On an 8 GB laptop already running those VMs there is also no spare memory for Shuffle's container stack. This Python engine demonstrates the same SOAR workflow (orchestration, automation, response, case management) without that conflict. On a machine with spare resources, migrating these playbooks into Shuffle is a natural next step.
