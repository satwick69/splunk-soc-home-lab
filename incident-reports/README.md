# Incident Reports

A one-page analyst write-up for every detection in this lab. Each follows the same structure a SOC analyst uses on a real alert: **what happened → MITRE mapping → log evidence → triage/investigation → containment → prevention**.

| # | Report | Attack | MITRE | Host |
|---|---|---|---|---|
| 01 | [Brute-force logon attempts](IR-01-brute-force.md) | Many passwords vs one account | T1110 | WIN10-VICTIM |
| 02 | [Brute force then success](IR-02-brute-force-success.md) | Guess that worked | T1110 | WIN10-VICTIM |
| 03 | [New user made admin](IR-03-new-admin-user.md) | Persistence + privesc | T1136.001, T1098 | WIN10-VICTIM |
| 04 | [Encoded PowerShell](IR-04-encoded-powershell.md) | Obfuscated execution | T1059.001, T1027 | WIN10-VICTIM |
| 05 | [Port scan](IR-05-port-scan.md) | Service discovery | T1046 | WIN10-VICTIM |
| 06 | [Kerberoasting](IR-06-kerberoasting.md) | Crackable service ticket | T1558.003 | DC01 |
| 07 | [Password spraying](IR-07-password-spray.md) | Few passwords vs many accounts | T1110.003 | DC01 |
| 08 | [Privileged group change](IR-08-privileged-group-change.md) | Domain privilege escalation | T1098, T1078.002 | DC01 |
| 09 | [Explicit-credential logon](IR-09-explicit-cred-logon.md) | Lateral movement | T1078, T1021 | DC01 |

Each report maps to a detection search in [`../detections/`](../detections/) and the evidence in [`../screenshots/`](../screenshots/).
