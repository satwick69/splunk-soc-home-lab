# IR-01: Brute-Force Logon Attempts

| Field | Value |
|---|---|
| **Detection** | Brute force — 5+ failed logons for one account |
| **MITRE ATT&CK** | [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/) |
| **Severity** | Medium (High if followed by success — see [IR-02](IR-02-brute-force-success.md)) |
| **Data source** | Windows Security log — Event 4625 (failed logon), 4740 (account locked out) |
| **Affected host** | WIN10-VICTIM |
| **Detection rule** | [`detections/01-brute-force-T1110.spl`](../detections/01-brute-force-T1110.spl) |
| **Status** | Closed — simulated attack in lab |

## 1. Summary
An attacker repeatedly tried to log in to a single account with different passwords. Within a few minutes the account `hacker` received 15 failed logons from one source. This is a classic password-guessing (brute-force) attempt.

## 2. What happened
From the victim host, 15 logon attempts were made for the account `hacker` using wrong passwords (`net use \\127.0.0.1\IPC$ /user:hacker WrongPass<n>`). Each failure produced a Windows **Event 4625**. When the same was done against a real account, Windows locked it after the threshold and raised **Event 4740**.

## 3. Detection logic
Count failed logons (4625) grouped by host, target account and source address, and alert when one account gets **5 or more failures**. The target account is the second value of the multi-valued `Account_Name` field (`mvindex(Account_Name, 1)`), because 4625 records both the subject and the target.

## 4. Log evidence
| Field | Value |
|---|---|
| Event ID | 4625 (×15) |
| Target account | `hacker` |
| Source address | 127.0.0.1 |
| Failure reason | Unknown user name or bad password (0xC000006A / 0xC0000064) |

A follow-on **4740** (account lockout) confirmed the guessing tripped the lockout policy.

## 5. Triage / investigation
1. **Is it one account or many?** Many failures against *one* account = brute force (this case). Few failures against *many* accounts = password spraying ([IR-07](IR-07-password-spray.md)).
2. **Where is the source?** Internal host, VPN range, or external IP? An external IP hitting a privileged account is more serious.
3. **Did any attempt succeed?** Search the same account for a 4624 (success) right after the failures — if found, escalate (see [IR-02](IR-02-brute-force-success.md)).
4. **Is the account privileged?** Admin/service accounts raise the priority.
5. **False positive check:** a user who changed their password, a stale mapped drive, or a service with an old cached password can all cause bursts of 4625. Confirm with the user or service owner.

## 6. Containment & response
- If an external source: block the source IP at the firewall.
- If the account is at risk: reset its password and review its recent sign-ins.
- If locked out (4740): confirm with the owner before unlocking.
- Preserve the 4625/4740 events for the case.

## 7. Prevention / hardening
- Enforce an **account lockout policy** (e.g. lock for 15 min after 5 bad tries).
- Require **strong, unique passwords** and enable **MFA**.
- Restrict which hosts can reach authentication services (segmentation).
- Alert on brute-force patterns (this detection) so Security sees it early.

## References
- MITRE ATT&CK T1110: https://attack.mitre.org/techniques/T1110/
- Microsoft — 4625 (An account failed to log on), 4740 (A user account was locked out).
