# IR-09: Explicit-Credential Logon (Possible Lateral Movement)

| Field | Value |
|---|---|
| **Detection** | One account running something as a different account's credentials |
| **MITRE ATT&CK** | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/), [T1021 Remote Services](https://attack.mitre.org/techniques/T1021/) |
| **Severity** | Medium (High if the used account is privileged) |
| **Data source** | Windows Security log (DC) — Event 4648 (logon with explicit credentials) |
| **Affected host** | DC01 (domain controller, lab.local) |
| **Detection rule** | [`detections/09-explicit-cred-logon-T1078.spl`](../detections/09-explicit-cred-logon-T1078.spl) |
| **Status** | Closed — simulated attack in lab |

## 1. Summary
One account deliberately used **another account's credentials** to run something (the `runas` pattern). Attackers who have stolen a credential do this to move between accounts and hosts. Here, `labauto` ran a process using `jdoe`'s credentials.

## 2. What happened
Explicit credentials were supplied for `jdoe` from a session running as `labauto` (`net use ... /user:lab\jdoe`). The DC logged **Event 4648**, which records both the account doing it (subject) and the account whose credentials were used.

## 3. Detection logic
On the DC, alert on **4648** where the **subject account differs from the account whose credentials were used**, excluding machine accounts (ending in `$`), which generate 4648 constantly through normal services. The remaining events are genuine credential-reuse — the pattern worth reviewing.

## 4. Log evidence
| Field | Value |
|---|---|
| Event ID | 4648 |
| Run by (subject) | `labauto` |
| Credentials used | `jdoe` |
| Source | 127.0.0.1 |
| Target server | DC01.lab.local |

## 5. Triage / investigation
1. **Is the pairing expected?** Admins legitimately use `runas`. One account using *many different* accounts' credentials, or using a *privileged* account's credentials, is suspicious.
2. **Where from and to?** The source address and target server show whether this is lateral movement between hosts.
3. **What ran?** Check the process information in the 4648 and follow the child process activity.
4. **False positive check:** scheduled tasks, `runas`, and some admin tooling raise 4648 routinely. Baseline normal subject→target pairs and alert on the unusual ones.

## 6. Containment & response
- If the credential use is unauthorised: treat the **used account as potentially compromised** — reset its password and review its activity.
- Investigate the subject account and the host it ran from.
- Look for follow-on lateral movement (remote logons 4624 type 3/10, remote service creation).

## 7. Prevention / hardening
- Limit interactive and network logon rights; separate admin accounts from daily-use accounts (tiering).
- **MFA** and credential protection (Credential Guard) to reduce credential theft.
- Alert on unusual explicit-credential use (this detection).

## References
- MITRE ATT&CK T1078, T1021.
- Microsoft — 4648 (A logon was attempted using explicit credentials).
