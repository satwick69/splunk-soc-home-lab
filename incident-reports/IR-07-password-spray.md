# IR-07: Password Spraying

| Field | Value |
|---|---|
| **Detection** | One source failing against many different accounts in a short window |
| **MITRE ATT&CK** | [T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/) |
| **Severity** | **High** |
| **Data source** | Windows Security log — Event 4625 (failed logon) |
| **Affected host** | DC01 (domain controller, lab.local) |
| **Detection rule** | [`detections/07-password-spray-T1110-003.spl`](../detections/07-password-spray-T1110-003.spl) |
| **Status** | Closed — simulated attack in lab |

## 1. Summary
A single source tried a **few common passwords against many accounts** at once — password spraying. By staying shallow per account, the attacker avoids tripping lockouts while still hoping one account uses a weak password. One source failed against **8 different accounts**.

## 2. What happened
From one host, two common passwords were tried against eight domain accounts (`administrator`, `jdoe`, `svc_sql`, `labuser`, `guest`, and several guessed names). Each failure produced **Event 4625** on the domain controller, all from the same source.

## 3. Detection logic
This is the inverse of brute force (IR-01). Instead of many failures for one account, count **distinct target accounts per source** in a 10-minute window and alert when one source fails against **5 or more different accounts**. Brute-force detection would miss spraying because each account only sees one or two failures.

## 4. Log evidence
| Field | Value |
|---|---|
| Source | 127.0.0.1 |
| Distinct accounts targeted | 8 |
| Total attempts | 16 |
| Event ID | 4625 |

## 5. Triage / investigation
1. **One source → many accounts** is the giveaway. Confirm the pattern and the source.
2. **Did any account succeed?** Search the same source/time for 4624. A success means a compromised account — escalate.
3. **Which accounts were hit?** If high-value accounts were included, raise priority.
4. **Spray cadence:** real sprays are often slow and spread out (to dodge lockout). Widen the time window if you suspect a low-and-slow campaign.
5. **False positive check:** a misconfigured service or app with an old password can fail against several accounts; verify the source is not a known system.

## 6. Containment & response
- Block the source if external; investigate the host if internal.
- Force password resets for any account that **succeeded**, and for weak-password accounts that were targeted.
- Check for low-and-slow continuation from other sources.

## 7. Prevention / hardening
- **MFA** — the single most effective control against spraying.
- Ban common/breached passwords (password filters).
- Smart lockout / monitoring that counts failures per *source* as well as per *account*.
- Alert on spray patterns (this detection).

## References
- MITRE ATT&CK T1110.003.
- Microsoft — 4625 (An account failed to log on).
