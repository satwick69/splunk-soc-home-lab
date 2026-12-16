# IR-02: Brute Force Followed by a Successful Logon

| Field | Value |
|---|---|
| **Detection** | 5+ failures and a success for the same account within 5 minutes |
| **MITRE ATT&CK** | [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/) |
| **Severity** | **High** — likely account compromise |
| **Data source** | Windows Security log — Event 4625 (failure), 4624 (success) |
| **Affected host** | WIN10-VICTIM |
| **Detection rule** | [`detections/02-brute-force-success-T1110.spl`](../detections/02-brute-force-success-T1110.spl) |
| **Status** | Closed — simulated attack in lab |

## 1. Summary
An account was guessed and the attacker got in. The account `testuser` had **5 failed logons and then 1 successful logon inside the same 5-minute window** — the signature of a brute-force attempt that finally worked.

## 2. What happened
Six wrong passwords were tried against `testuser`, followed by the correct one. Windows logged five **4625** failures and one **4624** success close together. Unlike IR-01 (failures only), here the attacker obtained valid access.

## 3. Detection logic
Bucket events into 5-minute windows (`bin _time span=5m`) and, per account, count failures and successes. Alert when **failures ≥ 5 AND successes ≥ 1** in the same bucket. The 5-minute window is what separates a real guess-then-success from a user who simply mistyped earlier in the day and logged in normally hours later.

## 4. Log evidence
| Field | Value |
|---|---|
| Target account | `testuser` |
| 4625 failures | 5 (same 5-min bucket) |
| 4624 success | 1 (same bucket) |
| Logon type | 3 (network) |

## 5. Triage / investigation
1. **Confirm the success is the attacker's,** not a coincidental legitimate login. Check the source address and logon type of the 4624 — same source as the failures = compromise.
2. **What did the account do next?** Pivot on the account and timeframe: new processes (Sysmon 1), privilege changes (4728/4732), file access, or lateral movement (4648 — see [IR-09](IR-09-explicit-cred-logon.md)).
3. **Scope:** did the same source attack other accounts too?
4. **False positive check:** a user failing a few times then logging in correctly is normal. The 5-failure threshold plus same-window success makes this unlikely, but verify with the user.

## 6. Containment & response
- **Treat the account as compromised.** Disable it or force a password reset immediately.
- **Kill active sessions** for the account.
- **Investigate post-compromise activity** on the host (processes, persistence, new accounts).
- Block the source if external; isolate the host if lateral movement is suspected.

## 7. Prevention / hardening
- **MFA** stops most password-only compromises even when the password is guessed.
- Lockout policy to cut the number of guesses allowed.
- Monitor for this failure-then-success pattern (this detection) as a high-priority alert.

## References
- MITRE ATT&CK T1110: https://attack.mitre.org/techniques/T1110/
- Microsoft — 4624 (An account was successfully logged on), 4625 (failed logon).
