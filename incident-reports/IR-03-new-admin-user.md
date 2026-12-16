# IR-03: New User Created and Added to Administrators

| Field | Value |
|---|---|
| **Detection** | A newly created account added to the local Administrators group |
| **MITRE ATT&CK** | [T1136.001 Create Account: Local](https://attack.mitre.org/techniques/T1136/001/), [T1098 Account Manipulation](https://attack.mitre.org/techniques/T1098/) |
| **Severity** | **High** — persistence + privilege escalation |
| **Data source** | Windows Security log — Event 4720 (user created), 4732 (added to a group) |
| **Affected host** | WIN10-VICTIM |
| **Detection rule** | [`detections/03-new-admin-user-T1136-T1098.spl`](../detections/03-new-admin-user-T1136-T1098.spl) |
| **Status** | Closed — simulated attack in lab |

## 1. Summary
A brand-new account was created and immediately granted administrator rights. Attackers do this to keep a foothold (persistence) and to gain full control of the host (privilege escalation). Here, `testuser` was created and added to **Administrators** within seconds.

## 2. What happened
`net user testuser <password> /add` created the account (**Event 4720**) and `net localgroup Administrators testuser /add` added it to the admin group (**Event 4732**). The detection ties the two events together by the member's SID.

## 3. Detection logic
Join the **creation (4720)** and the **admin-group add (4732, Group_Name=Administrators)** on the member SID (`mvindex(Security_ID, 1)`), and alert only when **both** events exist for the same account (`steps=2`). Accounts created by Windows setup (whose creator name ends in `$`, a machine account) are excluded to avoid noise.

## 4. Log evidence
| Field | Value |
|---|---|
| New account | `testuser` |
| Created by | `labuser` |
| Events | 4720 (create) + 4732 (add to Administrators) |
| Time between | Seconds |

## 5. Triage / investigation
1. **Was this change authorised?** Check change tickets / the admin who did it (`done_by`). Unplanned admin creation is a red flag.
2. **Who created it?** If the creator is itself a suspicious or recently compromised account, widen the investigation.
3. **What has the new account done since?** Pivot on it for logons (4624), processes, and further changes.
4. **False positive check:** IT provisioning and some installers create accounts. Confirm against normal admin activity and change records.

## 6. Containment & response
- **Disable or remove** the unauthorised account.
- **Review who created it** and whether that account is also compromised.
- Check for other persistence (scheduled tasks, services, extra accounts).
- Preserve 4720/4732 events.

## 7. Prevention / hardening
- Limit who can create accounts and modify admin groups (least privilege).
- Alert on every admin-group change (this detection).
- Use LAPS / managed local admin passwords; avoid shared local admins.

## References
- MITRE ATT&CK T1136.001, T1098.
- Microsoft — 4720 (A user account was created), 4732 (A member was added to a security-enabled local group).
