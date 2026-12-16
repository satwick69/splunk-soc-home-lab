# IR-08: Account Added to a Privileged Domain Group

| Field | Value |
|---|---|
| **Detection** | A user added to Domain Admins / Enterprise Admins / Schema Admins / Administrators |
| **MITRE ATT&CK** | [T1098 Account Manipulation](https://attack.mitre.org/techniques/T1098/), [T1078.002 Domain Accounts](https://attack.mitre.org/techniques/T1078/002/) |
| **Severity** | **High** — domain-wide privilege escalation |
| **Data source** | Windows Security log (DC) — Event 4728 (global group), 4756 (universal group) |
| **Affected host** | DC01 (domain controller, lab.local) |
| **Detection rule** | [`detections/08-privileged-group-change-T1098.spl`](../detections/08-privileged-group-change-T1098.spl) |
| **Status** | Closed — simulated attack in lab |

## 1. Summary
An account was added to a **highly privileged domain group**. Membership of groups like **Domain Admins** grants control over the whole domain, so this is one of the strongest signs of a domain takeover. An account was added to **Domain Admins** on the DC.

## 2. What happened
An account was added to **Domain Admins** (`Add-ADGroupMember 'Domain Admins' ...`). The domain controller logged **Event 4728** showing the group, the member added, and the account that made the change.

## 3. Detection logic
On the DC, alert on **4728/4756** where `Group_Name` is one of the crown-jewel groups (**Domain Admins, Enterprise Admins, Schema Admins, Administrators**). The member is logged as a distinguished name, so its CN is extracted with `rex`. Machine accounts and domain-provisioning noise (`ANONYMOUS LOGON`) are filtered out. Membership here should change very rarely, so every hit is reviewed.

## 4. Log evidence
| Field | Value |
|---|---|
| Event ID | 4728 |
| Group | Domain Admins |
| Member added | the escalated account |
| Added by | `Administrator` |

## 5. Triage / investigation
1. **Was it authorised?** Match to a change ticket / known admin action. Unplanned changes to these groups are critical.
2. **Who made the change (`added_by`)?** If that account is itself suspicious, the breach is wider.
3. **What did the newly privileged account do next?** Pivot for logons, DCSync, new accounts, GPO changes.
4. **False positive check:** legitimate admin onboarding does happen — but it should always be ticketed. Treat unticketed changes as incidents until proven otherwise.

## 6. Containment & response
- **Remove the account** from the privileged group if unauthorised.
- **Reset the account's password** and the password of the account that made the change.
- Assume domain compromise if you can't quickly prove it was legitimate: review for golden tickets, DCSync, and other persistence.

## 7. Prevention / hardening
- Tightly control and **ticket all changes** to privileged groups.
- Use **time-bound / just-in-time** admin access (PIM) instead of standing membership.
- Alert in real time on any change to these groups (this detection).

## References
- MITRE ATT&CK T1098, T1078.002.
- Microsoft — 4728 (member added to a security-enabled global group), 4756 (universal group).
