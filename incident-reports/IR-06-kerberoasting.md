# IR-06: Kerberoasting

| Field | Value |
|---|---|
| **Detection** | A service ticket requested with weak RC4 encryption for an account with an SPN |
| **MITRE ATT&CK** | [T1558.003 Kerberoasting](https://attack.mitre.org/techniques/T1558/003/) |
| **Severity** | **High** |
| **Data source** | Windows Security log (DC) — Event 4769 (Kerberos service ticket requested) |
| **Affected host** | DC01 (domain controller, lab.local) |
| **Detection rule** | [`detections/06-kerberoasting-T1558-003.spl`](../detections/06-kerberoasting-T1558-003.spl) |
| **Status** | Closed — simulated attack in lab |

## 1. Summary
A domain account requested a **Kerberos service ticket** for the service account `svc_sql` using weak **RC4** encryption. Part of that ticket is encrypted with the service account's password, so the attacker can take it offline and crack the password. This is **Kerberoasting**.

## 2. What happened
A domain user requested a service ticket for the SPN `MSSQLSvc/sql01.lab.local:1433` (via `KerberosRequestorSecurityToken`). The domain controller logged **Event 4769** with **Ticket Encryption Type 0x17 (RC4-HMAC)**. Because `svc_sql` has an SPN and a weak, crackable password, it is a prime Kerberoasting target.

## 3. Detection logic
On the DC, alert on **4769** events where `Ticket_Encryption_Type = 0x17` (RC4). Normal modern tickets use **0x12 (AES-256)**, so RC4 requests for a user service account are suspicious. Machine accounts (ending in `$`) and `krbtgt` are excluded as normal noise.

## 4. Log evidence
| Field | Value |
|---|---|
| Event ID | 4769 |
| Requested by | a domain account |
| Service (SPN account) | `svc_sql` |
| Encryption | 0x17 (RC4-HMAC) — weak |
| Client address | ::1 |

## 5. Triage / investigation
1. **Who requested the ticket?** Any normal user can, so the *requester* plus *volume* matters. One user requesting RC4 tickets for many SPNs in a short time = likely roasting.
2. **Which accounts were targeted?** Service accounts with high privileges are the biggest risk.
3. **Any offline cracking signs?** Kerberoasting itself is quiet (the cracking happens off-network), so treat the request as the early warning.
4. **False positive check:** some legacy apps still request RC4. Baseline which accounts legitimately use RC4 and alert on the rest.

## 6. Containment & response
- **Rotate the service account's password** to a long, random value (25+ chars) — this defeats offline cracking.
- Review what the service account can access; reduce its privileges.
- Investigate the requesting account for other suspicious activity.

## 7. Prevention / hardening
- **Disable RC4** for Kerberos where possible; require AES.
- Use **group-managed service accounts (gMSA)** with automatic long passwords.
- Minimise and audit SPNs on user accounts; remove unused ones.
- Alert on RC4 ticket requests (this detection).

## References
- MITRE ATT&CK T1558.003.
- Microsoft — 4769 (A Kerberos service ticket was requested); ticket encryption types (0x17 = RC4, 0x12 = AES-256).
