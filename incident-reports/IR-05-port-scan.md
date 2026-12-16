# IR-05: Network Port Scan

| Field | Value |
|---|---|
| **Detection** | One source touching many ports on a host in a short time |
| **MITRE ATT&CK** | [T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/) |
| **Severity** | Medium |
| **Data source** | Windows Filtering Platform — Event 5156/5157 (connection), 5152 (packet dropped) |
| **Affected host** | WIN10-VICTIM (target) |
| **Detection rule** | [`detections/05-port-scan-T1046.spl`](../detections/05-port-scan-T1046.spl) |
| **Status** | Closed — simulated attack in lab |

## 1. Summary
A single source rapidly probed many TCP ports on the victim — a **port scan**. Attackers scan to discover which services are running so they can pick a way in. The source `192.168.164.1` hit **1,000 unique ports** in minutes.

## 2. What happened
From the attacker host, `nmap -Pn -sS -T4 --top-ports 1000 192.168.164.10` scanned the victim. The Windows Filtering Platform logged the inbound connection attempts; closed ports generated **5152 (packet dropped)** events, which is what made the full sweep visible.

## 3. Detection logic
Count **distinct destination ports** per source address in a 5-minute window (`bin _time span=5m`, `dc(Destination_Port)`) for inbound WFP events (5152/5157), and alert when one source touches **50 or more ports**. A normal client talks to a handful of ports; 50+ in minutes is scanning.

## 4. Log evidence
| Field | Value |
|---|---|
| Source | 192.168.164.1 |
| Unique ports | 1,000 |
| Packets | 2,000+ |
| Direction | Inbound |

## 5. Triage / investigation
1. **Who is the source?** Known vulnerability scanner / IT asset tool, or an unexpected host? Unexpected internal hosts scanning peers can indicate a compromised machine moving laterally.
2. **What was the scan looking for?** Which ports/services responded (5157 = allowed) vs dropped (5152)?
3. **Did a connection succeed and get used?** Follow any allowed port with service logs.
4. **False positive check:** authorised vulnerability scanners (Nessus, Qualys), network monitoring, and asset discovery tools scan routinely. Check the source against your known-scanner list.

## 6. Containment & response
- If the source is unauthorised: isolate/block it and investigate why an internal host is scanning.
- Review exposed services on the target and close or firewall unnecessary ones.
- Note scanning is often **reconnaissance** — look for follow-on exploitation attempts against the ports found open.

## 7. Prevention / hardening
- **Host firewall**: block unused inbound ports; log drops (as configured here) for visibility.
- **Network segmentation** so hosts can't freely scan each other.
- Alert on scan patterns (this detection) to catch recon early.

## References
- MITRE ATT&CK T1046.
- Microsoft — WFP auditing: Filtering Platform Connection (5156/5157) and Packet Drop (5152).
- Nmap: https://nmap.org/
