# Resume snippet

A short, paste-ready description of this project for a CV or LinkedIn. Adjust the wording to your voice.

---

**Splunk SOC Home Lab — Detection Engineering & Automated Response**
*Personal project · [github.com/satwick69/splunk-soc-home-lab](https://github.com/satwick69/splunk-soc-home-lab)*

- Built an end-to-end SOC home lab (Splunk SIEM, Sysmon, Windows 10 and an Active Directory domain controller on VirtualBox) and engineered **9 detections** across endpoint and identity attacks — brute force, password spraying, Kerberoasting, privilege escalation and lateral movement — each **mapped to MITRE ATT&CK**.
- Simulated every attack, **tuned the detections against real false positives**, and wrote a one-page analyst **incident report** (triage, containment, prevention) for each.
- Automated detection-to-response in **Python**: scheduled alerting on the Splunk **REST API** and a **SOAR playbook engine** that enriches alerts, assigns priority (P1–P4) and runs response playbooks (IP blocklisting, case files).

---

### Shorter one-line version

Built a Splunk SOC home lab with 9 MITRE-mapped detections across endpoint and Active Directory, incident-report write-ups, and Python-based alerting and SOAR automation.
