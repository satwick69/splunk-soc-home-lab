# IR-04: Encoded PowerShell Execution

| Field | Value |
|---|---|
| **Detection** | PowerShell run with an encoded (Base64) command |
| **MITRE ATT&CK** | [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/), [T1027 Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/) |
| **Severity** | **High** |
| **Data source** | Sysmon Event 1 (process create), PowerShell Event 4104 (script block logging) |
| **Affected host** | WIN10-VICTIM |
| **Detection rule** | [`detections/04-encoded-powershell-T1059-T1027.spl`](../detections/04-encoded-powershell-T1059-T1027.spl) |
| **Status** | Closed — simulated attack in lab |

## 1. Summary
PowerShell was launched with a **Base64-encoded command** (`-EncodedCommand`). Attackers encode commands to hide what they are doing from quick inspection and basic logging. Our logging captured both the encoded command line **and** the decoded script, so we can see exactly what ran.

## 2. What happened
`powershell -EncodedCommand <Base64>` was executed. The Base64 decodes to a harmless lab script (`Write-Output 'Encoded PowerShell lab test'; whoami; hostname`). In a real attack this is how droppers, downloaders and in-memory payloads are launched.

## 3. Detection logic
Two complementary signals:
- **Sysmon Event 1** process create where `Image` is `powershell.exe` and the command line matches `-e`, `-enc`, `-encodedcommand` (regex `(?i)\s-e(nc|ncodedcommand|c)?\s`).
- **PowerShell Event 4104** (script block logging) which records the **decoded** script text, extracted with a `rex` on the message.

Having both means we detect the encoding *and* recover the plaintext for analysis.

## 4. Log evidence
| Field | Value |
|---|---|
| Process | `powershell.exe -EncodedCommand ...` (Sysmon 1) |
| Decoded script | `Write-Output 'Encoded PowerShell lab test'; whoami; hostname` (4104) |
| User | `labuser` |

## 5. Triage / investigation
1. **Decode and read the script** (4104 gives it directly). Does it download, execute in memory (`IEX`, `DownloadString`), or touch sensitive data?
2. **Who / what launched PowerShell?** Check the Sysmon parent process — Office apps or browsers spawning encoded PowerShell is highly suspicious.
3. **What did it do?** Follow child processes, network connections (Sysmon 3), and file writes.
4. **False positive check:** some legitimate management tools and installers use `-EncodedCommand`. Read the decoded content — benign admin scripts look very different from downloaders/obfuscated payloads.

## 6. Containment & response
- If malicious: **isolate the host**, kill the process tree, and hunt for persistence and downloaded payloads.
- Capture the decoded script and any URLs/IPs it references for blocking and threat intel.
- Reset credentials used on the host if compromise is confirmed.

## 7. Prevention / hardening
- Enable **PowerShell Script Block Logging** (4104) and module logging everywhere — it is what made this visible.
- Consider **Constrained Language Mode** and application control (WDAC/AppLocker).
- Alert on `-EncodedCommand` and other obfuscation patterns (this detection).

## References
- MITRE ATT&CK T1059.001, T1027.
- Microsoft — Sysmon Event 1, PowerShell Event 4104 (script block logging).
