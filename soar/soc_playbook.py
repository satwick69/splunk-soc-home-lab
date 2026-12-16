"""
soc_playbook.py - lightweight SOAR (Security Orchestration, Automation and
Response) layer for the Splunk SOC lab.

Where soc_alerter.py is the *detection/alerting* step, this is the *response*
step. For every NEW alert that soc_alerter wrote to index=alerts, this script
runs the SOAR workflow that a platform like Shuffle or Splunk SOAR would run:

    trigger  -> an alert fired (index=alerts, sourcetype=soc:alert)
    enrich   -> pull the entities (source IP, user, host) and add context
                (is the IP internal or external? how much related activity?
                 is the account privileged/a service account?)
    decide   -> a verdict and priority from severity + enrichment
    respond  -> run the matching response playbook: automated actions
                (push the attacker IP to a blocklist) plus recommended
                analyst actions (reset password, disable account, isolate host)
    record   -> open a structured incident CASE file (JSON + Markdown),
                write a response event back to Splunk (sourcetype=soc:response),
                and notify the analyst.

Safe by default. The only automated action that changes the machine is an
optional host-firewall block, and it runs ONLY with --apply. Without --apply
the script still pushes the IP to soar/blocklist.txt and records the planned
action, so nothing is changed silently.

Usage:
  python soc_playbook.py                  respond to alerts from the last 60 min
  python soc_playbook.py --lookback 24h   replay over a longer window (demo)
  python soc_playbook.py --apply          also create a real (reversible)
                                          Windows Firewall block for each IP
Only the Python standard library is used.
"""
import argparse
import ipaddress
import json
import os
import ssl
import subprocess
import time
import urllib.parse
import urllib.request

SPLUNK = "https://127.0.0.1:8089"
HERE = os.path.dirname(os.path.abspath(__file__))
STATE_FILE = os.path.join(HERE, "playbook_state.json")
LOG_FILE = os.path.join(HERE, "soc_playbook.log")
CASE_DIR = os.path.join(HERE, "cases")
BLOCKLIST = os.path.join(HERE, "blocklist.txt")
KEEP_STATE_SECONDS = 7 * 24 * 3600
FW_RULE_PREFIX = "SOC-Lab SOAR block"

# Lab only: Splunk uses a self-signed certificate on localhost.
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

# Field names that can hold an entity, checked in order.
IP_FIELDS = ["src", "Source_Network_Address", "Source_Address", "Client_Address",
             "Network_Address", "Ip_Address"]
USER_FIELDS = ["target_user", "user", "new_user", "requested_by", "member",
               "account_used", "locked_user", "subject"]

# Accounts that should raise the priority if they are the target.
PRIVILEGED = {"administrator", "svc_sql", "krbtgt", "domain admins",
              "enterprise admins", "administrators"}


def log(msg):
    line = time.strftime("%Y-%m-%d %H:%M:%S ") + msg
    print(line)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def splunk_search(spl):
    data = urllib.parse.urlencode({"search": spl, "output_mode": "json"}).encode()
    req = urllib.request.Request(SPLUNK + "/services/search/jobs/export", data=data)
    with urllib.request.urlopen(req, context=CTX, timeout=120) as r:
        text = r.read().decode("utf-8", errors="replace")
    rows = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if "result" in obj:
            rows.append(obj["result"])
    return rows


def send_to_splunk(event, sourcetype):
    qs = urllib.parse.urlencode({"index": "alerts", "sourcetype": sourcetype,
                                 "source": "soc_playbook"})
    req = urllib.request.Request(SPLUNK + "/services/receivers/simple?" + qs,
                                 data=json.dumps(event).encode("utf-8"))
    urllib.request.urlopen(req, context=CTX, timeout=30).read()


def notify(title, text):
    title = title.replace("'", "''")
    text = text.replace("'", "''")
    ps = ("Add-Type -AssemblyName PresentationFramework;"
          f"[System.Windows.MessageBox]::Show('{text}','{title}','OK','Information')")
    subprocess.Popen(["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps],
                     creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def load_state():
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            state = json.load(f)
    except (OSError, ValueError):
        state = {}
    cutoff = time.time() - KEEP_STATE_SECONDS
    return {k: v for k, v in state.items() if v > cutoff}


# --------------------------------------------------------------------------
# Enrichment
# --------------------------------------------------------------------------
def first_field(details, fields):
    for f in fields:
        v = details.get(f)
        if v:
            return v
    return None


def classify_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    if addr.is_loopback:
        return "loopback (same host)"
    if addr.is_private:
        return "internal (private range)"
    return "EXTERNAL (public internet)"


def enrich(alert):
    """Add context to a raw alert: entities, IP class, related-activity counts."""
    details = alert.get("details", {}) or {}
    ip = first_field(details, IP_FIELDS)
    user = first_field(details, USER_FIELDS)
    host = details.get("host", "?")
    context = {"source_ip": ip, "account": user, "host": host}

    if ip:
        context["ip_class"] = classify_ip(ip)
        try:
            rows = splunk_search(
                f'search index=windows earliest=-24h '
                f'(Source_Network_Address="{ip}" OR Source_Address="{ip}" '
                f'OR Client_Address="{ip}" OR Network_Address="{ip}") '
                f'| stats count AS events dc(EventCode) AS event_types')
            if rows:
                context["related_events_24h"] = rows[0].get("events", "0")
                context["distinct_event_types_24h"] = rows[0].get("event_types", "0")
        except Exception as e:
            log(f"  enrichment query failed: {e}")

    if user:
        context["account_is_privileged"] = user.strip().lower() in PRIVILEGED

    return context


# --------------------------------------------------------------------------
# Decision + response playbooks
# --------------------------------------------------------------------------
def playbook_for(alert):
    """Pick the response playbook from the MITRE technique / rule name."""
    mitre = alert.get("mitre", "")
    name = alert.get("rule", "").lower()
    if "T1110" in mitre or "brute" in name or "spray" in name or "lock" in name:
        return "credential_attack"
    if "T1046" in mitre or "scan" in name:
        return "recon"
    if "T1136" in mitre or ("T1098" in mitre and "group" in name) or "admin" in name or "group" in name:
        return "account_manipulation"
    if "T1558" in mitre or "kerbero" in name:
        return "kerberoasting"
    if "T1059" in mitre or "powershell" in name:
        return "malicious_execution"
    if "T1078" in mitre or "T1021" in mitre or "lateral" in name or "credential logon" in name:
        return "lateral_movement"
    return "generic"


# Each playbook: automated actions the script performs, and recommended actions
# for the analyst. {ip}/{user}/{host} are filled from the enrichment context.
PLAYBOOKS = {
    "credential_attack": {
        "summary": "Password attack against one or more accounts.",
        "auto": ["Add source {ip} to the firewall blocklist"],
        "recommend": ["Reset the password for {user} and any other targeted account",
                      "Confirm whether any attempt succeeded (search for a 4624 from {ip})",
                      "Enable/confirm MFA for the affected accounts"],
    },
    "recon": {
        "summary": "Network reconnaissance (port scan).",
        "auto": ["Add scanning source {ip} to the firewall blocklist"],
        "recommend": ["Identify the scanning host and why it is scanning",
                      "Review and close unnecessary exposed services on {host}"],
    },
    "account_manipulation": {
        "summary": "New or escalated privileged account - persistence / privilege escalation.",
        "auto": ["Open a high-priority case for review of {user}"],
        "recommend": ["Disable or remove the account {user} if unauthorised",
                      "Review who made the change and whether that account is compromised",
                      "Hunt for other persistence (tasks, services, extra accounts)"],
    },
    "kerberoasting": {
        "summary": "Kerberoasting - a crackable service ticket was requested.",
        "auto": ["Flag the service account {user} for password rotation"],
        "recommend": ["Rotate {user} to a long random password (25+ chars) or move to a gMSA",
                      "Reduce the privileges of the service account",
                      "Investigate the requesting account for other activity"],
    },
    "malicious_execution": {
        "summary": "Obfuscated/encoded code execution on an endpoint.",
        "auto": ["Open a case and attach the decoded script for analysis"],
        "recommend": ["Isolate {host} if the decoded script is malicious",
                      "Capture any URLs/IPs the script references for blocking",
                      "Hunt for persistence and downloaded payloads"],
    },
    "lateral_movement": {
        "summary": "Explicit-credential use - possible lateral movement.",
        "auto": ["Open a case linking subject and used account"],
        "recommend": ["Treat {user}'s credentials as potentially compromised; reset",
                      "Review the source host {ip} and follow-on remote logons",
                      "Confirm the credential use was authorised (runas vs attacker)"],
    },
    "generic": {
        "summary": "Security alert requiring analyst review.",
        "auto": ["Open a case for analyst review"],
        "recommend": ["Investigate the alert details and scope the activity"],
    },
}


def fill(items, ctx):
    out = []
    ip = ctx.get("source_ip") or "the source"
    user = ctx.get("account") or "the account"
    host = ctx.get("host") or "the host"
    for s in items:
        out.append(s.format(ip=ip, user=user, host=host))
    return out


def decide(alert, ctx):
    """Verdict + priority from severity and enrichment."""
    sev = alert.get("severity", "medium")
    priority = {"high": "P2", "medium": "P3", "low": "P4"}.get(sev, "P3")
    reasons = [f"alert severity = {sev}"]
    if ctx.get("ip_class", "").startswith("EXTERNAL"):
        priority = "P1"
        reasons.append("source is an external/public IP")
    if ctx.get("account_is_privileged"):
        priority = "P1" if priority in ("P1", "P2") else "P2"
        reasons.append("a privileged/service account is involved")
    try:
        if int(ctx.get("related_events_24h", "0")) >= 50:
            reasons.append(f"{ctx['related_events_24h']} related events from this source in 24h")
    except ValueError:
        pass
    verdict = "escalate" if priority in ("P1", "P2") else "monitor"
    return verdict, priority, reasons


# --------------------------------------------------------------------------
# Response actions
# --------------------------------------------------------------------------
def add_to_blocklist(ip):
    existing = set()
    if os.path.exists(BLOCKLIST):
        with open(BLOCKLIST, encoding="utf-8") as f:
            existing = {ln.split()[0] for ln in f if ln.strip() and not ln.startswith("#")}
    if ip in existing:
        return False
    with open(BLOCKLIST, "a", encoding="utf-8") as f:
        f.write(f"{ip}  # added {time.strftime('%Y-%m-%d %H:%M:%S')} by soc_playbook\n")
    return True


def apply_firewall_block(ip):
    """Create a real, reversible inbound block rule. Only called with --apply."""
    rule = f"{FW_RULE_PREFIX} {ip}"
    ps = (f"if (-not (Get-NetFirewallRule -DisplayName '{rule}' -ErrorAction SilentlyContinue)) "
          f"{{ New-NetFirewallRule -DisplayName '{rule}' -Direction Inbound -Action Block "
          f"-RemoteAddress {ip} | Out-Null; 'created' }} else {{ 'exists' }}")
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                             capture_output=True, text=True, timeout=30)
        return (out.stdout or "").strip() or (out.stderr or "").strip()
    except Exception as e:
        return f"error: {e}"


def is_blockable(ctx):
    """Only block a routable attacker IP, never loopback/this host."""
    ip = ctx.get("source_ip")
    if not ip:
        return False
    cls = ctx.get("ip_class", "")
    return cls.startswith("internal") or cls.startswith("EXTERNAL")


# --------------------------------------------------------------------------
# Case files
# --------------------------------------------------------------------------
def write_case(case):
    os.makedirs(CASE_DIR, exist_ok=True)
    base = os.path.join(CASE_DIR, case["case_id"])
    with open(base + ".json", "w", encoding="utf-8") as f:
        json.dump(case, f, indent=2)

    c = case
    md = []
    md.append(f"# {c['case_id']}: {c['rule']}")
    md.append("")
    md.append(f"| | |\n|---|---|")
    md.append(f"| **Opened** | {c['opened']} |")
    md.append(f"| **Priority** | {c['priority']} ({c['verdict']}) |")
    md.append(f"| **MITRE ATT&CK** | {c['mitre']} |")
    md.append(f"| **Severity** | {c['severity']} |")
    md.append(f"| **Host** | {c['context'].get('host', '?')} |")
    md.append(f"| **Source IP** | {c['context'].get('source_ip', 'n/a')} ({c['context'].get('ip_class', 'n/a')}) |")
    md.append(f"| **Account** | {c['context'].get('account', 'n/a')} |")
    md.append("")
    md.append(f"**Playbook:** {c['playbook_summary']}")
    md.append("")
    md.append("## Why this priority")
    for r in c["priority_reasons"]:
        md.append(f"- {r}")
    md.append("")
    md.append("## Enrichment")
    for k, v in c["context"].items():
        md.append(f"- **{k}**: {v}")
    md.append("")
    md.append("## Automated actions taken")
    for a in c["auto_actions"]:
        md.append(f"- {a}")
    md.append("")
    md.append("## Recommended analyst actions")
    for a in c["recommended_actions"]:
        md.append(f"- [ ] {a}")
    md.append("")
    md.append("## Original alert")
    md.append("```json")
    md.append(json.dumps(c["alert"], indent=2))
    md.append("```")
    with open(base + ".md", "w", encoding="utf-8") as f:
        f.write("\n".join(md) + "\n")
    return base + ".md"


# --------------------------------------------------------------------------
# Main workflow
# --------------------------------------------------------------------------
def handle(alert, apply_fw, seq=0):
    ctx = enrich(alert)
    pb_key = playbook_for(alert)
    pb = PLAYBOOKS[pb_key]
    verdict, priority, reasons = decide(alert, ctx)

    auto_actions = []
    # Automated response: blocklist the attacker IP where it makes sense.
    if "blocklist" in " ".join(pb["auto"]).lower() and is_blockable(ctx):
        ip = ctx["source_ip"]
        added = add_to_blocklist(ip)
        auto_actions.append(
            f"Pushed {ip} to blocklist.txt" if added else f"{ip} already on blocklist")
        if apply_fw:
            res = apply_firewall_block(ip)
            auto_actions.append(f"Host firewall block for {ip}: {res}")
    auto_actions += fill([a for a in pb["auto"] if "blocklist" not in a.lower()], ctx)

    case_id = "CASE-" + time.strftime("%Y%m%d-%H%M%S") + f"-{seq:03d}-" + pb_key[:4].upper()
    case = {
        "case_id": case_id,
        "opened": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "rule": alert.get("rule", "?"),
        "mitre": alert.get("mitre", "?"),
        "severity": alert.get("severity", "?"),
        "verdict": verdict,
        "priority": priority,
        "priority_reasons": reasons,
        "playbook": pb_key,
        "playbook_summary": pb["summary"],
        "context": ctx,
        "auto_actions": auto_actions,
        "recommended_actions": fill(pb["recommend"], ctx),
        "alert": alert,
    }
    path = write_case(case)

    # Write a response event back to Splunk so the dashboard can show it.
    try:
        send_to_splunk({
            "response_time": case["opened"], "case_id": case_id,
            "rule": case["rule"], "mitre": case["mitre"], "priority": priority,
            "verdict": verdict, "playbook": pb_key,
            "auto_actions": "; ".join(auto_actions),
            "source_ip": ctx.get("source_ip", ""), "account": ctx.get("account", ""),
            "host": ctx.get("host", ""),
        }, "soc:response")
    except Exception as e:
        log(f"  could not write response to Splunk: {e}")

    log(f"CASE {case_id} [{priority}/{verdict}] {case['rule']} -> {', '.join(auto_actions) or 'case opened'}")
    return case, path


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--lookback", default="60m", help="how far back to read alerts, e.g. 60m or 24h")
    p.add_argument("--apply", action="store_true",
                   help="also create a real (reversible) Windows Firewall block per attacker IP")
    p.add_argument("--demo", action="store_true",
                   help="respond to only the latest alert per detection rule (clean sample)")
    args = p.parse_args()

    state = load_state()
    dedup = "| dedup rule sortby -_time " if args.demo else ""
    try:
        alerts = splunk_search(
            f'search index=alerts sourcetype=soc:alert earliest=-{args.lookback} '
            f'{dedup}| sort 0 _time | table _raw')
    except Exception as e:
        log(f"ERROR reading alerts: {e}")
        return

    cases = []
    for row in alerts:
        raw = row.get("_raw", "")
        try:
            alert = json.loads(raw)
        except ValueError:
            continue
        key = alert.get("rule", "") + "|" + json.dumps(alert.get("details", {}), sort_keys=True)
        if not args.demo and key in state:
            continue
        state[key] = time.time()
        case, path = handle(alert, args.apply, seq=len(cases))
        cases.append((case, path))

    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f)

    if cases:
        if len(cases) == 1:
            c = cases[0][0]
            notify(f"SOAR case opened [{c['priority']}]: {c['rule']}",
                   f"Verdict: {c['verdict']}. Actions: {'; '.join(c['auto_actions']) or 'case opened'}")
        else:
            notify(f"SOAR: {len(cases)} cases opened",
                   "; ".join(sorted({c['rule'] for c, _ in cases}))[:200])
        log(f"opened {len(cases)} case(s)")
    else:
        log("no new alerts to respond to")


if __name__ == "__main__":
    main()
