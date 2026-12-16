"""
soc_alerter.py - simple scheduled alerting for the Splunk SOC lab.

Splunk Free cannot run scheduled alerts, so this script does the same job:
every run (Windows Task Scheduler, every 5 minutes) it runs each detection
search through the Splunk REST API, and for every NEW match it
  1. writes an alert event into Splunk (index=alerts, sourcetype=soc:alert)
  2. shows a Windows notification on the laptop.

Already-alerted matches are remembered in alert_state.json so the same
attack is not alerted twice.

Usage:
  python soc_alerter.py              normal run (looks at recent events)
  python soc_alerter.py --lookback 24h   test run over a longer window
Only the Python standard library is used.
"""
import argparse
import csv
import io
import json
import os
import ssl
import subprocess
import time
import urllib.parse
import urllib.request

SPLUNK = "https://127.0.0.1:8089"          # Splunk management port (REST API)
HERE = os.path.dirname(os.path.abspath(__file__))
STATE_FILE = os.path.join(HERE, "alert_state.json")
LOG_FILE = os.path.join(HERE, "soc_alerter.log")
KEEP_STATE_SECONDS = 2 * 24 * 3600

# Lab only: Splunk uses a self-signed certificate on localhost.
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

# Each rule: name, MITRE technique, severity, SPL, and the fields that make one
# match unique (used to avoid alerting on the same thing twice).
RULES = [
    {
        "name": "Brute force - 5+ failed logons",
        "mitre": "T1110",
        "severity": "medium",
        "spl": "search index=windows EventCode=4625 earliest={lb} "
               "| eval target_user=mvindex(Account_Name,1) | bin _time span=5m "
               "| stats count AS failures BY _time host target_user Source_Network_Address "
               "| where failures>=5",
        "key": ["_time", "host", "target_user", "Source_Network_Address"],
    },
    {
        "name": "Brute force followed by successful logon",
        "mitre": "T1110",
        "severity": "high",
        "spl": "search index=windows (EventCode=4625 OR EventCode=4624) earliest={lb} "
               "| eval user=mvindex(Account_Name,1) | bin _time span=5m "
               "| stats count(eval(EventCode=4625)) AS failures count(eval(EventCode=4624)) AS successes BY _time host user "
               "| where failures>=5 AND successes>=1",
        "key": ["_time", "host", "user"],
    },
    {
        "name": "Account locked out",
        "mitre": "T1110",
        "severity": "medium",
        "spl": "search index=windows EventCode=4740 earliest={lb} "
               "| eval locked_user=mvindex(Account_Name,1) "
               "| table _time host locked_user Caller_Computer_Name",
        "key": ["_time", "host", "locked_user"],
    },
    {
        "name": "New user created and added to Administrators",
        "mitre": "T1136.001, T1098",
        "severity": "high",
        "spl": "search index=windows (EventCode=4720 OR (EventCode=4732 Group_Name=Administrators)) earliest={lb_long} "
               "| eval actor=mvindex(Account_Name,0), member_sid=mvindex(Security_ID,1), "
               "new_user=if(EventCode=4720, mvindex(Account_Name,1), null()) "
               "| stats values(new_user) AS new_user values(actor) AS done_by dc(EventCode) AS steps BY host member_sid "
               "| where steps=2 AND NOT match(done_by, \"\\$$\")",
        "key": ["host", "member_sid"],
    },
    {
        "name": "Encoded PowerShell command",
        "mitre": "T1059.001, T1027",
        "severity": "high",
        "spl": "search index=windows source=\"*Sysmon*\" EventCode=1 Image=\"*powershell.exe\" earliest={lb} "
               "| regex CommandLine=\"(?i)\\s-e(nc|ncodedcommand|c)?\\s\" "
               "| eval CommandLine=substr(CommandLine,1,200) | table _time host User CommandLine",
        "key": ["_time", "host", "CommandLine"],
    },
    {
        "name": "Port scan",
        "mitre": "T1046",
        "severity": "medium",
        "spl": "search index=windows (EventCode=5152 OR EventCode=5157) Direction=Inbound earliest={lb} "
               "| bin _time span=5m "
               "| stats dc(Destination_Port) AS unique_ports BY _time host Source_Address "
               "| where unique_ports>=50",
        "key": ["_time", "host", "Source_Address"],
    },
    {
        "name": "Kerberoasting - RC4 service ticket requested",
        "mitre": "T1558.003",
        "severity": "high",
        "spl": "search index=windows host=DC01 EventCode=4769 Ticket_Encryption_Type=0x17 earliest={lb} "
               "| eval requested_by=mvindex(Account_Name,0) "
               "| where NOT match(requested_by, \"\\$@\") AND Service_Name!=\"krbtgt\" AND NOT match(Service_Name, \"\\$$\") "
               "| stats count AS rc4_tickets values(Client_Address) AS src BY requested_by Service_Name",
        "key": ["requested_by", "Service_Name"],
    },
    {
        "name": "Password spraying - one source, many accounts",
        "mitre": "T1110.003",
        "severity": "high",
        "spl": "search index=windows EventCode=4625 earliest={lb} "
               "| eval target_user=mvindex(Account_Name,1), src=coalesce(Source_Network_Address,Ip_Address) "
               "| bin _time span=10m "
               "| stats dc(target_user) AS accounts_targeted count AS attempts BY _time host src "
               "| where accounts_targeted>=5",
        "key": ["_time", "host", "src"],
    },
    {
        "name": "Account added to a privileged domain group",
        "mitre": "T1098, T1078.002",
        "severity": "high",
        "spl": "search index=windows host=DC01 (EventCode=4728 OR EventCode=4756) "
               "Group_Name IN (\"Domain Admins\",\"Enterprise Admins\",\"Schema Admins\",\"Administrators\") earliest={lb_long} "
               "| eval member_dn=mvindex(Account_Name,1), added_by=mvindex(Account_Name,0) "
               "| rex field=member_dn \"^CN=(?<member>[^,]+)\" | eval member=coalesce(member,member_dn) "
               "| where NOT match(added_by, \"\\$$\") AND added_by!=\"ANONYMOUS LOGON\" "
               "| stats values(added_by) AS added_by BY member Group_Name",
        "key": ["member", "Group_Name"],
    },
    {
        "name": "Explicit-credential logon (possible lateral movement)",
        "mitre": "T1078, T1021",
        "severity": "medium",
        "spl": "search index=windows host=DC01 EventCode=4648 earliest={lb} "
               "| eval subject=mvindex(Account_Name,0), account_used=mvindex(Account_Name,1), src=Network_Address "
               "| where subject!=account_used AND NOT match(subject,\"\\$$\") AND NOT match(account_used,\"\\$$\") "
               "| stats count AS uses BY subject account_used src",
        "key": ["subject", "account_used", "src"],
    },
]


def log(msg):
    line = time.strftime("%Y-%m-%d %H:%M:%S ") + msg
    print(line)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def splunk_search(spl):
    data = urllib.parse.urlencode({"search": spl, "output_mode": "csv"}).encode()
    req = urllib.request.Request(SPLUNK + "/services/search/jobs/export", data=data)
    with urllib.request.urlopen(req, context=CTX, timeout=120) as r:
        text = r.read().decode("utf-8-sig", errors="replace")
    return list(csv.DictReader(io.StringIO(text))) if text.strip() else []


def send_alert_to_splunk(alert):
    qs = urllib.parse.urlencode({"index": "alerts", "sourcetype": "soc:alert", "source": "soc_alerter"})
    req = urllib.request.Request(SPLUNK + "/services/receivers/simple?" + qs,
                                 data=json.dumps(alert).encode("utf-8"))
    urllib.request.urlopen(req, context=CTX, timeout=30).read()


def toasts_enabled():
    # Windows notifications can be switched off (Settings > System > Notifications).
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\PushNotifications") as k:
            return winreg.QueryValueEx(k, "ToastEnabled")[0] != 0
    except OSError:
        return True


def windows_notification(title, text):
    if not toasts_enabled():
        # Fallback: a small always-on-top message box (does not wait for it to be closed).
        import ctypes  # noqa: F401  (just to be sure we are on Windows)
        msg = (title + "\n\n" + text).replace("'", "''")
        ps = ("Add-Type -AssemblyName PresentationFramework;"
              f"[System.Windows.MessageBox]::Show('{msg}','SOC Lab Alert','OK','Warning')")
        subprocess.Popen(["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps],
                         creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return
    # Uses the built-in Windows toast API through PowerShell (no extra installs).
    title = title.replace("'", "''")
    text = text.replace("'", "''")
    ps = (
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime] | Out-Null;"
        "$t=[Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02);"
        f"$t.GetElementsByTagName('text')[0].AppendChild($t.CreateTextNode('{title}')) | Out-Null;"
        f"$t.GetElementsByTagName('text')[1].AppendChild($t.CreateTextNode('{text}')) | Out-Null;"
        "$n=[Windows.UI.Notifications.ToastNotification]::new($t);"
        "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier("
        "'{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe').Show($n)"
    )
    subprocess.run(["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps],
                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), check=False)


def load_state():
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            state = json.load(f)
    except (OSError, ValueError):
        state = {}
    cutoff = time.time() - KEEP_STATE_SECONDS
    return {k: v for k, v in state.items() if v > cutoff}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--lookback", default="15m", help="how far back to search, e.g. 15m or 24h")
    args = p.parse_args()
    lb = "-" + args.lookback
    lb_long = "-24h" if args.lookback.endswith("h") else "-60m"

    state = load_state()
    new_alerts = []
    for rule in RULES:
        spl = rule["spl"].format(lb=lb, lb_long=lb_long)
        try:
            rows = splunk_search(spl)
        except Exception as e:  # keep going if one search fails
            log(f"ERROR running '{rule['name']}': {e}")
            continue
        for row in rows:
            key = rule["name"] + "|" + "|".join(row.get(k, "") for k in rule["key"])
            if key in state:
                continue
            state[key] = time.time()
            # alert_time goes first so Splunk uses it as the event's timestamp
            alert = {"alert_time": time.strftime("%Y-%m-%dT%H:%M:%S"), "rule": rule["name"],
                     "mitre": rule["mitre"], "severity": rule["severity"], "details": row}
            new_alerts.append(alert)
            try:
                send_alert_to_splunk(alert)
            except Exception as e:
                log(f"ERROR sending alert to Splunk: {e}")
            log(f"ALERT [{rule['severity']}] {rule['name']} ({rule['mitre']}): {row}")

    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f)

    if new_alerts:
        if len(new_alerts) == 1:
            a = new_alerts[0]
            windows_notification(f"SOC ALERT ({a['severity']}): {a['rule']}",
                                 f"MITRE {a['mitre']} on {a['details'].get('host', '?')}")
        else:
            names = sorted({a["rule"] for a in new_alerts})
            windows_notification(f"SOC ALERT: {len(new_alerts)} new alerts", "; ".join(names)[:200])
    else:
        log("no new alerts")


if __name__ == "__main__":
    main()
