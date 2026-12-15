# setup-victim.ps1 - run INSIDE the Win10-Victim VM, in PowerShell opened "as Administrator".
# Installs Sysmon (SwiftOnSecurity config) and the Splunk Universal Forwarder,
# turns on PowerShell logging, and sends the logs to Splunk on the laptop (10.0.2.2:9997).
$ErrorActionPreference = 'Stop'
$src  = '\\VBoxSvr\tools'
$dest = 'C:\Tools'
$splunkHost = '10.0.2.2:9997'   # in VirtualBox NAT, 10.0.2.2 is the laptop (host)

Write-Host "`n[1/5] Copying tools to $dest ..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force $dest | Out-Null
Copy-Item "$src\Sysmon\Sysmon64.exe", "$src\sysmonconfig-export.xml", "$src\splunkforwarder-*.msi" $dest -Force

Write-Host "[2/5] Installing Sysmon with the SwiftOnSecurity config ..." -ForegroundColor Cyan
& "$dest\Sysmon64.exe" -accepteula -i "$dest\sysmonconfig-export.xml"

Write-Host "[3/5] Turning on PowerShell script block logging (event 4104) ..." -ForegroundColor Cyan
$k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item -Path $k -Force | Out-Null
Set-ItemProperty -Path $k -Name EnableScriptBlockLogging -Value 1 -Type DWord

Write-Host "[4/5] Installing the Splunk Universal Forwarder ..." -ForegroundColor Cyan
Write-Host "      Choose a password for the forwarder's own admin account (min 8 characters)."
$pw  = Read-Host "      Forwarder password" -AsSecureString
$plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw))
$msi = (Get-ChildItem "$dest\splunkforwarder-*.msi" | Select-Object -First 1).FullName
$msiArgs = @('/i', "`"$msi`"", 'AGREETOLICENSE=Yes', "RECEIVING_INDEXER=$splunkHost",
          'SPLUNKUSERNAME=admin', "SPLUNKPASSWORD=$plain", 'LAUNCHSPLUNK=1', 'SERVICESTARTTYPE=auto', '/quiet')
$p = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
$plain = $null
if ($p.ExitCode -ne 0) { throw "Forwarder install failed, msiexec exit code $($p.ExitCode)" }

Write-Host "[5/5] Telling the forwarder which logs to send (index=windows) ..." -ForegroundColor Cyan
$uf = 'C:\Program Files\SplunkUniversalForwarder'
@"
[default]
host = WIN10-VICTIM

[WinEventLog://Security]
disabled = 0
index = windows

[WinEventLog://System]
disabled = 0
index = windows

[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
index = windows
renderXml = false

[WinEventLog://Microsoft-Windows-PowerShell/Operational]
disabled = 0
index = windows
"@ | Set-Content "$uf\etc\system\local\inputs.conf" -Encoding ASCII
# The forwarder runs as the low-privilege account NT SERVICE\SplunkForwarder, which
# can't read the Sysmon log (access denied, errorCode=5) unless it's in Event Log Readers.
Add-LocalGroupMember -Group 'Event Log Readers' -Member 'NT SERVICE\SplunkForwarder' -ErrorAction SilentlyContinue
Restart-Service SplunkForwarder

Write-Host "`nDONE." -ForegroundColor Green
Get-Service Sysmon64, SplunkForwarder | Format-Table Name, Status -AutoSize

