# setup-dc.ps1 - run INSIDE the DC01 VM (Windows Server 2022), in PowerShell "as Administrator".
# Run the SAME command 3 times; the VM restarts after step 1 and step 2:
#   Run 1: rename to DC01, fixed IP on the lab network, install Active Directory   -> restart
#   Run 2: create the domain lab.local (this server becomes the domain controller)  -> restart
#   Run 3: lab accounts (incl. a Kerberoastable service account), audit policy,
#          Sysmon + Splunk Universal Forwarder sending logs to Splunk (index=windows)
$ErrorActionPreference = 'Stop'
$src = '\\VBoxSvr\tools'
$dest = 'C:\Tools'
$domain = 'lab.local'
$netbios = 'LAB'
$labIP = '192.168.164.5'          # fixed IP on the VirtualBox host-only network
$splunkHost = '10.0.2.2:9997'      # the laptop, seen from VirtualBox NAT

function Write-Step($t) { Write-Host "`n=== $t ===" -ForegroundColor Cyan }

$isDC = (Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4

if ($env:COMPUTERNAME -ne 'DC01') {
    Write-Step 'Run 1 of 3: rename, fixed IP, install Active Directory role'
    # host-only adapter = the one with a 192.168.164.x address from VirtualBox DHCP
    $nic = Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -like '192.168.164.*' | Select-Object -First 1
    if ($nic) {
        Remove-NetIPAddress -InterfaceIndex $nic.InterfaceIndex -AddressFamily IPv4 -Confirm:$false
        New-NetIPAddress -InterfaceIndex $nic.InterfaceIndex -IPAddress $labIP -PrefixLength 24 | Out-Null
        Set-DnsClientServerAddress -InterfaceIndex $nic.InterfaceIndex -ServerAddresses 127.0.0.1
    }
    Set-TimeZone -Id 'India Standard Time'   # same time zone as the laptop and the Win10 VM
    Install-WindowsFeature AD-Domain-Services -IncludeManagementTools | Out-Null
    Rename-Computer -NewName 'DC01' -Force
    Write-Host 'Done. The VM will restart now. After it restarts, log in and run the same command again.' -ForegroundColor Green
    Start-Sleep 5; Restart-Computer -Force
}
elseif (-not $isDC) {
    Write-Step 'Run 2 of 3: create the domain lab.local'
    Write-Host 'Choose a DSRM (directory restore) password. Lab only, 8+ characters with upper, lower and a number.'
    $dsrm = Read-Host 'DSRM password' -AsSecureString
    Import-Module ADDSDeployment
    Install-ADDSForest -DomainName $domain -DomainNetbiosName $netbios -InstallDns `
        -SafeModeAdministratorPassword $dsrm -Force -NoRebootOnCompletion:$false
}
else {
    Write-Step 'Run 3 of 3: lab accounts, auditing, Sysmon, Splunk forwarder'
    Import-Module ActiveDirectory
    $ou = "OU=Lab,DC=lab,DC=local"
    if (-not (Get-ADOrganizationalUnit -Filter "Name -eq 'Lab'" -ErrorAction SilentlyContinue)) {
        New-ADOrganizationalUnit -Name 'Lab' -Path 'DC=lab,DC=local'
    }
    # A normal employee account (used as the "attacker" who already has a foothold)
    if (-not (Get-ADUser -Filter "SamAccountName -eq 'jdoe'")) {
        New-ADUser -Name 'John Doe' -SamAccountName jdoe -Path $ou -Enabled $true `
            -AccountPassword (ConvertTo-SecureString 'Employee#2026' -AsPlainText -Force)
    }
    # A service account with an SPN and a weak password = the Kerberoasting target.
    # RC4 is allowed on it on purpose, like many old real-world service accounts.
    if (-not (Get-ADUser -Filter "SamAccountName -eq 'svc_sql'")) {
        New-ADUser -Name 'SQL Service' -SamAccountName svc_sql -Path $ou -Enabled $true `
            -AccountPassword (ConvertTo-SecureString 'Summer2026!' -AsPlainText -Force) `
            -PasswordNeverExpires $true -ServicePrincipalNames 'MSSQLSvc/sql01.lab.local:1433'
        Set-ADUser svc_sql -Replace @{'msDS-SupportedEncryptionTypes' = 4}   # 4 = RC4 only
    }
    # Make sure Kerberos ticket events (4768/4769) are logged
    auditpol /set /subcategory:"Kerberos Service Ticket Operations" /success:enable /failure:enable | Out-Null
    auditpol /set /subcategory:"Kerberos Authentication Service" /success:enable /failure:enable | Out-Null

    Write-Step 'Installing Sysmon'
    New-Item -ItemType Directory -Force $dest | Out-Null
    Copy-Item "$src\Sysmon\Sysmon64.exe", "$src\sysmonconfig-export.xml", "$src\splunkforwarder-*.msi" $dest -Force
    if (-not (Get-Service Sysmon64 -ErrorAction SilentlyContinue)) {
        & "$dest\Sysmon64.exe" -accepteula -i "$dest\sysmonconfig-export.xml"
    }

    Write-Step 'Installing the Splunk Universal Forwarder'
    if (-not (Get-Service SplunkForwarder -ErrorAction SilentlyContinue)) {
        Write-Host 'Choose a password for the forwarder''s own admin account (8+ characters).'
        $pw = Read-Host 'Forwarder password' -AsSecureString
        $plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw))
        $msi = (Get-ChildItem "$dest\splunkforwarder-*.msi" | Select-Object -First 1).FullName
        $msiArgs = @('/i', "`"$msi`"", 'AGREETOLICENSE=Yes', "RECEIVING_INDEXER=$splunkHost",
                     'SPLUNKUSERNAME=admin', "SPLUNKPASSWORD=$plain", 'LAUNCHSPLUNK=1', 'SERVICESTARTTYPE=auto', '/quiet')
        $p = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
        $plain = $null
        if ($p.ExitCode -ne 0) { throw "Forwarder install failed, msiexec exit code $($p.ExitCode)" }
    }
    $uf = 'C:\Program Files\SplunkUniversalForwarder'
    @"
[default]
host = DC01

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
"@ | Set-Content "$uf\etc\system\local\inputs.conf" -Encoding ASCII
    # A domain controller has no local groups, so the low-privilege forwarder account
    # can't be put in "Event Log Readers" like on the Win10 VM. In this lab we simply
    # run the forwarder as LocalSystem so it can read the Security and Sysmon logs.
    sc.exe config SplunkForwarder obj= LocalSystem | Out-Null
    Start-Sleep 15   # the service is still starting right after the install
    Restart-Service SplunkForwarder -Force

    Write-Host "`nDONE. Domain: $domain  DC: DC01 ($labIP)" -ForegroundColor Green
    Get-Service Sysmon64, SplunkForwarder | Format-Table Name, Status -AutoSize
    Get-ADUser -Filter * -SearchBase $ou -Properties ServicePrincipalName | Format-Table SamAccountName, ServicePrincipalName -AutoSize
}
