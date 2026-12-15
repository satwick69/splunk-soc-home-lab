# Run as Administrator. Turns off Hyper-V and Memory Integrity so VirtualBox runs at full speed.
# Undo with D:\SOC-Lab\undo-hyperv.ps1, then restart.
$log = 'D:\SOC-Lab\hyperv-change.log'
"=== $(Get-Date) disable ===" | Out-File $log -Append -Encoding utf8
bcdedit /set hypervisorlaunchtype off 2>&1 | Out-File $log -Append -Encoding utf8
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' -Name Enabled -Value 0 -Type DWord
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard' -Name EnableVirtualizationBasedSecurity -Value 0 -Type DWord
"done: hypervisorlaunchtype=off, HVCI Enabled=0, EnableVirtualizationBasedSecurity=0" | Out-File $log -Append -Encoding utf8
