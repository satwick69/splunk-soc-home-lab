# Run as Administrator, then restart. Turns Hyper-V and Memory Integrity back on
# (original values before the lab: hypervisorlaunchtype auto, HVCI Enabled=1, EnableVirtualizationBasedSecurity=1).
$log = 'D:\SOC-Lab\hyperv-change.log'
"=== $(Get-Date) undo ===" | Out-File $log -Append -Encoding utf8
bcdedit /set hypervisorlaunchtype auto 2>&1 | Out-File $log -Append -Encoding utf8
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' -Name Enabled -Value 1 -Type DWord
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard' -Name EnableVirtualizationBasedSecurity -Value 1 -Type DWord
"done: hypervisorlaunchtype=auto, HVCI Enabled=1, EnableVirtualizationBasedSecurity=1" | Out-File $log -Append -Encoding utf8
