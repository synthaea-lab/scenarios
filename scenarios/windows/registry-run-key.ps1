<#
.SYNOPSIS
    Registry Run-key persistence scenario for T1547.001.

.DESCRIPTION
    Assertion for "a value written under a Run or RunOnce key is reported": the
    Kernel-Registry `SetValueKey` write the ETW sensor turns into a RegistrySet
    event, read by the agent's Run-key rule.

    A value under `...\CurrentVersion\Run` or `RunOnce` is a program Windows
    starts at the next logon (RunOnce: once). It is the most common persistence
    on Windows (T1547.001, Boot or Logon Autostart Execution: Registry Run Keys),
    and the commodity way to set one is `reg.exe add` or PowerShell's
    `New-ItemProperty`. Both are used here, as three writers would:

      1. `reg.exe add HKCU\...\Run`       (per-user, no elevation needed)
      2. `reg.exe add HKLM\...\RunOnce`   (machine-wide, Administrator)
      3. `New-ItemProperty HKCU:\...\Run` (PowerShell itself is the writer)

    A fourth write, under a key of the scenario's own that is not an autostart
    location, is the near miss: it must stay quiet.

    Benign and reversible by construction: every value names notepad.exe, under a
    clearly marked value name, and is deleted in the cleanup block seconds later,
    before any logon could read it. The scenario's own key is deleted too.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository (as Administrator -- HKLM needs it):
             powershell -ExecutionPolicy Bypass -File scenarios\windows\registry-run-key.ps1
        3) expected: one T1547.001 per Run or RunOnce write (three), none for the
           write under HKCU\Software\SynthaeaScenario.

    Windows 11 26300 delivers no value data in Kernel-Registry, so the rule can
    only see the key, the value name and the writer, never the command the value
    would start.

.LINK
    ATT&CK T1547.001 -- https://attack.mitre.org/techniques/T1547/001/
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

Assert-Administrator "Run this scenario from an elevated PowerShell (the HKLM RunOnce write needs it)."

$ValueName = "SynthaeaScenarioRunKey"
# Never started: every value is deleted before a logon could read it.
$Payload = "C:\Windows\System32\notepad.exe"

$UserRunKey = "HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
$MachineRunOnceKey = "HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce"
$UserRunKeyPowerShell = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
$PowerShellValueName = "${ValueName}PowerShell"
# Not an autostart location: the write that must stay quiet.
$NearMissKey = "HKCU\Software\SynthaeaScenario"

# Each write has its cleanup, run in the finally block only for the writes that happened.
$Cleanups = New-Object System.Collections.Generic.List[scriptblock]

function Add-RegistryValue {
    param(
        [Parameter(Mandatory)][string]$Key,
        [Parameter(Mandatory)][string]$Name
    )
    Invoke-Native reg.exe @("add", $Key, "/v", $Name, "/t", "REG_SZ", "/d", $Payload, "/f")
    Write-Host "  reg.exe add $Key /v $Name"
}

try {
    Add-RegistryValue -Key $UserRunKey -Name $ValueName
    $Cleanups.Add({ Invoke-NativeCleanup "$UserRunKey\$ValueName" reg.exe @("delete", $UserRunKey, "/v", $ValueName, "/f") })
    Start-Sleep -Seconds 1

    Add-RegistryValue -Key $MachineRunOnceKey -Name $ValueName
    $Cleanups.Add({ Invoke-NativeCleanup "$MachineRunOnceKey\$ValueName" reg.exe @("delete", $MachineRunOnceKey, "/v", $ValueName, "/f") })
    Start-Sleep -Seconds 1

    New-ItemProperty -Path $UserRunKeyPowerShell -Name $PowerShellValueName -PropertyType String -Value $Payload -Force | Out-Null
    $Cleanups.Add({ Invoke-NativeCleanup "$UserRunKey\$PowerShellValueName" reg.exe @("delete", $UserRunKey, "/v", $PowerShellValueName, "/f") })
    Write-Host "  New-ItemProperty $UserRunKeyPowerShell -Name $PowerShellValueName"
    Start-Sleep -Seconds 1

    Add-RegistryValue -Key $NearMissKey -Name $ValueName
    $Cleanups.Add({ Invoke-NativeCleanup $NearMissKey reg.exe @("delete", $NearMissKey, "/f") })

    # Let the ETW session deliver the last writes before the deletes.
    Start-Sleep -Seconds 3
}
finally {
    Write-Host ""
    Write-Host "Cleanup -- deleting the values..."
    foreach ($cleanup in $Cleanups) {
        & $cleanup
    }
}

Write-Host ""
Write-Host "Done. Check the agent terminal: three T1547.001, one per Run or RunOnce write,"
Write-Host "and nothing for $NearMissKey."
