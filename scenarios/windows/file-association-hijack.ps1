<#
.SYNOPSIS
    The file association hijack scenario (T1546.001).

.DESCRIPTION
    Assertion for "a verb's command registered in the user's own classes, which
    Explorer prefers to the machine's, is reported": the Kernel-Registry
    `SetValueKey` writes the ETW sensor turns into RegistrySet events, read by
    the agent's registry autostart rule.

    When a file is opened, Explorer looks its type up in
    HKCU\Software\Classes first, and only then in HKLM. A verb's command
    registered there by the user, with no elevation, runs in place of the
    machine's every time a file of that type is opened. The scenario registers,
    for a marked file type of its own, the two values that make a verb start
    something:

      - shell\open\command (Default), the command line run   (T1546.001)
      - shell\edit\command DelegateExecute, the COM class run (T1546.001)

    Three writes must stay quiet: the extension's (Default), which only names
    the type; the type's DefaultIcon; and a verb's command registered in HKLM,
    where every installer registers its file types.

    The file type is the scenario's own (no file of it exists) and its commands
    name a file that does not exist, so nothing ever runs; every key is deleted
    seconds later. The user's real associations are never touched. All writes
    are made from this PowerShell process through the .NET registry API, so the
    writer is powershell.exe and no child process is started.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository (as Administrator -- HKLM needs it):
             powershell -ExecutionPolicy Bypass -File scenarios\windows\file-association-hijack.ps1
        3) expected: two T1546.001 alerts, nothing for the three quiet writes.

.LINK
    ATT&CK T1546.001 -- https://attack.mitre.org/techniques/T1546/001/
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

Assert-Administrator "Run this scenario from an elevated PowerShell (the HKLM write needs it)."

$Machine = [Microsoft.Win32.Registry]::LocalMachine
$User = [Microsoft.Win32.Registry]::CurrentUser
$Extension = "SOFTWARE\Classes\.synthaeascenario"
$FileType = "SOFTWARE\Classes\Synthaea.ScenarioFile"
$MachineFileType = "SOFTWARE\Classes\Synthaea.ScenarioMachineFile"
$AbsentCommand = '"C:\synthaea-scenario-absent\payload.exe" "%1"'

# Each created key has its cleanup, run in the finally block only for those created.
$Cleanups = New-Object System.Collections.Generic.List[scriptblock]

foreach ($ownKey in @($Extension, $FileType)) {
    Assert-ScenarioKeyAbsent $User $ownKey
}
Assert-ScenarioKeyAbsent $Machine $MachineFileType

try {
    New-ScenarioValue $User $Extension "" "Synthaea.ScenarioFile"
    $Cleanups.Add({ Remove-ScenarioKey $User $Extension })
    New-ScenarioValue $User "$FileType\DefaultIcon" "" "C:\synthaea-scenario-absent\payload.exe,0"
    $Cleanups.Add({ Remove-ScenarioKey $User $FileType })
    New-ScenarioValue $User "$FileType\shell\open\command" "" $AbsentCommand
    Start-Sleep -Seconds 1

    New-ScenarioValue $User "$FileType\shell\edit\command" "DelegateExecute" "{5A7F1E52-0D1B-4C59-9E1D-5C3E1A0B7E18}"
    Start-Sleep -Seconds 1

    New-ScenarioValue $Machine "$MachineFileType\shell\open\command" "" $AbsentCommand
    $Cleanups.Add({ Remove-ScenarioKey $Machine $MachineFileType })

    # Let the ETW session deliver the last writes before the deletes.
    Start-Sleep -Seconds 3
}
finally {
    Write-Host ""
    Write-Host "Cleanup -- deleting the scenario's own file types..."
    foreach ($cleanup in $Cleanups) {
        & $cleanup
    }
}

Write-Host ""
Write-Host "Done. Check the agent terminal: two T1546.001 alerts (open command,"
Write-Host "edit DelegateExecute), nothing for the extension, the DefaultIcon"
Write-Host "or the HKLM registration."
