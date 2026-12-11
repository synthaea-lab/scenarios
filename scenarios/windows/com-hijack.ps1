<#
.SYNOPSIS
    The COM hijacking scenario (T1546.015).

.DESCRIPTION
    Assertion for "a COM class registered in the user's own hive, the per-user
    registration Windows prefers to the machine's, is reported": the
    Kernel-Registry `SetValueKey` writes the ETW sensor turns into RegistrySet
    events, read by the agent's registry autostart rule.

    A COM client asks for a class by its CLSID; Windows looks it up in
    HKCU\Software\Classes first, and only then in HKLM. A server registered
    there by the user, with no elevation, is loaded into every process of that
    user that creates the class, in place of the machine's. The scenario
    registers, under a marked CLSID of its own, the three values that make a
    class load a program:

      - InprocServer32 (Default), the DLL loaded in the client   (T1546.015)
      - LocalServer32 (Default), the program started for it      (T1546.015)
      - TreatAs (Default), a class redirected to another one     (T1546.015)

    Three writes must stay quiet: the class's own (Default), its display name;
    InprocServer32's ThreadingModel; and an InprocServer32 registered in HKLM,
    where every installer registers its classes.

    The scenario's classes are its own and point at files that do not exist, so
    no client ever creates them; every key is deleted seconds later. All writes
    are made from this PowerShell process through the .NET registry API, so the
    writer is powershell.exe and no child process is started.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository (as Administrator -- HKLM needs it):
             powershell -ExecutionPolicy Bypass -File scenarios\windows\com-hijack.ps1
        3) expected: three T1546.015 alerts, nothing for the three quiet writes.

.LINK
    ATT&CK T1546.015 -- https://attack.mitre.org/techniques/T1546/015/
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

Assert-Administrator "Run this scenario from an elevated PowerShell (the HKLM write needs it)."

$Machine = [Microsoft.Win32.Registry]::LocalMachine
$User = [Microsoft.Win32.Registry]::CurrentUser
$ServerClass = "SOFTWARE\Classes\CLSID\{5A7F1E52-0D1B-4C59-9E1D-5C3E1A0B7E15}"
$RedirectedClass = "SOFTWARE\Classes\CLSID\{5A7F1E52-0D1B-4C59-9E1D-5C3E1A0B7E16}"
$MachineClass = "SOFTWARE\Classes\CLSID\{5A7F1E52-0D1B-4C59-9E1D-5C3E1A0B7E17}"

# Each created key has its cleanup, run in the finally block only for those created.
$Cleanups = New-Object System.Collections.Generic.List[scriptblock]

foreach ($ownKey in @($ServerClass, $RedirectedClass)) {
    Assert-ScenarioKeyAbsent $User $ownKey
}
Assert-ScenarioKeyAbsent $Machine $MachineClass

try {
    New-ScenarioValue $User $ServerClass "" "Synthaea scenario class"
    $Cleanups.Add({ Remove-ScenarioKey $User $ServerClass })
    New-ScenarioValue $User "$ServerClass\InprocServer32" "" "C:\synthaea-scenario-absent\payload.dll"
    New-ScenarioValue $User "$ServerClass\InprocServer32" "ThreadingModel" "Apartment"
    New-ScenarioValue $User "$ServerClass\LocalServer32" "" "C:\synthaea-scenario-absent\payload.exe"
    Start-Sleep -Seconds 1

    New-ScenarioValue $User "$RedirectedClass\TreatAs" "" "{5A7F1E52-0D1B-4C59-9E1D-5C3E1A0B7E15}"
    $Cleanups.Add({ Remove-ScenarioKey $User $RedirectedClass })
    Start-Sleep -Seconds 1

    New-ScenarioValue $Machine "$MachineClass\InprocServer32" "" "C:\synthaea-scenario-absent\payload.dll"
    $Cleanups.Add({ Remove-ScenarioKey $Machine $MachineClass })

    # Let the ETW session deliver the last writes before the deletes.
    Start-Sleep -Seconds 3
}
finally {
    Write-Host ""
    Write-Host "Cleanup -- deleting the scenario's own classes..."
    foreach ($cleanup in $Cleanups) {
        & $cleanup
    }
}

Write-Host ""
Write-Host "Done. Check the agent terminal: three T1546.015 alerts (InprocServer32,"
Write-Host "LocalServer32, TreatAs), nothing for the display name, the ThreadingModel"
Write-Host "or the HKLM registration."
