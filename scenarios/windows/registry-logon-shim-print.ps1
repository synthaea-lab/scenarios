<#
.SYNOPSIS
    The logon script, print processor, application shim and Startup folder location
    scenario (T1037.001, T1547.012, T1546.011, T1547.001).

.DESCRIPTION
    Assertion for "a value written where Windows reads a script, a DLL, a shim
    database or the Startup folder from is reported": the Kernel-Registry
    `SetValueKey` writes the ETW sensor turns into RegistrySet events, read by the
    agent's registry autostart rule.

    Where a location is a value or subkey of its own, the scenario creates it under
    a marked name, pointing at a file that does not exist, and deletes it seconds
    later; nothing reads them before the next logon, spooler start or launch of a
    program that does not exist:

      - HKCU Environment `UserInitMprLogonScript`             (T1037.001)
      - a print processor's `Driver`                          (T1547.012)
      - an installed shim database's `DatabasePath`           (T1546.011)
      - a per-program shim (`AppCompatFlags\Custom\<exe>`)    (T1546.011)

    The Startup folder locations are rewritten with their own data and kind (the
    write is the act, nothing changes):

      - HKCU User Shell Folders `Startup`                     (T1547.001)
      - HKLM User Shell Folders `Common Startup`              (T1547.001)

    Two writes must stay quiet: a variable of the scenario's own in HKCU
    Environment, and the user's `Personal` folder location rewritten.

    All writes are made from this PowerShell process through the .NET registry API,
    so the writer is powershell.exe and no child process is started.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository (as Administrator -- HKLM needs it):
             powershell -ExecutionPolicy Bypass -File scenarios\windows\registry-logon-shim-print.ps1
        3) expected: T1037.001 x1, T1547.012 x1, T1546.011 x2, T1547.001 x2, and
           nothing for the two writes that must stay quiet.

.LINK
    ATT&CK T1037.001 -- https://attack.mitre.org/techniques/T1037/001/
    ATT&CK T1547.012 -- https://attack.mitre.org/techniques/T1547/012/
    ATT&CK T1546.011 -- https://attack.mitre.org/techniques/T1546/011/
    ATT&CK T1547.001 -- https://attack.mitre.org/techniques/T1547/001/
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

Assert-Administrator "Run this scenario from an elevated PowerShell (the HKLM writes need it)."

$ScenarioName = "SynthaeaScenario"
$ScenarioDatabase = "{5A7F1E52-0D1B-4C59-9E1D-5C3E1A0B7E21}"
$AbsentProgram = "synthaea-scenario-absent.exe"
$AbsentDirectory = "C:\synthaea-scenario-absent"

# Each created key or value has its cleanup, run in the finally block only for those created.
$Cleanups = New-Object System.Collections.Generic.List[scriptblock]

$Machine = [Microsoft.Win32.Registry]::LocalMachine
$User = [Microsoft.Win32.Registry]::CurrentUser
$EnvironmentKey = "Environment"
$AppCompatFlags = "SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags"
$PrintProcessorKey = "SYSTEM\CurrentControlSet\Control\Print\Environments\Windows x64\Print Processors\$ScenarioName"
$InstalledDatabaseKey = "$AppCompatFlags\InstalledSDB\$ScenarioDatabase"
$ProgramShimKey = "$AppCompatFlags\Custom\$AbsentProgram"
$ShellFolders = "Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"

function Assert-ScenarioValueAbsent {
    param(
        [Parameter(Mandatory)][Microsoft.Win32.RegistryKey]$Hive,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name
    )
    $key = $Hive.OpenSubKey($Path)
    if ($null -eq $key) { return }
    try {
        if ($null -ne $key.GetValue($Name)) {
            throw "$($Hive.Name)\$Path\$Name already exists: refusing to touch a value this scenario did not create."
        }
    }
    finally {
        $key.Close()
    }
}

foreach ($ownKey in @($PrintProcessorKey, $InstalledDatabaseKey, $ProgramShimKey)) {
    Assert-ScenarioKeyAbsent $Machine $ownKey
}
foreach ($ownValue in @("UserInitMprLogonScript", $ScenarioName)) {
    Assert-ScenarioValueAbsent $User $EnvironmentKey $ownValue
}

try {
    New-ScenarioValue $User $EnvironmentKey "UserInitMprLogonScript" "$AbsentDirectory\logon.cmd"
    $Cleanups.Add({ Remove-ScenarioValue $User $EnvironmentKey "UserInitMprLogonScript" })
    New-ScenarioValue $Machine $PrintProcessorKey "Driver" "$AbsentDirectory\payload.dll"
    $Cleanups.Add({ Remove-ScenarioKey $Machine $PrintProcessorKey })
    New-ScenarioValue $Machine $InstalledDatabaseKey "DatabasePath" "$AbsentDirectory\$ScenarioDatabase.sdb"
    $Cleanups.Add({ Remove-ScenarioKey $Machine $InstalledDatabaseKey })
    New-ScenarioValue $Machine $ProgramShimKey "$ScenarioDatabase.sdb" "installed"
    $Cleanups.Add({ Remove-ScenarioKey $Machine $ProgramShimKey })
    Start-Sleep -Seconds 1

    Write-SameValue $User $ShellFolders "Startup"
    Write-SameValue $Machine "SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" "Common Startup"
    Start-Sleep -Seconds 1

    New-ScenarioValue $User $EnvironmentKey $ScenarioName "near miss"
    $Cleanups.Add({ Remove-ScenarioValue $User $EnvironmentKey $ScenarioName })
    Write-SameValue $User $ShellFolders "Personal"

    # Let the ETW session deliver the last writes before the deletes.
    Start-Sleep -Seconds 3
}
finally {
    Write-Host ""
    Write-Host "Cleanup -- deleting the scenario's own keys and values..."
    foreach ($cleanup in $Cleanups) {
        & $cleanup
    }
}

Write-Host ""
Write-Host "Done. Check the agent terminal: T1037.001 x1, T1547.012 x1, T1546.011 x2,"
Write-Host "T1547.001 x2, and nothing for the Environment variable or Personal."
