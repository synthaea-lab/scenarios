<#
.SYNOPSIS
    The service registry permissions weakness scenario (T1574.011).

.DESCRIPTION
    Assertion for "a service's program, failure command or DLL written straight into
    its registry key is reported": the Kernel-Registry `SetValueKey` writes the ETW
    sensor turns into RegistrySet events, read by the agent's registry autostart rule.
    A write that goes around the Service Control Manager leaves no service event
    (7045 reports a new service only), so the registry write is the one trace.

    Two existing values are rewritten with their own data and kind (the write is the
    act, nothing changes), and one value of the scenario's own is created and deleted
    seconds later; the Spooler is not restarted, so nothing reads it:

      - the Spooler's `ImagePath`                                  (T1574.011)
      - the ActiveX Installer's (AxInstSV) `Parameters\ServiceDll` (T1574.011)
      - a `FailureCommand` on the Spooler, naming an absent file   (T1574.011)

    Two writes must stay quiet: the Spooler's `DisplayName` and `Start`, values of a
    service's key that start nothing.

    All writes are made from this PowerShell process through the .NET registry API,
    so the writer is powershell.exe and no child process is started.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository (as Administrator -- HKLM needs it):
             powershell -ExecutionPolicy Bypass -File scenarios\windows\service-registry-hijack.ps1
        3) expected: T1574.011 x3, and nothing for DisplayName or Start.

.LINK
    ATT&CK T1574.011 -- https://attack.mitre.org/techniques/T1574/011/
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

Assert-Administrator "Run this scenario from an elevated PowerShell (the HKLM writes need it)."

$Machine = [Microsoft.Win32.Registry]::LocalMachine
$Services = "SYSTEM\CurrentControlSet\Services"
$SpoolerKey = "$Services\Spooler"
$AbsentCommand = "C:\synthaea-scenario-absent\on-failure.exe"

Assert-ScenarioValueAbsent $Machine $SpoolerKey "FailureCommand"

$failureCommandCreated = $false
try {
    Write-SameValue $Machine $SpoolerKey "ImagePath"
    Write-SameValue $Machine "$Services\AxInstSV\Parameters" "ServiceDll"
    New-ScenarioValue $Machine $SpoolerKey "FailureCommand" $AbsentCommand
    $failureCommandCreated = $true
    Start-Sleep -Seconds 1

    Write-SameValue $Machine $SpoolerKey "DisplayName"
    Write-SameValue $Machine $SpoolerKey "Start"

    # Let the ETW session deliver the last writes before the delete.
    Start-Sleep -Seconds 3
}
finally {
    if ($failureCommandCreated) {
        Write-Host ""
        Write-Host "Cleanup -- deleting the scenario's own value..."
        Remove-ScenarioValue $Machine $SpoolerKey "FailureCommand"
    }
}

Write-Host ""
Write-Host "Done. Check the agent terminal: T1574.011 x3, and nothing for DisplayName or Start."
