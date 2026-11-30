<#
.SYNOPSIS
    Microsoft Defender exclusion scenario for T1562.001.

.DESCRIPTION
    Assertion for "adding a Microsoft Defender path exclusion is reported": the
    agent's Defender rule (crates/rules/src/defender.rs) over the Defender
    Operational channel event 5007 (a protection setting changed), normalized by
    the Event Log sensor (crates/sensors/windows/eventlog/src/targets/defender.rs).

    Excluding a path tells Defender to stop scanning it -- the classic way to let
    a dropped payload live (T1562.001, Impair Defenses). Defender logs the change
    to its own Operational channel whether or not the attacker cleaned up
    elsewhere, so the agent sees it without reading the command line.

    Shape, benign and reversible by construction: one `Set-MpPreference
    -ExclusionPath` of a single, clearly marked path that does not exist and that
    nothing is written to, then `Remove-MpPreference -ExclusionPath` of the same
    path in the cleanup block. The exclusion exists only for the seconds between,
    and the removal restores Defender's configuration exactly. No file is created,
    nothing is hidden, and the protection change is undone before the script exits.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository (as Administrator):
             powershell -ExecutionPolicy Bypass -File scenarios\defender-exclusion-add.ps1
        3) expected: one alert for the added exclusion --
             T1562.001 -- Microsoft Defender exclusion added (Paths): <marked path>

    The removal is quiet: the Defender rule reports an exclusion added, not one
    removed (defender.rs). If Tamper Protection refuses the change the cmdlet
    fails; the scenario reports that and exits, because the exclusion it asserts
    was never recorded.

.LINK
    ATT&CK T1562.001 -- https://attack.mitre.org/techniques/T1562/001/
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

Assert-Administrator "Run this scenario from an elevated PowerShell (Set-MpPreference and the Defender Operational log need it)."

if (-not (Get-Command Set-MpPreference -ErrorAction SilentlyContinue)) {
    throw "Set-MpPreference is unavailable: Microsoft Defender is not present on this host."
}

# A single, clearly marked path that does not exist. A non-existent path is a
# valid exclusion and keeps the scenario from touching any real location; the
# name says what put it there.
$MarkedPath = "C:\SynthaeaScenario\defender-exclusion-add-marker"

try {
    Set-MpPreference -ExclusionPath $MarkedPath
    Write-Host "  added Defender path exclusion: $MarkedPath"
}
catch {
    throw "Set-MpPreference -ExclusionPath was refused (Tamper Protection or policy?): $($_.Exception.Message)"
}

try {
    Write-Host "  exclusion is in place; the agent should now report T1562.001"
    # Let the Defender Operational 5007 land and the Event Log sensor poll it
    # before the removal, so the add is observed as its own event.
    Start-Sleep -Seconds 3
}
finally {
    try {
        Remove-MpPreference -ExclusionPath $MarkedPath
        Write-Host "  removed Defender path exclusion: $MarkedPath (configuration restored)"
    }
    catch {
        Write-Warning "could not remove the Defender exclusion $MarkedPath; remove it by hand: Remove-MpPreference -ExclusionPath '$MarkedPath'"
    }
}

Write-Host ""
Write-Host "Done. Check the agent terminal: one T1562.001 for the added exclusion."
Write-Host "The removal is quiet by design (the Defender rule reports adds, not removals)."
