<#
.SYNOPSIS
    Inhibit-system-recovery detection scenario for T1490.

.DESCRIPTION
    Assertion for "deleting shadow copies is detected from the command line": the agent's
    `check_recovery_inhibit` rule matches `vssadmin delete shadows`.

    Shape: `vssadmin.exe delete shadows` aimed at one shadow copy by an identifier that no
    shadow copy has (all zeroes). vssadmin finds nothing and deletes nothing: ransomware
    runs the same command with /all. Benign by construction.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository (as Administrator -- vssadmin requires it):
             powershell -ExecutionPolicy Bypass -File scenarios\recovery-inhibit.ps1
        3) expected: one alert per iteration --
             T1490 -- ... shadow-copy deletion ...

.LINK
    ATT&CK T1490 -- https://attack.mitre.org/techniques/T1490/
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 100)][int]$Iterations = 3
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

Assert-Administrator "Run this scenario from an elevated PowerShell."

# No shadow copy has this identifier, so there is nothing for vssadmin to delete.
$NoSuchShadow = "{00000000-0000-0000-0000-000000000000}"

for ($i = 1; $i -le $Iterations; $i++) {
    $exit = Invoke-NativeAttempt vssadmin.exe @("delete", "shadows", "/shadow=$NoSuchShadow", "/quiet")
    Write-Host "  iteration $i done (vssadmin exit code $exit, nothing deleted)"
    Start-Sleep -Seconds 1
}

Write-Host ""
Write-Host "Done. Check the agent terminal: one T1490 alert per iteration."
