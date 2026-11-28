<#
.SYNOPSIS
    Credential-hive save detection scenario for T1003.002 / T1003.004.

.DESCRIPTION
    Assertion for "saving the SAM, SECURITY or SYSTEM registry hive to a file is
    detected from the command line": the Sigma rule
    sigma/windows/registry_credential_hive_save.yml matches `reg.exe save HKLM\<hive>`.

    Shape: `reg.exe save` of each of the three hives, the way secretsdump-style tooling
    stages them, but to a file in a directory that does not exist. reg.exe refuses, so no
    hive is ever written: the command line is what the rule reads, and it is the same.
    Benign by construction.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository (as Administrator):
             powershell -ExecutionPolicy Bypass -File scenarios\credential-hive-save.ps1
        3) expected: one alert per hive --
             T1003.002/T1003.004 -- Registry credential hives saved to files

    The script fails if reg.exe succeeds: that would mean a hive was written.

    Microsoft Defender may refuse to start reg.exe for a hive (it did for SAM or SECURITY
    in 7 lab runs of 10). The refused start is still reported by the agent, command line
    included, so the alert count is the same.

.LINK
    ATT&CK T1003.002 -- https://attack.mitre.org/techniques/T1003/002/
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

Assert-Administrator "Run this scenario from an elevated PowerShell."

# A directory that does not exist, so `reg save` has nowhere to write.
$Nowhere = Join-Path $env:SystemDrive ("synthaea-no-such-dir-" + [guid]::NewGuid().ToString("N"))
if (Test-Path -LiteralPath $Nowhere) { throw "$Nowhere exists: refusing to run" }

foreach ($hive in @("SAM", "SECURITY", "SYSTEM")) {
    $target = Join-Path $Nowhere "$hive.save"
    $exit = Invoke-NativeAttempt reg.exe @("save", "HKLM\$hive", $target)
    if ($exit -eq 0 -or (Test-Path -LiteralPath $target)) {
        throw "reg.exe saved HKLM\$hive to $target, which must not happen: remove that file"
    }
    Write-Host "  reg save HKLM\$hive refused ($exit), as intended"
    Start-Sleep -Seconds 1
}

Write-Host ""
Write-Host "Done. Check the agent terminal: one T1003.002/T1003.004 alert per hive."
