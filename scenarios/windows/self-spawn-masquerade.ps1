<#
.SYNOPSIS
    Self-spawn scenario for T1059: a dropped binary named after a browser, started in a burst.

.DESCRIPTION
    Assertion for "a dropped payload respawning in a burst is detected, even under a
    browser's name": the agent's SELF-SPAWN rule (check_self_spawn, crates/rules) alerts when
    one parent starts three children of one name within 30 s. Multi-process browsers do that
    on every launch, so a burst whose child and parent are both a browser at its trusted
    install path is excluded (agent#458). A payload borrowing the name msedge.exe from a
    temporary directory must not inherit that exclusion.

    Shape, in a work directory of its own under %TEMP%: a copy of the system's hostname.exe
    named msedge.exe, started three times in a row by this PowerShell. Each start prints the
    computer name and exits; the work directory is removed at the end.

    The script-host path of the rule (a shell looping powershell.exe) is already exercised by
    encoded-powershell; this one covers the other two: a child outside a trusted path, and a
    browser name at the wrong place.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository:
             powershell -ExecutionPolicy Bypass -File scenarios\windows\self-spawn-masquerade.ps1
        3) expected:
             T1059 -- pid=<third> comm=msedge.exe spawned 3x in 30s by ppid=<this PowerShell>
             T1059/T1036 -- Executable from AppData or Temp (Sigma susp_appdata_exec), once per start

    Not covered here: a payload that respawns itself (its own child, a chain of parents rather
    than one), and a burst spread over more than 30 s.

.LINK
    ATT&CK T1059 -- https://attack.mitre.org/techniques/T1059/
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

$Starts = 3
$Source = Join-Path $env:SystemRoot "System32\HOSTNAME.EXE"
if (-not (Test-Path -LiteralPath $Source)) { throw "$Source not found" }

$WorkDir = Join-Path $env:TEMP ("synthaea-scenario-self-spawn-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $WorkDir | Out-Null
try {
    $fakeBrowser = Join-Path $WorkDir "msedge.exe"
    Copy-Item -LiteralPath $Source -Destination $fakeBrowser
    Write-Host "  copied hostname.exe to $fakeBrowser"

    for ($start = 1; $start -le $Starts; $start++) {
        Invoke-Native $fakeBrowser
        Write-Host "  start ${start} of ${Starts}: $fakeBrowser ran and exited"
    }
}
finally {
    Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ""
Write-Host "Done. Check the agent terminal: one T1059 self-spawn alert for msedge.exe started from %TEMP%."
