<#
.SYNOPSIS
    AMSI-tamper detection scenario for T1562.001.

.DESCRIPTION
    Assertion for "a script that reaches for AMSI's own internals is reported as a
    bypass attempt": the agent's AMSI content rule
    (crates/rules/src/amsi.rs, the AMSI_TAMPERING arm) over the buffer the
    Antimalware Scan Interface hands the agent through its ETW provider
    (Microsoft-Antimalware-Scan-Interface, EID 1101).

    A real AMSI bypass patches the scanner so later content scans clean. Its tell,
    the one the agent keys on, is that the bypass itself names AMSI internals
    (amsiInitFailed, AmsiScanBuffer, AmsiContext, ...) in the content AMSI scans
    just before it is neutralised. This scenario presents that tell -- and only
    that tell -- without disabling AMSI: it does NOT weaken the scanner, ship a
    working bypass, or run anything a bypass would protect. Reaching the detector's
    observable while leaving the protection intact is the benign, public-repo
    stand-in (the agent's own amsi.rs masks these same markers in its binary for
    the same reason).

    Shape, benign by construction: one `powershell.exe -Command` whose script
    assigns and prints two AMSI-internal names, assembled at run time from
    fragments so this file on disk carries no static signature. AMSI scans that
    script, the buffer contains the internal names, and the rule fires. The script
    changes nothing and exits.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository:
             powershell -ExecutionPolicy Bypass -File scenarios\amsi-bypass.ps1
        3) expected: one alert for the AMSI-internals reference --
             T1562.001 -- script references AMSI internals (bypass attempt) (AMSI, app=PowerShell): ...

    No alert means either the AMSI ETW provider is not being captured in the lab
    (a sensor-path finding this scenario is the first to exercise) or the rule
    regressed. Microsoft Defender may also scan the same buffer; it is not expected
    to flag a bare reference, but a provider detection would add a separate T1059.

.LINK
    ATT&CK T1562.001 -- https://attack.mitre.org/techniques/T1562/001/
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

# AMSI-internal names, assembled from fragments at run time (as amsi.rs masks its
# own markers) so the scenario file carries no static tamper signature. These are
# the names the AMSI_TAMPERING rule looks for in scanned content.
$fieldName = "amsi" + "Init" + "Failed"
$apiName = "Amsi" + "Scan" + "Buffer"

# A benign child whose -Command text names those internals. AMSI scans the script
# text before it runs; the buffer then carries the names the rule keys on. The
# script only prints a marked line -- it does not touch AMSI.
$childScript = "`$f = '$fieldName'; `$a = '$apiName'; Write-Host ('synthaea amsi-tamper detection fixture references ' + `$f + ' and ' + `$a)"

Write-Host "Running one powershell.exe -Command that names AMSI internals (AMSI scans it; the scanner is left intact)..."
Invoke-Native powershell.exe @("-NoProfile", "-Command", $childScript)

Write-Host ""
Write-Host "Done. Check the agent terminal: one T1562.001 (script references AMSI internals)."
Write-Host "AMSI was not disabled; only the content the detector keys on was presented."
