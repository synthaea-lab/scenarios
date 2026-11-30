<#
.SYNOPSIS
    PowerShell engine-downgrade scenario for T1059.001 (evasion via a down-level
    engine).

.DESCRIPTION
    Assertion for "requesting the PowerShell v2 engine does not evade the agent's
    encoded-command detection, because that detection reads the kernel
    command line, not an in-engine source".

    `powershell.exe -version 2` asks for the Windows PowerShell 2.0 engine, which
    predates AMSI and script-block logging: on a host where the optional feature
    is installed, content runs without those in-engine telemetry sources, a
    classic down-level evasion. The agent's `check_encoded_powershell` rule and
    the `powershell_encoded` Sigma rule read the process-creation command line
    from the kernel provider (crates/sensors/windows/etw/src/providers.rs), which
    carries `-version 2 -EncodedCommand ...` whether or not the v2 engine is
    present, so the encoded invocation must still be detected.

    Shape, benign by construction: three `powershell.exe -version 2
    -EncodedCommand <payload>` invocations, the payload decoding to
    `Write-Host hello`. Whether the v2 engine loads (payload runs, no AMSI) or is
    absent (the engine refuses to start), the process is created with its command
    line and that is what the detection reads. Nothing destructive runs.

    The attempt is launched with Invoke-NativeAttempt, not Invoke-Native: a
    missing v2 feature makes the engine exit non-zero, which is an expected
    outcome here, not a scenario failure. The command line is the point.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository:
             powershell -ExecutionPolicy Bypass -File scenarios\powershell-v2-downgrade.ps1
        3) expected: each invocation is detected --
             T1059.001 -- powershell.exe ... -EncodedCommand ...
             T1059.001/T1027 -- PowerShell Base64-encoded command (Sigma)
           and one T1059 self-spawn for the third child.

    GAP it documents: the `-version 2` downgrade flag has no detection of its own
    (no built-in rule, no Sigma content keys on it). The evasion is caught only
    because the encoded payload keeps it in range of the encoded-command rule; a
    down-level engine running a non-encoded command would carry no token either
    rule matches. A Sigma rule on `powershell(.exe) -version 2` is the recommended
    follow-up.

.LINK
    ATT&CK T1059.001 -- https://attack.mitre.org/techniques/T1059/001/
    ATT&CK T1562.006 -- https://attack.mitre.org/techniques/T1562/006/
#>
[CmdletBinding()]
param(
    # Three keeps the default aligned with encoded-powershell and reaches the
    # self-spawn threshold (SELF_SPAWN_THRESHOLD = 3).
    [ValidateRange(1, 100)][int]$Iterations = 3
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

# "Write-Host hello" as UTF-16LE base64 (identical payload to encoded-powershell.ps1).
$Payload = "VwByAGkAdABlAC0ASABvAHMAdAAgAGgAZQBsAGwAbwA="

Write-Host "Running $Iterations powershell.exe -version 2 -EncodedCommand invocations..."
for ($i = 1; $i -le $Iterations; $i++) {
    $code = Invoke-NativeAttempt powershell.exe @("-version", "2", "-EncodedCommand", $Payload)
    Write-Host "  iteration ${i}: powershell.exe -version 2 exited with [$code] (a non-zero code means the v2 engine is absent; the command line was still created)"
    Start-Sleep -Seconds 1
}

Write-Host ""
Write-Host "Done. Check the agent terminal: one T1059.001 (and Sigma T1059.001/T1027)"
Write-Host "per invocation, plus one T1059 self-spawn. The down-level engine request does"
Write-Host "not evade the kernel command-line detection."
