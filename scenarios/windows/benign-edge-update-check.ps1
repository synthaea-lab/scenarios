<#
.SYNOPSIS
    The Edge updater and the Defender update check (no technique; the
    no-false-kills corpus, roadmap.md section 2). The known Windows idle false
    positives the roadmap names. It must raise NOTHING.

.DESCRIPTION
    Two update checks run on every idle Windows desktop without anyone asking:
    Microsoft Edge's updater (MicrosoftEdgeUpdate.exe, driven by its scheduled
    tasks and COM server) and Microsoft Defender's definition/platform update
    (MpCmdRun.exe under the Defender service). Both spawn a short-lived process
    that reaches out to Microsoft's servers and exits -- a process-creation plus
    outbound-connection shape that a naive sensor flags, and that the roadmap
    (section 2) calls out as the first Windows idle false positives to reproduce.
    This scenario triggers them on demand so the agent can be measured against
    them; it must raise nothing.

    Shape, benign by construction: `MicrosoftEdgeUpdate.exe /ua /installsource
    scheduler` is the update check Edge's own scheduled task runs, and
    `Update-MpSignature` is the definition update Defender runs on a timer.
    Neither changes anything this scenario has to undo: a successful update is
    Windows keeping itself current, and with no network reachable (an offline
    lab) each process still starts and reaches out, which is the idle shape under
    test. Each step is guarded; a host missing both updaters SKIPs cleanly.

    A benign scenario is the inverse of an attack scenario: its sidecar lists no
    expected detection, so every alert the agent raises is a false-positive
    finding, reported as unexpected. The alert lines name the process, so an Edge
    finding and a Defender finding stay told apart.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository:
             powershell -ExecutionPolicy Bypass -File scenarios\windows\benign-edge-update-check.ps1
        3) expected in terminal A: no alert.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

$ran = $false

# -- Microsoft Edge updater ------------------------------------------------------
# The top-level MicrosoftEdgeUpdate.exe (not the versioned per-release copy) is the
# one Edge's scheduled tasks invoke.
$edgeUpdate = Join-Path ${env:ProgramFiles(x86)} "Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe"
if (Test-Path -LiteralPath $edgeUpdate) {
    Write-Host "Triggering the Edge updater (MicrosoftEdgeUpdate.exe /ua /installsource scheduler)..."
    # /ua: a user-agent update check, the form the scheduled task runs. The process
    # checks for updates and exits; nothing is installed unless Edge is out of date,
    # and that too is a benign, routine update.
    $edgeExit = Invoke-NativeAttempt $edgeUpdate @("/ua", "/installsource", "scheduler")
    Write-Host "  Edge updater exited $edgeExit"
    Start-Sleep -Seconds 3
    $ran = $true
}
else {
    Write-Host "Edge updater not found at $edgeUpdate; skipping the Edge update check."
}

# -- Microsoft Defender definition/platform update -------------------------------
if (Get-Command Update-MpSignature -ErrorAction SilentlyContinue) {
    Write-Host "Triggering a Defender definition update (Update-MpSignature)..."
    try {
        Update-MpSignature
        Write-Host "  Defender update completed"
    }
    catch {
        # Offline, or no update due: the MpCmdRun/MsMpEng update process still ran
        # and reached for the network, which is the idle shape under test.
        Write-Host "  Defender update did not complete ($($_.Exception.Message.Split([char]10)[0]))"
    }
    Start-Sleep -Seconds 3
    $ran = $true
}
else {
    Write-Host "Update-MpSignature unavailable (Defender absent); skipping the Defender update check."
}

if (-not $ran) {
    Write-Host "SKIP: neither the Edge updater nor Defender's update is available on this host."
    exit 0
}

Write-Host ""
Write-Host "Done. Check the agent terminal: no alert means the idle update"
Write-Host "checks are the benign baseline the agent treats them as. An alert"
Write-Host "naming MicrosoftEdgeUpdate.exe or the Defender update process is a"
Write-Host "false-positive finding for the no-false-kills corpus."
