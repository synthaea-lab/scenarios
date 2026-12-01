<#
.SYNOPSIS
    Ordinary scheduled-task administration (no technique; the no-false-kills
    corpus, roadmap.md section 2). It must raise NOTHING.

.DESCRIPTION
    Registering a task, running it once and removing it is routine Windows
    administration: a one-shot maintenance job, a deployment step, a login
    script an operator wires up by hand. It sits right next to the T1053.005
    attack surface -- a registered task is the same persistence primitive
    commodity droppers use -- which is exactly why it belongs in the
    no-false-kills corpus: the agent must tell the benign case apart from the
    malicious one and not alert on ordinary task management.

    Shape, benign and reversible by construction: one task that runs
    `cmd.exe /c exit` (does nothing, returns at once), registered with the
    built-in ScheduledTasks cmdlets (Register-ScheduledTask), run once with
    Start-ScheduledTask, then removed with Unregister-ScheduledTask in the
    cleanup block. The benign workload is the whole register / run / unregister
    lifecycle; what the task runs exits immediately, and nothing is left on the
    host.

    The cmdlets are used rather than schtasks.exe because the action carries an
    argument (`/c exit`): Windows PowerShell 5.1's native-argument quoting
    mangles an schtasks.exe `/TR "cmd.exe /c exit"` value (it splits on the
    space and the following `/SD` date is then rejected, lab fr/us 2026-12-01),
    while New-ScheduledTaskAction -Execute/-Argument passes the two apart. Both
    paths register the task the same way, so Windows writes the same creation
    event (Security 4698) either way.

    A benign scenario is the inverse of an attack scenario: its sidecar lists no
    expected detection, so every alert the agent raises is a false-positive
    finding, reported as unexpected. In particular, if the 4698 task-creation
    rule fires here it is a false positive on ordinary administration, which is
    the finding this scenario exists to surface.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository (as Administrator -- registering a
           system task and running it need it):
             powershell -ExecutionPolicy Bypass -File scenarios\windows\benign-scheduled-task.ps1
        3) expected in terminal A: no alert.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

Assert-Administrator "Run this scenario from an elevated PowerShell (registering a system scheduled task and running it need it)."

# A clearly named one-shot task whose action does nothing: cmd.exe /c exit runs
# and returns immediately, so running the task changes nothing on the host.
$TaskName = "SynthaeaBenignTask"

try {
    Write-Host "Registering a benign scheduled task ($TaskName -> cmd.exe /c exit)..."
    $action = New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c exit"
    # Registered with no trigger: a task that runs only on demand, which this
    # scenario does with Start-ScheduledTask. -Force overwrites a stale task from
    # a previous run. Limited run level: no privilege escalation.
    $principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -RunLevel Limited
    Register-ScheduledTask -TaskName $TaskName -Action $action -Principal $principal `
        -Description "Synthaea benign no-false-kills scenario; safe to delete." -Force | Out-Null

    Write-Host "Running the task once (Start-ScheduledTask)..."
    Start-ScheduledTask -TaskName $TaskName

    # Give the task engine a moment to start and finish cmd.exe before cleanup, so
    # the benign task-run process shape is observed in full.
    Start-Sleep -Seconds 3
    Write-Host "The task has run; the benign register/run lifecycle is complete."
}
finally {
    Write-Host ""
    Write-Host "Cleanup -- unregistering the scheduled task..."
    try {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction Stop
        Write-Host "  unregistered $TaskName (host restored)"
    }
    catch {
        Write-Warning "could not unregister $TaskName; remove it by hand: Unregister-ScheduledTask -TaskName '$TaskName' -Confirm:`$false"
    }
}

Write-Host ""
Write-Host "Done. Check the agent terminal: no alert means ordinary task"
Write-Host "management is the benign baseline the agent treats it as. A T1053.005"
Write-Host "alert here is a false positive on benign administration, a finding for"
Write-Host "the no-false-kills corpus."
