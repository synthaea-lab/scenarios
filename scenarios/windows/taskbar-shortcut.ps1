<#
.SYNOPSIS
    The pinned shortcut scenario (T1547.009).

.DESCRIPTION
    Assertion for "a shortcut written among the user's pinned programs by
    anything but Explorer is reported": the Kernel-File creates the ETW sensor
    turns into FileOpen events, read by the agent's TASKBAR-SHORTCUT rule.

    Explorer keeps the user's pins as shortcuts under
    %APPDATA%\Microsoft\Internet Explorer\Quick Launch\User Pinned\<place>\,
    and the user starts what one names every time they click it. Rewritten to
    start a payload, a pin persists with no registry write and no elevation.
    The scenario writes, under a marked name, the two places it reads:

      - User Pinned\TaskBar\SynthaeaScenario.lnk, written, then rewritten
        with another target as a modification would          (T1547.009)
      - Quick Launch\SynthaeaScenario.lnk                     (T1547.009)

    Two shortcuts must stay quiet: one on the user's Desktop and one in the
    Start Menu's Programs, where every installer creates its own.

    A shortcut file alone does not pin anything (Explorer records its pins in
    its own registry state), so the taskbar does not change; every shortcut
    names a file that does not exist and is deleted seconds later. The user's
    real pins are never touched. All writes are made from this PowerShell
    process through WScript.Shell, the shell's own shortcut save.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository:
             powershell -ExecutionPolicy Bypass -File scenarios\windows\taskbar-shortcut.ps1
        3) expected: two T1547.009 alerts, nothing for the Desktop or Programs
           shortcuts.

.LINK
    ATT&CK T1547.009 -- https://attack.mitre.org/techniques/T1547/009/
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

$Name = "SynthaeaScenario"
$AbsentProgram = "C:\synthaea-scenario-absent\payload.exe"
$AbsentOtherProgram = "C:\synthaea-scenario-absent\other-payload.exe"
$QuickLaunch = Join-Path ([Environment]::GetFolderPath("ApplicationData")) "Microsoft\Internet Explorer\Quick Launch"
$TaskbarPins = Join-Path $QuickLaunch "User Pinned\TaskBar"
$TaskbarShortcut = Join-Path $TaskbarPins "$Name.lnk"
$QuickLaunchShortcut = Join-Path $QuickLaunch "$Name.lnk"
$DesktopShortcut = Join-Path ([Environment]::GetFolderPath("DesktopDirectory")) "$Name.lnk"
$ProgramsShortcut = Join-Path ([Environment]::GetFolderPath("Programs")) "$Name.lnk"
$ScenarioFiles = @($TaskbarShortcut, $QuickLaunchShortcut, $DesktopShortcut, $ProgramsShortcut)

if (-not (Test-Path -LiteralPath $TaskbarPins)) {
    throw "$TaskbarPins does not exist: this user has never pinned to the taskbar."
}
Assert-ScenarioFilesAbsent $ScenarioFiles

try {
    New-ScenarioShortcut $DesktopShortcut $AbsentProgram
    New-ScenarioShortcut $ProgramsShortcut $AbsentProgram
    Start-Sleep -Seconds 1

    New-ScenarioShortcut $TaskbarShortcut $AbsentProgram
    Start-Sleep -Seconds 1
    New-ScenarioShortcut $TaskbarShortcut $AbsentOtherProgram
    New-ScenarioShortcut $QuickLaunchShortcut $AbsentProgram

    # Let the ETW session deliver the events before the deletes.
    Start-Sleep -Seconds 3
}
finally {
    Write-Host ""
    Write-Host "Cleanup -- deleting the scenario's shortcuts..."
    foreach ($path in $ScenarioFiles) {
        Remove-ScenarioFile $path
    }
}

Write-Host ""
Write-Host "Done. Check the agent terminal: two T1547.009 alerts (the taskbar pin,"
Write-Host "once for its write and rewrite, and the Quick Launch shortcut), nothing"
Write-Host "for the Desktop or Programs shortcuts."
