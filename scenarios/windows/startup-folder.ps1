<#
.SYNOPSIS
    The Startup folder persistence scenario (T1547.001).

.DESCRIPTION
    Assertion for "a file written in a Startup folder is reported": Explorer
    opens every file directly in the user's Startup folder
    (%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup) and in every
    user's (%ProgramData%\...\Startup) at each logon, with no registry write.

    Two files are written: a shortcut in the user's folder, created through
    the WScript.Shell COM object the way droppers do, and a batch file in
    every user's folder. Both name a program that does not exist, and both are
    deleted seconds later, so nothing ever runs at a logon.

    Must stay quiet: a shortcut written in the Start Menu's Programs folder,
    the Startup folder's parent, which Explorer lists and never starts.

    Every file is written from this PowerShell process (the COM object is
    in-process), so the writer is powershell.exe and no child is started.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository (as Administrator -- every user's folder needs it):
             powershell -ExecutionPolicy Bypass -File scenarios\windows\startup-folder.ps1
        3) expected: two T1547.001 alerts, one per Startup file, nothing for the
           Programs shortcut.

.LINK
    ATT&CK T1547.001 -- https://attack.mitre.org/techniques/T1547/001/
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

Assert-Administrator "Run this scenario from an elevated PowerShell (every user's Startup folder needs it)."

$Name = "SynthaeaScenario"
$AbsentProgram = "C:\synthaea-scenario-absent\payload.exe"
$UserShortcut = Join-Path ([Environment]::GetFolderPath("Startup")) "$Name.lnk"
$AllUsersBatch = Join-Path ([Environment]::GetFolderPath("CommonStartup")) "$Name.cmd"
$ProgramsShortcut = Join-Path ([Environment]::GetFolderPath("Programs")) "$Name.lnk"
$ScenarioFiles = @($UserShortcut, $AllUsersBatch, $ProgramsShortcut)

function New-ScenarioShortcut {
    param([Parameter(Mandatory)][string]$Path)
    $shell = New-Object -ComObject WScript.Shell
    try {
        $shortcut = $shell.CreateShortcut($Path)
        $shortcut.TargetPath = $AbsentProgram
        $shortcut.Save()
        Write-Host "  wrote $Path"
    }
    finally {
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
    }
}

function Remove-ScenarioFile {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    try {
        Remove-Item -LiteralPath $Path -Force
        Write-Host "  deleted $Path"
    }
    catch {
        Write-Warning "could not delete $Path ($_), remove it by hand"
    }
}

foreach ($path in $ScenarioFiles) {
    if (Test-Path -LiteralPath $path) {
        throw "$path already exists: refusing to touch a file this scenario did not create."
    }
}

try {
    New-ScenarioShortcut $ProgramsShortcut
    New-ScenarioShortcut $UserShortcut
    [IO.File]::WriteAllText($AllUsersBatch, "@echo off`r`n`"$AbsentProgram`"`r`n")
    Write-Host "  wrote $AllUsersBatch"

    # Let the ETW session deliver the events before the deletes.
    Start-Sleep -Seconds 3
}
finally {
    Write-Host ""
    Write-Host "Cleanup -- deleting the scenario's files..."
    foreach ($path in $ScenarioFiles) {
        Remove-ScenarioFile $path
    }
}

Write-Host ""
Write-Host "Done. Check the agent terminal: two T1547.001 alerts, one per Startup file,"
Write-Host "nothing for the Programs shortcut."
