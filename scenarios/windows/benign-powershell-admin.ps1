<#
.SYNOPSIS
    Ordinary administrative PowerShell (no technique; the no-false-kills corpus,
    roadmap.md section 2). First Windows benign scenario; it must raise NOTHING.

.DESCRIPTION
    An operator looking over a machine runs a handful of read-only cmdlets: list
    the services, the running processes and the current user, read a few values
    out of the registry and WMI, and load a built-in module. This is the most
    ordinary interactive PowerShell session there is, and the shape of it -- a
    powershell.exe that imports a module and queries services, processes and the
    registry -- overlaps the opening moves of real tradecraft (discovery), so the
    agent must treat it as the benign baseline it is.

    Benign by construction and read-only: every cmdlet here queries state, none
    changes it, nothing is written to disk and nothing connects out. There is no
    cleanup because there is nothing to undo.

    A benign scenario is the inverse of an attack scenario: its sidecar lists no
    expected detection, so every alert the agent raises is a false-positive
    finding, reported as unexpected.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository:
             powershell -ExecutionPolicy Bypass -File scenarios\windows\benign-powershell-admin.ps1
        3) expected in terminal A: no alert.

    No EncodedCommand, no -Command string, no download: just the cmdlets an
    administrator types by hand. It needs no elevation (every query here works
    unprivileged); the rig runs it elevated like the rest.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

# A built-in module that ships with Windows; importing it is what an admin does
# before using its cmdlets. It is already autoloaded, so this only makes the
# load explicit -- the module-load shape without touching anything third-party.
Write-Host "Importing a built-in module (CimCmdlets)..."
Import-Module CimCmdlets

Write-Host "Listing services..."
Get-Service | Select-Object -First 20 Status, Name | Out-Null

Write-Host "Listing running processes..."
Get-Process | Select-Object -First 20 Id, ProcessName | Out-Null

Write-Host "Reading the current identity and host facts..."
[Security.Principal.WindowsIdentity]::GetCurrent().Name | Out-Null
Get-CimInstance -ClassName Win32_OperatingSystem |
    Select-Object Caption, Version, LastBootUpTime | Out-Null

Write-Host "Reading a few registry values (read-only)..."
Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" |
    Select-Object ProductName, CurrentBuild | Out-Null

Write-Host "Querying the five busiest processes by working set..."
Get-Process | Sort-Object -Property WorkingSet -Descending |
    Select-Object -First 5 ProcessName, Id | Out-Null

Write-Host ""
Write-Host "Done. Check the agent terminal: no alert means ordinary read-only"
Write-Host "administration is the benign baseline the agent treats it as. Any"
Write-Host "alert here is a false-positive finding for the no-false-kills corpus."
