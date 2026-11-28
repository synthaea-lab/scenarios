<#
.SYNOPSIS
    LSASS access detection scenario for T1003.001.

.DESCRIPTION
    Assertion for "a process that opens LSASS with a right that reaches its memory is
    reported": the agent's LSASS-ACCESS rule (crates/rules/src/lsass.rs), over the open the
    Windows sensor reports (schema::ProcessAccessEvent).

    Shape: one OpenProcess on the system's lsass.exe asking for
    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ (0x1010), the mask a credential
    dumper's first step uses, then CloseHandle. Nothing is read: no ReadProcessMemory, no
    dump, no file. The open alone is what the rule judges, granted or denied.
    Benign by construction.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository (as Administrator):
             powershell -ExecutionPolicy Bypass -File scenarios\lsass-open.ps1
        3) expected: one alert --
             T1003.001 -- LSASS opened by powershell.exe

    Where the open is denied (in the lab it is, with access denied) the alert is raised all
    the same, one severity lower.

.LINK
    ATT&CK T1003.001 -- https://attack.mitre.org/techniques/T1003/001/
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

Assert-Administrator "Run this scenario from an elevated PowerShell."

Add-Type -Namespace SynthaeaScenario -Name ProcessHandles -MemberDefinition @"
[DllImport("kernel32.dll", SetLastError = true)]
public static extern System.IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, uint processId);

[DllImport("kernel32.dll", SetLastError = true)]
public static extern bool CloseHandle(System.IntPtr handle);
"@

# PROCESS_QUERY_LIMITED_INFORMATION (0x1000) | PROCESS_VM_READ (0x0010).
$ReadMemoryAccess = 0x1010

$lsass = Get-Process -Name lsass
$handle = [SynthaeaScenario.ProcessHandles]::OpenProcess($ReadMemoryAccess, $false, [uint32]$lsass.Id)
if ($handle -eq [IntPtr]::Zero) {
    $denied = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
    Write-Host "  OpenProcess on lsass.exe (pid $($lsass.Id)) was refused (error $denied): the attempt is what is reported"
} else {
    [void][SynthaeaScenario.ProcessHandles]::CloseHandle($handle)
    Write-Host "  OpenProcess on lsass.exe (pid $($lsass.Id)) was granted; the handle is closed, nothing was read"
}

Write-Host ""
Write-Host "Done. Check the agent terminal: one T1003.001 alert for powershell.exe."
