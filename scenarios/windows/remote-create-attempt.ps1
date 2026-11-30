<#
.SYNOPSIS
    Lateral-movement detection scenario: a scheduled task and a service created on
    another host (T1053.005, T1543.003).

.DESCRIPTION
    Assertion for "creating a SYSTEM task or a shell-launching service on a remote host is
    detected from the command line": the Sigma rules
    sigma/windows/remote_scheduled_task_system.yml and
    sigma/windows/remote_service_shell_command.yml.

    Shape: the two commands an intruder with an administrator's credentials uses to run
    code on the next machine, `schtasks /create /s <host> ... /ru SYSTEM` and
    `sc.exe \\<host> create ... binPath= "cmd.exe /c ..."`, aimed at a host name under
    the reserved .invalid top-level domain. No such host can exist, so both tools fail
    before anything is created anywhere: the command lines are what the rules read.
    Benign by construction.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository (as Administrator):
             powershell -ExecutionPolicy Bypass -File scenarios\remote-create-attempt.ps1
        3) expected:
             T1053.005 -- Remote scheduled task created to run as SYSTEM
             T1543.003 -- Remote service created with a command-shell binary path
             T1543.003 -- Service created with a command-shell binary path

    The script fails if either tool succeeds: that would mean the name resolved.

.LINK
    ATT&CK T1021 -- https://attack.mitre.org/techniques/T1021/
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

Assert-Administrator "Run this scenario from an elevated PowerShell."

# RFC 2606 reserves .invalid: the name never resolves.
$NoSuchHost = "synthaea-no-such-host.invalid"
$Name = "SynthaeaDemoRemote"

$attempts = @(
    @{
        What      = "schtasks /create /s $NoSuchHost ... /ru SYSTEM"
        Tool      = "schtasks.exe"
        Arguments = @("/create", "/s", $NoSuchHost, "/tn", $Name, "/tr", "C:\Windows\System32\notepad.exe",
            "/sc", "once", "/st", "23:59", "/ru", "SYSTEM", "/f")
    },
    @{
        What      = "sc.exe \\$NoSuchHost create ... binPath= cmd.exe /c ..."
        Tool      = "sc.exe"
        Arguments = @("\\$NoSuchHost", "create", $Name, "binPath=", "cmd.exe /c echo benign")
    }
)

foreach ($attempt in $attempts) {
    $exit = Invoke-NativeAttempt $attempt.Tool $attempt.Arguments
    if ($exit -eq 0) {
        throw "$($attempt.What) succeeded, which must not happen: $NoSuchHost resolved"
    }
    Write-Host "  $($attempt.What) failed ($exit), as intended"
    Start-Sleep -Seconds 1
}

Write-Host ""
Write-Host "Done. Check the agent terminal: one T1053.005 alert and the T1543.003 alerts."
