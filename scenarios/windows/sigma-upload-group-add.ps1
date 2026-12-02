<#
.SYNOPSIS
    Scenario for two Windows Sigma rules that had none: a BITS upload job and a PowerShell
    add to the local Administrators group.

.DESCRIPTION
    Assertion for "each of these Sigma rules fires on the command line it describes, live on
    Windows", each command aimed at something that cannot answer:

      bitsadmin_upload_job (T1041)               bitsadmin /transfer /upload of a small file of
                                                 its own to a closed local port; the job is
                                                 stopped after a few seconds and cancelled
      powershell_add_sid_to_local_group (T1098)  Add-LocalGroupMember -SID S-1-5-32-544 of an
                                                 account that does not exist

    Nothing leaves the host and no group changes: BITS retries a refused connection until the
    job is cancelled, and Add-LocalGroupMember fails on the unknown member. The group is named
    by its well-known SID, so the command line is the same in every Windows language.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository (as Administrator):
             powershell -ExecutionPolicy Bypass -File scenarios\windows\sigma-upload-group-add.ps1
        3) expected:
             T1041 -- BITS upload job (Sigma bitsadmin_upload_job)
             T1098 -- PowerShell adds a member to the local Administrators group

    The script fails if Add-LocalGroupMember succeeds: that would mean the group changed.

.LINK
    ATT&CK T1041 -- https://attack.mitre.org/techniques/T1041/
    ATT&CK T1098 -- https://attack.mitre.org/techniques/T1098/
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

Assert-Administrator "Run this scenario from an elevated PowerShell."

# Port 9 (discard) is closed on the lab host: BITS meets a refused connection and retries.
$ClosedUrl = "http://127.0.0.1:9/synthaea-scenario-upload"
$JobName = "synthaea-scenario-upload-" + [guid]::NewGuid().ToString("N").Substring(0, 8)
# /transfer waits for a job that a refused connection never ends; it is stopped after this long.
$TransferSeconds = 5
$AbsentMember = "synthaea-absent"
$AdministratorsSid = "S-1-5-32-544"

function Invoke-BitsUpload {
    param([Parameter(Mandatory)][string]$WorkDir)
    $file = Join-Path $WorkDir "report.txt"
    Set-Content -LiteralPath $file -Value "synthaea scenario: nothing to upload"
    $arguments = "/transfer $JobName /upload /priority foreground $ClosedUrl `"$file`""
    $transfer = Start-Process -FilePath bitsadmin.exe -ArgumentList $arguments -PassThru -NoNewWindow `
        -RedirectStandardOutput (Join-Path $WorkDir "bitsadmin.out") -RedirectStandardError (Join-Path $WorkDir "bitsadmin.err")
    if (-not $transfer.WaitForExit($TransferSeconds * 1000)) { Stop-Process -Id $transfer.Id -Force }
    [void](Invoke-NativeAttempt bitsadmin.exe @("/cancel", $JobName))
    Write-Host "  bitsadmin_upload_job: bitsadmin.exe $arguments (stopped, job cancelled)"
}

function Invoke-AdministratorsAdd {
    $command = "Add-LocalGroupMember -SID $AdministratorsSid -Member $AbsentMember"
    $exit = Invoke-NativeAttempt powershell.exe @("-NoProfile", "-NonInteractive", "-Command", $command)
    if ($exit -eq 0) {
        Invoke-NativeCleanup "$AbsentMember from $AdministratorsSid" powershell.exe @(
            "-NoProfile", "-NonInteractive", "-Command", "Remove-LocalGroupMember -SID $AdministratorsSid -Member $AbsentMember")
        throw "Add-LocalGroupMember of $AbsentMember succeeded: the group changed (removed again)"
    }
    Write-Host "  powershell_add_sid_to_local_group: powershell.exe -Command $command ($exit)"
}

$WorkDir = Join-Path $env:TEMP ("synthaea-scenario-upload-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $WorkDir | Out-Null
try {
    Invoke-BitsUpload $WorkDir
    Invoke-AdministratorsAdd
}
finally {
    Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ""
Write-Host "Done. Check the agent terminal: one T1041 and one T1098 Sigma alert."
