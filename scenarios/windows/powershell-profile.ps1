<#
.SYNOPSIS
    The PowerShell profile scenario (T1546.013).

.DESCRIPTION
    Assertion for "a write to a PowerShell profile is reported": the
    Kernel-File creates the ETW sensor turns into FileOpen events, read by the
    agent's POWERSHELL-PROFILE rule.

    Every PowerShell session started without -NoProfile runs its profiles
    before its first command: the user's, in Documents\WindowsPowerShell\, and
    every user's, in the engine's own folder ($PSHOME). A line added there runs
    in every later session with no registry write; the user's own profile
    needs no elevation. The scenario writes the two places, with a comment
    line only:

      - the user's Microsoft.PowerShell_profile.ps1, created, then appended to
        as Add-Content does                                   (T1546.013)
      - every user's $PSHOME\profile.ps1                      (T1546.013)

    Two files must stay quiet: a profile.ps1 inside a module folder under
    Documents\WindowsPowerShell\Modules\ and a script of another name next to
    the user's profile; PowerShell runs neither at start.

    Both profiles must not exist beforehand (the scenario refuses to touch a
    profile it did not create). Each is deleted seconds later, with any folder
    the scenario created for it.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B (as Administrator), in this repository:
             powershell -ExecutionPolicy Bypass -File scenarios\windows\powershell-profile.ps1
        3) expected: two T1546.013 alerts, nothing for the module's profile.ps1
           or the other script.

.LINK
    ATT&CK T1546.013 -- https://attack.mitre.org/techniques/T1546/013/
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

Assert-Administrator "Run this scenario as Administrator: every user's profile is in `$PSHOME."

$ProfileLine = "# synthaea scenario: powershell-profile (T1546.013), deleted seconds after it was written"
$UserProfileFolder = Join-Path ([Environment]::GetFolderPath("MyDocuments")) "WindowsPowerShell"
$UserProfile = Join-Path $UserProfileFolder "Microsoft.PowerShell_profile.ps1"
$AllUsersProfile = Join-Path $PSHOME "profile.ps1"
$ModuleFolder = Join-Path $UserProfileFolder "Modules\SynthaeaScenario"
$ModuleProfile = Join-Path $ModuleFolder "profile.ps1"
$OtherScript = Join-Path $UserProfileFolder "SynthaeaScenario.ps1"
$ScenarioFiles = @($UserProfile, $AllUsersProfile, $ModuleProfile, $OtherScript)

Assert-ScenarioFilesAbsent $ScenarioFiles
$CreatedFolders = @(
    foreach ($folder in @($UserProfileFolder, (Split-Path $ModuleFolder), $ModuleFolder)) {
        if (-not (Test-Path -LiteralPath $folder)) {
            New-Item -ItemType Directory -Path $folder | Out-Null
            $folder
        }
    }
)

try {
    Set-Content -LiteralPath $ModuleProfile -Value $ProfileLine
    Set-Content -LiteralPath $OtherScript -Value $ProfileLine
    Start-Sleep -Seconds 1

    Set-Content -LiteralPath $UserProfile -Value $ProfileLine
    Write-Host "  wrote $UserProfile"
    Start-Sleep -Seconds 1
    Add-Content -LiteralPath $UserProfile -Value $ProfileLine
    Write-Host "  appended to $UserProfile"
    Set-Content -LiteralPath $AllUsersProfile -Value $ProfileLine
    Write-Host "  wrote $AllUsersProfile"

    # Let the ETW session deliver the events before the deletes.
    Start-Sleep -Seconds 3
}
finally {
    Write-Host ""
    Write-Host "Cleanup -- deleting the scenario's files and folders..."
    foreach ($path in $ScenarioFiles) {
        Remove-ScenarioFile $path
    }
    [array]::Reverse($CreatedFolders)
    foreach ($folder in $CreatedFolders) {
        Remove-Item -LiteralPath $folder -Force
        Write-Host "  deleted $folder"
    }
}

Write-Host ""
Write-Host "Done. Check the agent terminal: two T1546.013 alerts (the user's profile,"
Write-Host "once for its write and append, and every user's profile), nothing for"
Write-Host "the module's profile.ps1 or the other script."
