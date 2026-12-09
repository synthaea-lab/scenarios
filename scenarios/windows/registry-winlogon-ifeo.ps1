<#
.SYNOPSIS
    Winlogon helper and Image File Execution Options persistence scenario
    (T1547.004, T1546.012, T1546.008).

.DESCRIPTION
    Assertion for "a value written where Windows reads a program to start, other
    than a Run key, is reported": the Kernel-Registry `SetValueKey` writes the ETW
    sensor turns into RegistrySet events, read by the agent's registry autostart
    rules (WINLOGON-HELPER and IFEO-DEBUGGER).

      1. `reg.exe add` of the machine Winlogon `Userinit` value, rewritten with
         the value it already holds (T1547.004): the write is the act, nothing
         changes.
      2. `New-ItemProperty` of a per-user Winlogon `Shell` value naming
         explorer.exe, the shell it already starts (T1547.004).
      3. `reg.exe add` of an Image File Execution Options `Debugger` for a program
         that does not exist (T1546.012).
      4. `reg.exe add` of a `SilentProcessExit` `MonitorProcess` for the same
         program (T1546.012).
      5. `reg.exe add` of an IFEO `Debugger` for sethc.exe, the sticky-keys
         backdoor reachable from the logon screen (T1546.008, High).

    Two near misses must stay quiet: an IFEO `GlobalFlag` for the scenario's
    program, and a Winlogon value of the scenario's own.

    Benign and reversible by construction: the Userinit write keeps its data, the
    Shell value names the default shell, the debuggers name notepad.exe, and every
    value or key the scenario created is deleted in the cleanup block seconds later.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository (as Administrator -- HKLM needs it):
             powershell -ExecutionPolicy Bypass -File scenarios\windows\registry-winlogon-ifeo.ps1
        3) expected: T1547.004 x2, T1546.012 x2, T1546.008 x1; nothing for the
           near misses.

    Windows 11 26300 delivers no value data in Kernel-Registry, so the rules can
    only see the key, the value name and the writer.

.LINK
    ATT&CK T1547.004 -- https://attack.mitre.org/techniques/T1547/004/
    ATT&CK T1546.012 -- https://attack.mitre.org/techniques/T1546/012/
    ATT&CK T1546.008 -- https://attack.mitre.org/techniques/T1546/008/
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

Assert-Administrator "Run this scenario from an elevated PowerShell (the HKLM writes need it)."

# Never started: every debugger is deleted before the program it hijacks could run.
$Payload = "C:\Windows\System32\notepad.exe"
$TargetProgram = "synthaea-scenario-target.exe"

$MachineWinlogonKey = "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
$UserWinlogonKey = "HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon"
$IfeoKey = "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
$TargetIfeoKey = "$IfeoKey\$TargetProgram"
$StickyKeysIfeoKey = "$IfeoKey\sethc.exe"
$TargetSilentExitKey = "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\$TargetProgram"
$NearMissValueName = "SynthaeaScenarioValue"

# Each write has its cleanup, run in the finally block only for the writes that happened.
$Cleanups = New-Object System.Collections.Generic.List[scriptblock]

function Set-RegistryString {
    param(
        [Parameter(Mandatory)][string]$Key,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Data
    )
    Invoke-Native reg.exe @("add", $Key, "/v", $Name, "/t", "REG_SZ", "/d", $Data, "/f")
    Write-Host "  reg.exe add $Key /v $Name"
}

# Cleanups go through PowerShell, not reg.exe: eleven reg.exe children of one shell within
# seconds read as a self-spawn burst (T1059), which this scenario does not simulate.
function Remove-ScenarioRegistryItem {
    param(
        [Parameter(Mandatory)][string]$Key,
        [string]$ValueName
    )
    $path = "Registry::" + $Key
    try {
        if ($ValueName) {
            Remove-ItemProperty -LiteralPath $path -Name $ValueName -ErrorAction Stop
            Write-Host "  deleted $Key\$ValueName"
        }
        else {
            Remove-Item -LiteralPath $path -Recurse -ErrorAction Stop
            Write-Host "  deleted $Key"
        }
    }
    catch {
        Write-Warning "could not delete $Key $ValueName ($_), remove it by hand"
    }
}

function Test-RegistryKey {
    param([Parameter(Mandatory)][string]$Key)
    Test-Path -LiteralPath ("Registry::" + $Key)
}

try {
    $Userinit = (Get-ItemProperty -LiteralPath ("Registry::" + $MachineWinlogonKey)).Userinit
    Set-RegistryString -Key $MachineWinlogonKey -Name "Userinit" -Data $Userinit
    Start-Sleep -Seconds 1

    $UserShellExisted = $null -ne (Get-OptionalProperty (Get-ItemProperty -Path $UserWinlogonKey) "Shell")
    New-ItemProperty -Path $UserWinlogonKey -Name "Shell" -PropertyType String -Value "explorer.exe" -Force | Out-Null
    if (-not $UserShellExisted) {
        $Cleanups.Add({ Remove-ScenarioRegistryItem -Key "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon" -ValueName "Shell" })
    }
    Write-Host "  New-ItemProperty $UserWinlogonKey -Name Shell"
    Start-Sleep -Seconds 1

    Set-RegistryString -Key $TargetIfeoKey -Name "Debugger" -Data $Payload
    $Cleanups.Add({ Remove-ScenarioRegistryItem -Key $TargetIfeoKey })
    Start-Sleep -Seconds 1

    Set-RegistryString -Key $TargetSilentExitKey -Name "MonitorProcess" -Data $Payload
    $Cleanups.Add({ Remove-ScenarioRegistryItem -Key $TargetSilentExitKey })
    Start-Sleep -Seconds 1

    if (Test-RegistryKey $StickyKeysIfeoKey) {
        throw "$StickyKeysIfeoKey already exists: refusing to touch a key this scenario did not create."
    }
    Set-RegistryString -Key $StickyKeysIfeoKey -Name "Debugger" -Data $Payload
    $Cleanups.Add({ Remove-ScenarioRegistryItem -Key $StickyKeysIfeoKey })
    Start-Sleep -Seconds 1

    Invoke-Native reg.exe @("add", $TargetIfeoKey, "/v", "GlobalFlag", "/t", "REG_DWORD", "/d", "0", "/f")
    Write-Host "  reg.exe add $TargetIfeoKey /v GlobalFlag (near miss)"
    Set-RegistryString -Key $MachineWinlogonKey -Name $NearMissValueName -Data "1"
    $Cleanups.Add({ Remove-ScenarioRegistryItem -Key $MachineWinlogonKey -ValueName $NearMissValueName })

    # Let the ETW session deliver the last writes before the deletes.
    Start-Sleep -Seconds 3
}
finally {
    Write-Host ""
    Write-Host "Cleanup -- deleting the values and keys..."
    foreach ($cleanup in $Cleanups) {
        & $cleanup
    }
}

Write-Host ""
Write-Host "Done. Check the agent terminal: T1547.004 x2, T1546.012 x2, T1546.008 x1,"
Write-Host "and nothing for GlobalFlag or $NearMissValueName."
