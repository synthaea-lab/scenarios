<#
.SYNOPSIS
    The less common registry autostart locations scenario (T1547.001 BootExecute,
    T1547.002, T1547.005, T1556.002, T1546.010, T1546.007, T1546.002, T1547.014,
    T1547.010, T1547.003).

.DESCRIPTION
    Assertion for "a value written where Windows reads a program or DLL to load,
    beyond the Run, Winlogon and IFEO keys, is reported": the Kernel-Registry
    `SetValueKey` writes the ETW sensor turns into RegistrySet events, read by the
    agent's registry autostart rule.

    These locations load a DLL into LSASS, the spooler or every GUI process, so the
    scenario never changes what they hold. Where the value exists, it is rewritten
    with its own data and kind (the write is the act, nothing changes):

      - Session Manager `BootExecute`                  (T1547.001)
      - Lsa `Authentication Packages`                  (T1547.002)
      - Lsa `Security Packages`                        (T1547.005)
      - Lsa `Notification Packages`                    (T1556.002)
      - Windows `AppInit_DLLs`, `LoadAppInit_DLLs`     (T1546.010)
      - NetSh `nettrace`                               (T1546.007)

    Where a location is a subkey of its own, the scenario creates one under a
    marked name, pointing at a file that does not exist, and deletes it seconds
    later; the services that read them only do so when they start:

      - HKCU Control Panel\Desktop `SCRNSAVE.EXE`      (T1546.002)
      - an Active Setup component's `StubPath`         (T1547.014)
      - a print port monitor's `Driver`                (T1547.010)
      - a W32Time provider's `DllName`                 (T1547.003)

    Two rewrites must stay quiet: Lsa `LimitBlankPasswordUse` and the user's
    `Wallpaper`.

    AppCertDlls (T1546.009) is not exercised: while that key exists, every process
    calling CreateProcess tries to load the DLL it names, the scenario's own
    cleanup included. The agent's unit tests cover it.

    All writes are made from this PowerShell process through the .NET registry API,
    so the writer is powershell.exe and no child process is started.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository (as Administrator -- HKLM needs it):
             powershell -ExecutionPolicy Bypass -File scenarios\windows\registry-autostart-locations.ps1
        3) expected: one alert per location above (12), nothing for the two
           rewrites that must stay quiet.

.LINK
    ATT&CK T1547 -- https://attack.mitre.org/techniques/T1547/
    ATT&CK T1546 -- https://attack.mitre.org/techniques/T1546/
    ATT&CK T1556.002 -- https://attack.mitre.org/techniques/T1556/002/
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

Assert-Administrator "Run this scenario from an elevated PowerShell (the HKLM writes need it)."

$Control = "SYSTEM\CurrentControlSet\Control"
$ScenarioName = "SynthaeaScenario"
$ScenarioComponent = "{5A7F1E52-0D1B-4C59-9E1D-5C3E1A0B7E01}"
# Never loaded: no such file exists, and every value naming it is deleted seconds later.
$AbsentDll = "C:\synthaea-scenario-absent\payload.dll"

# Each created key or value has its cleanup, run in the finally block only for those created.
$Cleanups = New-Object System.Collections.Generic.List[scriptblock]

function Write-SameValue {
    <#
    .SYNOPSIS
        Rewrites an existing value with its own data and kind: a write, no change.
    #>
    param(
        [Parameter(Mandatory)][Microsoft.Win32.RegistryKey]$Hive,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name
    )
    $key = $Hive.OpenSubKey($Path, $true)
    if ($null -eq $key) { throw "$($Hive.Name)\$Path does not exist" }
    try {
        $kind = $key.GetValueKind($Name)
        $data = $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $key.SetValue($Name, $data, $kind)
        Write-Host "  rewrote $($Hive.Name)\$Path\$Name with its own data"
    }
    finally {
        $key.Close()
    }
}

function New-ScenarioValue {
    <#
    .SYNOPSIS
        Creates $Path (if it is the scenario's own) and sets $Name to $Data under it.
    #>
    param(
        [Parameter(Mandatory)][Microsoft.Win32.RegistryKey]$Hive,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Data
    )
    $key = $Hive.CreateSubKey($Path)
    try {
        $key.SetValue($Name, $Data, [Microsoft.Win32.RegistryValueKind]::String)
        Write-Host "  set $($Hive.Name)\$Path\$Name"
    }
    finally {
        $key.Close()
    }
}

function Remove-ScenarioKey {
    param(
        [Parameter(Mandatory)][Microsoft.Win32.RegistryKey]$Hive,
        [Parameter(Mandatory)][string]$Path
    )
    try {
        $Hive.DeleteSubKeyTree($Path)
        Write-Host "  deleted $($Hive.Name)\$Path"
    }
    catch {
        Write-Warning "could not delete $($Hive.Name)\$Path ($_), remove it by hand"
    }
}

function Remove-ScenarioValue {
    param(
        [Parameter(Mandatory)][Microsoft.Win32.RegistryKey]$Hive,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name
    )
    try {
        $key = $Hive.OpenSubKey($Path, $true)
        $key.DeleteValue($Name)
        $key.Close()
        Write-Host "  deleted $($Hive.Name)\$Path\$Name"
    }
    catch {
        Write-Warning "could not delete $($Hive.Name)\$Path\$Name ($_), remove it by hand"
    }
}

function Assert-ScenarioKeyAbsent {
    param(
        [Parameter(Mandatory)][Microsoft.Win32.RegistryKey]$Hive,
        [Parameter(Mandatory)][string]$Path
    )
    $existing = $Hive.OpenSubKey($Path)
    if ($null -ne $existing) {
        $existing.Close()
        throw "$($Hive.Name)\$Path already exists: refusing to touch a key this scenario did not create."
    }
}

$Machine = [Microsoft.Win32.Registry]::LocalMachine
$User = [Microsoft.Win32.Registry]::CurrentUser
$ActiveSetupKey = "SOFTWARE\Microsoft\Active Setup\Installed Components\$ScenarioComponent"
$PortMonitorKey = "$Control\Print\Monitors\$ScenarioName"
$TimeProviderKey = "SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\$ScenarioName"
$DesktopKey = "Control Panel\Desktop"

try {
    Write-SameValue $Machine "$Control\Session Manager" "BootExecute"
    Write-SameValue $Machine "$Control\Lsa" "Authentication Packages"
    Write-SameValue $Machine "$Control\Lsa" "Security Packages"
    Write-SameValue $Machine "$Control\Lsa" "Notification Packages"
    Write-SameValue $Machine "SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" "AppInit_DLLs"
    Write-SameValue $Machine "SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" "LoadAppInit_DLLs"
    Write-SameValue $Machine "SOFTWARE\Microsoft\NetSh" "nettrace"
    Start-Sleep -Seconds 1

    $screensaverExisted = $null -ne $User.OpenSubKey($DesktopKey).GetValue("SCRNSAVE.EXE")
    if ($screensaverExisted) {
        Write-SameValue $User $DesktopKey "SCRNSAVE.EXE"
    }
    else {
        New-ScenarioValue $User $DesktopKey "SCRNSAVE.EXE" "C:\synthaea-scenario-absent\payload.scr"
        $Cleanups.Add({ Remove-ScenarioValue $User $DesktopKey "SCRNSAVE.EXE" })
    }

    foreach ($ownKey in @($ActiveSetupKey, $PortMonitorKey, $TimeProviderKey)) {
        Assert-ScenarioKeyAbsent $Machine $ownKey
    }
    New-ScenarioValue $Machine $ActiveSetupKey "StubPath" "C:\synthaea-scenario-absent\stub.exe"
    $Cleanups.Add({ Remove-ScenarioKey $Machine $ActiveSetupKey })
    New-ScenarioValue $Machine $PortMonitorKey "Driver" $AbsentDll
    $Cleanups.Add({ Remove-ScenarioKey $Machine $PortMonitorKey })
    New-ScenarioValue $Machine $TimeProviderKey "DllName" $AbsentDll
    $Cleanups.Add({ Remove-ScenarioKey $Machine $TimeProviderKey })
    Start-Sleep -Seconds 1

    Write-SameValue $Machine "$Control\Lsa" "LimitBlankPasswordUse"
    Write-SameValue $User $DesktopKey "WallPaper"

    # Let the ETW session deliver the last writes before the deletes.
    Start-Sleep -Seconds 3
}
finally {
    Write-Host ""
    Write-Host "Cleanup -- deleting the scenario's own keys and values..."
    foreach ($cleanup in $Cleanups) {
        & $cleanup
    }
}

Write-Host ""
Write-Host "Done. Check the agent terminal: one alert per autostart location (12), and"
Write-Host "nothing for LimitBlankPasswordUse or WallPaper."
