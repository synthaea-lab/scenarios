<#
.SYNOPSIS
    The WMI event subscription persistence scenario (T1546.003).

.DESCRIPTION
    Assertion for "a permanent WMI event subscription is reported": an event
    filter, a CommandLineEventConsumer and the __FilterToConsumerBinding that
    joins them, created in root\subscription. Once bound, the WMI service
    (WmiPrvSE, as SYSTEM) runs the consumer's command every time the filter's
    event happens, across reboots, with no file in any autostart location.

    The filter waits for an event that cannot happen (the local clock's year
    turning 1999) and the consumer names a program that does not exist, so
    nothing ever runs; the three objects are deleted seconds later.

    Must stay quiet: a temporary event subscription
    (Register-CimIndicationEvent), which lives only as long as this
    PowerShell session; management tools use them all the time.

    Everything is created from this PowerShell process through the CIM
    cmdlets, so the client is powershell.exe and no child process is started.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository (as Administrator -- root\subscription needs it):
             powershell -ExecutionPolicy Bypass -File scenarios\windows\wmi-subscription.ps1
        3) expected: one T1546.003 alert for the binding, nothing for the
           temporary subscription.

.LINK
    ATT&CK T1546.003 -- https://attack.mitre.org/techniques/T1546/003/
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

Assert-Administrator "Run this scenario from an elevated PowerShell (root\subscription needs it)."

$Namespace = "root\subscription"
$Name = "SynthaeaScenario"
$NeverQuery = "SELECT * FROM __InstanceModificationEvent WITHIN 3600 " +
    "WHERE TargetInstance ISA 'Win32_LocalTime' AND TargetInstance.Year = 1999"
$TemporaryQuery = "SELECT * FROM __InstanceCreationEvent WITHIN 3600 " +
    "WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'synthaea-scenario-absent.exe'"
$TemporarySource = "SynthaeaScenarioTemporary"

function Get-ScenarioInstance {
    param([Parameter(Mandatory)][string]$ClassName)
    Get-CimInstance -Namespace $Namespace -ClassName $ClassName |
        Where-Object { (Get-OptionalProperty $_ "Name") -eq $Name }
}

function Get-ScenarioBinding {
    Get-CimInstance -Namespace $Namespace -ClassName __FilterToConsumerBinding |
        Where-Object { "$($_.Filter)" -like "*$Name*" }
}

function Remove-ScenarioInstance {
    param(
        [Parameter(Mandatory)][string]$Description,
        [AllowNull()][object]$Instance
    )
    if ($null -eq $Instance) { return }
    try {
        $Instance | Remove-CimInstance
        Write-Host "  deleted $Description"
    }
    catch {
        Write-Warning "could not delete $Description ($_), remove it by hand"
    }
}

foreach ($className in @("__EventFilter", "CommandLineEventConsumer")) {
    if ($null -ne (Get-ScenarioInstance $className)) {
        throw "$Namespace $className $Name already exists: refusing to touch an object this scenario did not create."
    }
}

try {
    Register-CimIndicationEvent -Query $TemporaryQuery -SourceIdentifier $TemporarySource | Out-Null
    Write-Host "  registered the temporary subscription $TemporarySource"
    Start-Sleep -Seconds 1

    $filter = New-CimInstance -Namespace $Namespace -ClassName __EventFilter -Property @{
        Name           = $Name
        EventNamespace = "root\cimv2"
        QueryLanguage  = "WQL"
        Query          = $NeverQuery
    }
    Write-Host "  created __EventFilter $Name"
    $consumer = New-CimInstance -Namespace $Namespace -ClassName CommandLineEventConsumer -Property @{
        Name                = $Name
        CommandLineTemplate = "C:\synthaea-scenario-absent\payload.exe"
    }
    Write-Host "  created CommandLineEventConsumer $Name"
    New-CimInstance -Namespace $Namespace -ClassName __FilterToConsumerBinding -Property @{
        Filter   = [ref]$filter
        Consumer = [ref]$consumer
    } | Out-Null
    Write-Host "  bound them"

    # Let the ETW session deliver the events before the deletes.
    Start-Sleep -Seconds 3
}
finally {
    Write-Host ""
    Write-Host "Cleanup -- deleting the scenario's subscription..."
    Unregister-Event -SourceIdentifier $TemporarySource -ErrorAction SilentlyContinue
    Remove-ScenarioInstance "the binding" (Get-ScenarioBinding)
    Remove-ScenarioInstance "CommandLineEventConsumer $Name" (Get-ScenarioInstance CommandLineEventConsumer)
    Remove-ScenarioInstance "__EventFilter $Name" (Get-ScenarioInstance __EventFilter)
}

Write-Host ""
Write-Host "Done. Check the agent terminal: one T1546.003 alert for the binding,"
Write-Host "nothing for the temporary subscription."
