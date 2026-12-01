<#
.SYNOPSIS
    Account-manipulation detection scenario for T1098: a new account made a local administrator.

.DESCRIPTION
    Assertion for "adding an account to the local Administrators group with net.exe is
    detected from the command line": the Sigma rule
    sigma/windows/net_add_local_administrator.yml matches `net localgroup administrators
    <name> /add`.

    Shape: one demo account is created (`net user /add`, which raises T1136.001 on its own),
    added to the built-in Administrators group, removed from it and deleted. The account
    exists for a few seconds, has a random password that is never stored, and is never
    logged on to.

    The group is addressed by the name its well-known SID (S-1-5-32-544) has on this host,
    so the script runs under any display language. The Sigma rule lists the names of five
    languages; on another one the scenario runs and the rule does not match.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository (as Administrator):
             powershell -ExecutionPolicy Bypass -File scenarios\local-admin-add.ps1
        3) expected:
             T1098 x2  -- Net adds an account to the local Administrators group
             T1136.001 -- account=synthaea-demo-admin ...: local account persistence created

    Two T1098 for one command: net.exe hands its work to net1.exe with the same arguments,
    and the rule matches both images.

.LINK
    ATT&CK T1098 -- https://attack.mitre.org/techniques/T1098/
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

Assert-Administrator "Run this scenario from an elevated PowerShell."

$AccountName = "synthaea-demo-admin"
# Alphanumeric plus a fixed suffix for the complexity policy, 14 characters: net.exe asks
# for a confirmation on anything longer (see create-account-persistence.ps1).
$alphabet = [char[]]"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"
$Password = (-join (1..10 | ForEach-Object { $alphabet | Get-Random })) + "Aa1-"

$administrators = (New-Object Security.Principal.SecurityIdentifier("S-1-5-32-544")).Translate(
    [Security.Principal.NTAccount]).Value.Split("\")[-1]

$created = $false
$added = $false
try {
    Invoke-Native net.exe @("user", $AccountName, $Password, "/add") -Redact $Password
    $created = $true
    Start-Sleep -Seconds 1
    Invoke-Native net.exe @("localgroup", $administrators, $AccountName, "/add")
    $added = $true
    Write-Host "  $AccountName created and added to $administrators"
    Start-Sleep -Seconds 1
}
finally {
    Write-Host ""
    Write-Host "Cleanup..."
    if ($added) {
        Invoke-NativeCleanup "$AccountName from $administrators" net.exe @("localgroup", $administrators, $AccountName, "/delete")
    }
    if ($created) {
        Invoke-NativeCleanup $AccountName net.exe @("user", $AccountName, "/delete")
    }
}

Write-Host ""
Write-Host "Done. Check the agent terminal: two T1098 alerts (net.exe and net1.exe) and one T1136.001."
