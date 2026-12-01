<#
.SYNOPSIS
    Ordinary package management with winget (no technique; the no-false-kills
    corpus, roadmap.md section 2). The Windows analogue of the apt scenarios.
    It must raise NOTHING.

.DESCRIPTION
    Installing a package with winget is routine: winget.exe resolves the package
    against its sources over the network, downloads an installer or archive,
    spawns it, and a new executable lands on the system; uninstalling reverses
    it. A process tree that reaches out to the network and then writes and runs a
    freshly downloaded program is a classic false-positive source for behavioural
    detection -- the same shape the Linux `benign-apt-install` scenario exercises
    on Debian. The agent must treat it as the benign baseline it is.

    Shape, benign and reversible by construction: one small, headless package
    (sharkdp.fd, a single-executable file-search tool) installed with
    `winget install --silent`, then uninstalled with `winget uninstall --silent`
    in the cleanup block, and only when this scenario installed it.

    Preconditions handled cleanly:
      - No winget (App Installer absent): the scenario prints SKIP and exits 0.
      - winget present but its sources are unreachable (an offline lab): the
        winget process still ran and reached for the network, which is the
        benign shape under test, so the scenario reports that the install did
        not complete and exits 0 without uninstalling anything.

    A benign scenario is the inverse of an attack scenario: its sidecar lists no
    expected detection, so every alert the agent raises is a false-positive
    finding, reported as unexpected.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository:
             powershell -ExecutionPolicy Bypass -File scenarios\windows\benign-winget.ps1
        3) expected in terminal A: no alert.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
    Write-Host "SKIP: winget (the App Installer) is not present on this host."
    exit 0
}

# A small, reputable, headless package: a single executable, no installer UI, so
# `--silent` completes without interaction and running it is deterministic.
$PackageId = "sharkdp.fd"

$commonArgs = @("--id", $PackageId, "--exact", "--silent",
    "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity")

Write-Host "Installing $PackageId with winget (resolve + download + run installer)..."
$installExit = Invoke-NativeAttempt winget (@("install") + $commonArgs)

if ($installExit -ne 0) {
    # winget ran -- the process and its network attempt are the benign shape we
    # wanted observed -- but did not finish installing (most likely no network in
    # an offline lab). Nothing was placed, so there is nothing to uninstall.
    Write-Host "winget could not complete the install (exit $installExit); its sources are"
    Write-Host "probably unreachable (offline lab). The winget process still ran, which is"
    Write-Host "the package-manager shape this scenario exercises. Nothing to clean up."
    exit 0
}

try {
    Write-Host "$PackageId installed."
    Start-Sleep -Seconds 2
}
finally {
    Write-Host ""
    Write-Host "Cleanup -- uninstalling $PackageId..."
    $uninstallExit = Invoke-NativeAttempt winget (@("uninstall") + $commonArgs)
    if ($uninstallExit -eq 0) {
        Write-Host "  uninstalled $PackageId (host restored)"
    }
    else {
        Write-Warning "could not uninstall $PackageId (exit $uninstallExit); remove it by hand: winget uninstall --id $PackageId"
    }
}

Write-Host ""
Write-Host "Done. Check the agent terminal: no alert means an ordinary winget"
Write-Host "install and removal is the benign baseline the agent treats it as. Any"
Write-Host "alert here is a false-positive finding for the no-false-kills corpus."
