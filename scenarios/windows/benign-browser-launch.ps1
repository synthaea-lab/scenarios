<#
.SYNOPSIS
    An ordinary browser launch (no technique; the no-false-kills corpus,
    roadmap.md section 2). It must raise NOTHING.

.DESCRIPTION
    Opening a web browser is the most ordinary thing a user does. Modern browsers
    are multi-process: one msedge.exe launcher forks a tree of children -- a GPU
    process, a crashpad handler, utility processes and one renderer per page --
    within the first second. A parent spawning a burst of same-named children
    that then touch the network is a shape a naive sensor flags (it also
    resembles a self-spawn or injection burst), so the agent must treat a browser
    start as the benign baseline it is.

    Shape, benign and reversible by construction: this launches msedge.exe at a
    local `file:///` page written to a throwaway temp directory, with a dedicated
    throwaway `--user-data-dir` so the user's real profile is never touched, lets
    the process tree come up, then kills that tree by its own root pid
    (taskkill /T) and deletes the temp files. It runs headless so it needs no
    interactive desktop; the multi-process startup is the same. No page but the
    local file is opened, and nothing is left on the host.

    If msedge.exe is not installed, the scenario prints SKIP and exits 0.

    A benign scenario is the inverse of an attack scenario: its sidecar lists no
    expected detection, so every alert the agent raises is a false-positive
    finding, reported as unexpected.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository:
             powershell -ExecutionPolicy Bypass -File scenarios\windows\benign-browser-launch.ps1
        3) expected in terminal A: no alert.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

function Get-EdgePath {
    <# The msedge.exe path, or $null when Edge is not installed. #>
    $candidates = @(
        (Join-Path ${env:ProgramFiles(x86)} "Microsoft\Edge\Application\msedge.exe"),
        (Join-Path $env:ProgramFiles "Microsoft\Edge\Application\msedge.exe")
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    $command = Get-Command msedge -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }
    $null
}

$edge = Get-EdgePath
if (-not $edge) {
    Write-Host "SKIP: msedge.exe (Microsoft Edge) is not installed on this host."
    exit 0
}

# A throwaway working area: the local page and a dedicated browser profile, both
# removed on exit so the user's real Edge profile is never touched.
$workDir = Join-Path $env:TEMP ("synthaea-benign-browser-" + [System.IO.Path]::GetRandomFileName())
$userDataDir = Join-Path $workDir "profile"
$page = Join-Path $workDir "index.html"
# Declared before the try so the finally can test it even if the launch never happened.
$process = $null

try {
    New-Item -ItemType Directory -Force -Path $workDir | Out-Null
    New-Item -ItemType Directory -Force -Path $userDataDir | Out-Null
    Set-Content -LiteralPath $page -Encoding Ascii -Value @"
<!doctype html>
<html><head><title>Synthaea benign browser launch</title></head>
<body><h1>Synthaea benign scenario</h1>
<p>A local page opened to exercise an ordinary browser start.</p></body></html>
"@
    $pageUrl = "file:///" + ($page -replace '\\', '/')

    Write-Host "Launching msedge.exe (headless) on a local file:/// page..."
    $process = Start-Process -FilePath $edge -PassThru -WindowStyle Hidden -ArgumentList @(
        "--headless=new", "--no-first-run", "--no-default-browser-check",
        "--user-data-dir=`"$userDataDir`"", $pageUrl)
    Write-Host "  msedge.exe launched (pid $($process.Id)); letting its child processes come up..."
    # Long enough for the launcher to fork the GPU, crashpad, utility and renderer
    # children -- the multi-process startup this scenario is about.
    Start-Sleep -Seconds 5
}
finally {
    if ($process) {
        Write-Host "Closing the browser (killing the process tree by its root pid)..."
        # /T kills the whole tree, so no child outlives the launcher; /F because a
        # headless Edge has no window to close politely.
        Invoke-NativeCleanup "msedge process tree" taskkill.exe @("/PID", "$($process.Id)", "/T", "/F")
    }
    if (Test-Path -LiteralPath $workDir) {
        Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "  removed the throwaway page and profile"
    }
}

Write-Host ""
Write-Host "Done. Check the agent terminal: no alert means an ordinary browser"
Write-Host "start is the benign baseline the agent treats it as. Any alert here is"
Write-Host "a false-positive finding for the no-false-kills corpus."
