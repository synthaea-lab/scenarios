<#
.SYNOPSIS
    Hidden NTFS alternate data stream scenario for T1564.004.

.DESCRIPTION
    Assertion for "data written into a named NTFS stream of an ordinary file is detected":
    the agent's rule check_alternate_data_stream_write (crates/rules, stateless defense
    evasion) alerts on a write-intent open whose last path component carries a
    `:streamname` suffix. A named stream does not show in a directory listing or in the
    file's size, which is why malware stashes payloads and staged data there.

    Shape, in a work directory of its own under %TEMP%:
      1. a decoy file, invoice.txt, with ordinary contents, and a payload file;
      2. `cmd /c type payload.txt > invoice.txt:evil`, the textbook procedure: one write of
         the payload into a named stream, by cmd.exe                     -> T1564.004;
      3. a mark-of-the-web written into invoice.txt:Zone.Identifier by this PowerShell
                                                                          -> nothing.
         Browsers write that stream on every download, and the rule excludes it by name.
    So exactly one alert. The payload is a line of text; nothing is executed, and the work
    directory is removed at the end.

    Not exercised: the rule's other exclusion, a `:WofCompressedData` stream written as
    LocalSystem. A payload cannot borrow that name as an administrator to test the token
    gate: on Windows 11 the Windows Overlay Filter refuses the open ("Could not open the
    alternate data stream 'WofCompressedData'", lab, 2026-12-02).

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             targeteleasegent.exe run
        2) terminal B, in this repository (as Administrator):
             powershell -ExecutionPolicy Bypass -File scenarios\windowsds-hide.ps1
        3) expected: one alert --
             T1564.004 -- cmd.exe wrote to alternate data stream "evil" of invoice.txt

    Not covered here: a stream on a directory (`dir:stream`), a stream written by a copy
    tool (`esentutl`, `makecab`, `expand`), and running a payload out of a stream.

.LINK
    ATT&CK T1564.004 -- https://attack.mitre.org/techniques/T1564/004/
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

Assert-Administrator "Run this scenario from an elevated PowerShell (the agent's ETW session reads file creates)."

$Payload = "synthaea-scenario: harmless stand-in for a stashed payload"
$ZoneIdentifier = "[ZoneTransfer]`r`nZoneId=3"

# Assert-StreamHolds FILE STREAM CONTENT -- fail unless the named stream of FILE holds CONTENT,
# so a write the file system silently refused fails the scenario.
function Assert-StreamHolds {
    param([string]$File, [string]$Stream, [string]$Content)
    $readBack = Get-Content -LiteralPath $File -Stream $Stream -Raw
    if ($readBack.TrimEnd() -ne $Content) { throw "the ${Stream} stream of $File does not hold what was written" }
    Write-Host "  ${File}:${Stream} holds the expected contents"
}

$WorkDir = Join-Path $env:TEMP ("synthaea-scenario-ads-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $WorkDir | Out-Null
Push-Location -LiteralPath $WorkDir
try {
    $decoy = Join-Path $WorkDir "invoice.txt"
    Set-Content -LiteralPath $decoy -Value "Invoice 2026-0042: 3 items, total 120.00 EUR"
    Set-Content -LiteralPath (Join-Path $WorkDir "payload.txt") -Value $Payload
    # Past the plain files' own creates, so the stream write stands apart.
    Start-Sleep -Seconds 1

    # Relative names, run from the work directory: cmd's redirection needs no quoting.
    Invoke-Native cmd.exe @("/d", "/c", "type payload.txt > invoice.txt:evil")
    Assert-StreamHolds -File $decoy -Stream "evil" -Content $Payload
    Start-Sleep -Seconds 1

    Set-Content -LiteralPath $decoy -Stream "Zone.Identifier" -Value $ZoneIdentifier
    Assert-StreamHolds -File $decoy -Stream "Zone.Identifier" -Content $ZoneIdentifier

    $listed = (Get-Item -LiteralPath $decoy).Length
    Write-Host "  the directory listing shows invoice.txt at $listed bytes, none of the streams' contents"
}
finally {
    Pop-Location
    Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ""
Write-Host "Done. Check the agent terminal: one T1564.004 alert, cmd.exe writing the evil stream; none for Zone.Identifier."
