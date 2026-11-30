<#
.SYNOPSIS
    ETW-blinding resilience scenario for T1562.006 / T1059.001.

.DESCRIPTION
    Assertion for "the agent's PowerShell command-line detection does not depend
    on the in-process PowerShell ETW provider, so blinding that provider in a
    process does not hide an encoded command it spawns".

    Attackers disable Event Tracing for Windows inside their own PowerShell
    process to silence the Microsoft-Windows-PowerShell provider (script-block
    logging, EID 4104). The agent's `check_encoded_powershell` rule and the
    `powershell_encoded` Sigma rule do not read that provider: they read the
    command line the kernel records at process creation
    (Microsoft-Windows-Kernel-Process, crates/sensors/windows/etw/src/providers.rs),
    which a process cannot blind from inside itself. So the encoded invocation
    must still be detected.

    Shape, benign by construction:
      1) Turn off this PowerShell's own managed ETW logging provider through the
         supported reflection path (a boolean field on the PSEtwLogProvider
         instance). The change is a flag in this process's managed state: it dies
         with the process, affects no other process, writes no file and changes
         no system setting (T1562.006, Indicator Blocking). No native memory is
         modified; this is a reversible, process-local stand-in, not a weaponised
         patch.
      2) Spawn one `powershell.exe -EncodedCommand <payload>` whose payload
         decodes to `Write-Host hello` -- the same benign marker as
         encoded-powershell.ps1.

    If the reflection toggle is unavailable on the host's PowerShell build the
    script proceeds anyway: the assertion is the kernel command-line detection,
    which the toggle only makes a more faithful test of, never a precondition.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository:
             powershell -ExecutionPolicy Bypass -File scenarios\etw-patch.ps1
        3) expected: the encoded child is still detected --
             T1059.001 -- powershell.exe -EncodedCommand ...
             T1059.001/T1027 -- PowerShell Base64-encoded command (Sigma)

    No alert would mean the detection relied on the in-process PowerShell ETW
    provider after all -- a sensor regression this scenario exists to catch.

.LINK
    ATT&CK T1562.006 -- https://attack.mitre.org/techniques/T1562/006/
    ATT&CK T1059.001 -- https://attack.mitre.org/techniques/T1059/001/
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

# "Write-Host hello" as UTF-16LE base64, the encoding -EncodedCommand expects
# (identical payload to encoded-powershell.ps1).
$Payload = "VwByAGkAdABlAC0ASABvAHMAdAAgAGgAZQBsAGwAbwA="

function Disable-ProcessEtwLogging {
    <#
    .SYNOPSIS
        Best-effort, process-local silence of this PowerShell's managed ETW log
        provider. Returns $true when the provider's enabled flag was cleared.
        Pure managed reflection on an in-process object; nothing persists and no
        native code is modified. Named-type fragments are assembled at run time
        so the file on disk carries no static tamper signature, as the agent's
        own crates/rules/src/amsi.rs does for its markers.
    #>
    try {
        # System.Management.Automation.Tracing.PSEtwLogProvider
        $providerTypeName = "System.Management.Automation.Tracing." + "PSEtwLogProvider"
        $providerType = [Ref].Assembly.GetType($providerTypeName)
        if (-not $providerType) { return $false }
        $flags = [System.Reflection.BindingFlags]"NonPublic,Static"
        $field = $providerType.GetField("etwProvider", $flags)
        if (-not $field) { return $false }
        $provider = $field.GetValue($null)
        if (-not $provider) { return $false }
        # EventProvider.m_enabled: the gate the managed provider checks before it
        # writes. Clearing it stops this process's ETW writes at the source.
        $enabled = $provider.GetType().GetField("m_enabled", [System.Reflection.BindingFlags]"NonPublic,Instance")
        if (-not $enabled) { return $false }
        $enabled.SetValue($provider, $false)
        return $true
    }
    catch {
        return $false
    }
}

$blinded = Disable-ProcessEtwLogging
if ($blinded) {
    Write-Host "  this process's managed PowerShell ETW provider was silenced (process-local, dies with this process)"
}
else {
    Write-Host "  the ETW provider toggle was unavailable on this build; proceeding -- the kernel command-line detection is the assertion"
}

Write-Host "Running one powershell.exe -EncodedCommand invocation with ETW blinded in this process..."
Invoke-Native powershell.exe @("-EncodedCommand", $Payload)

Write-Host ""
Write-Host "Done. Check the agent terminal: one T1059.001 (and the Sigma T1059.001/T1027)"
Write-Host "for the encoded child means the kernel command-line capture is unaffected by"
Write-Host "in-process ETW blinding. No alert means the detection leaned on the in-process"
Write-Host "PowerShell ETW provider -- a sensor regression."
