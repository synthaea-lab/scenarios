<#
.SYNOPSIS
    Remote thread injection scenario for T1055.

.DESCRIPTION
    Assertion for "a thread one user process starts inside another is reported": the
    agent's REMOTE-THREAD rule (crates/rules/src/remote_thread.rs), over the remote thread
    the Windows sensor reports (schema::RemoteThreadEvent, the native Sysmon 8).

    Shape: a marked, short-lived `ping.exe` of loopback is started as the target, then
    this PowerShell opens it and calls CreateRemoteThread with kernel32!Sleep as the start
    routine and 0 as its argument -- the `CreateRemoteThread(LoadLibrary)` shape of a DLL
    injection, minus the DLL. kernel32 is mapped at the same address in every 64-bit
    process of a boot, so the address is valid in the target. The thread runs Sleep(0) and
    exits; nothing is written into the target, no memory is allocated in it, and the
    target is stopped in cleanup. Benign by construction.

    The target is a process this script starts, never an existing one, and not LSASS:
    a thread into LSASS is LSASS-REMOTE-THREAD's, one severity higher.

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository (as Administrator):
             powershell -ExecutionPolicy Bypass -File scenarios\remote-thread-inject.ps1
        3) expected: one alert --
             T1055 -- powershell.exe started a thread inside ping.exe

.LINK
    ATT&CK T1055 -- https://attack.mitre.org/techniques/T1055/
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

Assert-Administrator "Run this scenario from an elevated PowerShell (the agent's ETW session reads thread starts)."
if (-not [Environment]::Is64BitProcess) {
    throw "needs a 64-bit PowerShell: the start routine's address is this process's kernel32!Sleep, valid only in a target of the same bitness."
}

Add-Type -Namespace SynthaeaScenario -Name RemoteThreads -MemberDefinition @"
[DllImport("kernel32.dll", SetLastError = true)]
public static extern System.IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, uint processId);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern bool CloseHandle(System.IntPtr handle);
[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
public static extern System.IntPtr GetProcAddress(System.IntPtr module, string name);
[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern System.IntPtr GetModuleHandle(string name);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern System.IntPtr CreateRemoteThread(System.IntPtr process, System.IntPtr attributes,
    System.UIntPtr stackSize, System.IntPtr startAddress, System.IntPtr parameter, uint flags, out uint threadId);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern uint WaitForSingleObject(System.IntPtr handle, uint milliseconds);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern bool GetExitCodeThread(System.IntPtr thread, out uint exitCode);
"@

# PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE
# | PROCESS_VM_READ: what CreateRemoteThread documents it needs.
$CreateThreadAccess = 0x0002 -bor 0x0400 -bor 0x0008 -bor 0x0020 -bor 0x0010
$WaitObject0 = 0
$ThreadTimeoutMs = 5000

$sleep = [SynthaeaScenario.RemoteThreads]::GetProcAddress(
    [SynthaeaScenario.RemoteThreads]::GetModuleHandle("kernel32.dll"), "Sleep")
if ($sleep -eq [IntPtr]::Zero) { throw "GetProcAddress(kernel32!Sleep) failed" }

# A marked target: ping of loopback stays alive for the seconds the thread needs.
$target = Start-Process -FilePath "$env:SystemRoot\System32\PING.EXE" `
    -ArgumentList '-n 30 127.0.0.1' -WindowStyle Hidden -PassThru
try {
    # Past the target's own initial thread, which its creation starts.
    Start-Sleep -Seconds 1
    $process = [SynthaeaScenario.RemoteThreads]::OpenProcess($CreateThreadAccess, $false, [uint32]$target.Id)
    if ($process -eq [IntPtr]::Zero) {
        throw "OpenProcess(ping.exe pid $($target.Id)) failed: error $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
    }
    try {
        $threadId = [uint32]0
        $thread = [SynthaeaScenario.RemoteThreads]::CreateRemoteThread(
            $process, [IntPtr]::Zero, [UIntPtr]::Zero, $sleep, [IntPtr]::Zero, 0, [ref]$threadId)
        if ($thread -eq [IntPtr]::Zero) {
            throw "CreateRemoteThread failed: error $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
        }
        try {
            if ([SynthaeaScenario.RemoteThreads]::WaitForSingleObject($thread, $ThreadTimeoutMs) -ne $WaitObject0) {
                throw "the remote thread did not finish within $ThreadTimeoutMs ms"
            }
            $exitCode = [uint32]0
            [void][SynthaeaScenario.RemoteThreads]::GetExitCodeThread($thread, [ref]$exitCode)
            Write-Host ("  thread {0} started inside ping.exe (pid {1}) at kernel32!Sleep (0x{2:x}), exited {3}" -f `
                $threadId, $target.Id, $sleep.ToInt64(), $exitCode)
        }
        finally { [void][SynthaeaScenario.RemoteThreads]::CloseHandle($thread) }
    }
    finally { [void][SynthaeaScenario.RemoteThreads]::CloseHandle($process) }
}
finally {
    if (-not $target.HasExited) { Stop-Process -Id $target.Id -Force -ErrorAction SilentlyContinue }
}

Write-Host ""
Write-Host "Done. Check the agent terminal: one T1055 alert, powershell.exe starting a thread inside ping.exe."
