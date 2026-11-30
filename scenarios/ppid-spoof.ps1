<#
.SYNOPSIS
    Parent-process spoofing scenario for T1134.004.

.DESCRIPTION
    Assertion for "a process reparented to a different parent is attributed to its
    true creator, not to the parent an attacker named".

    Windows lets a process name a different parent for a child it creates, through
    the supported CreateProcess attribute PROC_THREAD_ATTRIBUTE_PARENT_PROCESS.
    The child's parent-id field then points at the named process, not the creator.
    Attackers use this to make a payload look like a child of a benign, trusted
    process (T1134.004, Parent PID Spoofing). The Kernel-Process ProcessStart
    event carries the reparented id in its ParentProcessID field, which the agent
    reads for the exec event's ppid
    (crates/sensors/windows/etw/src/providers.rs: `ppid:
    parser.try_parse("ParentProcessID")`). The record header separately names the
    real creator, which the sensor does not read.

    Shape, benign by construction: a short-lived, marked helper is started to be
    the named parent, then one `cmd.exe /c exit` child is created with its parent
    reparented to that helper. The true creator is this PowerShell. Nothing is
    injected, no memory is modified and no payload runs -- only a benign child is
    created with a reparented parent, and the helper is stopped in cleanup.

    This is a `gap` scenario: its sidecar names T1134.004, the technique that
    should fire, and the agent does not raise it today (agent#32, agent#91). Run by
    name it reads as a finding, not a pass or a fail, and flips to a pass the day
    the sensor compares the record-header creator with the reparented
    ParentProcessID. It needs the ETW + socket-poll path only, not the Windows
    kernel minifilter (not installed in the lab).

.NOTES
    Usage:
        1) terminal A (as Administrator, in the agent checkout):
             target\release\agent.exe run
        2) terminal B, in this repository (as Administrator):
             powershell -ExecutionPolicy Bypass -File scenarios\ppid-spoof.ps1
        3) expected today: no alert. In the agent's exec events the child carries
           ppid = the spoofed helper, not this PowerShell -- the gap this scenario
           records. The three pids to compare are printed below.

.LINK
    ATT&CK T1134.004 -- https://attack.mitre.org/techniques/T1134/004/
    https://github.com/synthaea-lab/agent/issues/32
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")
Set-StrictMode -Version Latest

Assert-Administrator "needs an elevated PowerShell (the agent's ETW session reads process creation)."

Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class SynthaeaReparent {
    [StructLayout(LayoutKind.Sequential)]
    struct StartupInfo {
        public int cb; public string reserved; public string desktop; public string title;
        public int x; public int y; public int xSize; public int ySize; public int xCount; public int yCount;
        public int fill; public int flags; public short showWindow; public short reserved2;
        public IntPtr reserved3; public IntPtr stdInput; public IntPtr stdOutput; public IntPtr stdError;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct StartupInfoEx { public StartupInfo startupInfo; public IntPtr attributeList; }
    [StructLayout(LayoutKind.Sequential)]
    struct ProcessInformation { public IntPtr process; public IntPtr thread; public int processId; public int threadId; }

    const int ParentProcessAttribute = 0x00020000;      // PROC_THREAD_ATTRIBUTE_PARENT_PROCESS
    const int ExtendedStartupInfoPresent = 0x00080000;  // EXTENDED_STARTUPINFO_PRESENT
    const int ProcessCreateProcess = 0x0080;            // PROCESS_CREATE_PROCESS

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(int access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attribute, ref IntPtr value, IntPtr size, IntPtr prev, IntPtr ret);
    [DllImport("kernel32.dll")]
    static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool CreateProcess(string app, string cmdline, IntPtr procAttrs, IntPtr threadAttrs,
        bool inherit, int flags, IntPtr env, string dir, ref StartupInfoEx si, out ProcessInformation pi);

    // Creates `cmdline` with its parent reparented to `parentPid`. Returns the new
    // child's process id. Throws Win32Exception named after the failing step.
    public static int SpawnWithParent(int parentPid, string cmdline) {
        IntPtr parent = OpenProcess(ProcessCreateProcess, false, parentPid);
        if (parent == IntPtr.Zero) { throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenProcess(parent)"); }
        IntPtr list = IntPtr.Zero; IntPtr value = parent;
        try {
            IntPtr size = IntPtr.Zero;
            InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
            list = Marshal.AllocHGlobal(size);
            if (!InitializeProcThreadAttributeList(list, 1, 0, ref size)) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "InitializeProcThreadAttributeList");
            }
            if (!UpdateProcThreadAttribute(list, 0, (IntPtr)ParentProcessAttribute, ref value, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero)) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "UpdateProcThreadAttribute");
            }
            StartupInfoEx si = new StartupInfoEx();
            si.startupInfo.cb = Marshal.SizeOf(typeof(StartupInfoEx));
            si.attributeList = list;
            ProcessInformation pi;
            if (!CreateProcess(null, cmdline, IntPtr.Zero, IntPtr.Zero, false, ExtendedStartupInfoPresent, IntPtr.Zero, null, ref si, out pi)) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateProcess");
            }
            CloseHandle(pi.process); CloseHandle(pi.thread);
            return pi.processId;
        }
        finally {
            if (list != IntPtr.Zero) { DeleteProcThreadAttributeList(list); Marshal.FreeHGlobal(list); }
            CloseHandle(parent);
        }
    }
}
'@

# A marked, short-lived helper to be the named (spoofed) parent. ping of
# loopback keeps it alive for the seconds the child needs, and benign.
$helper = Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" `
    -ArgumentList '/c ping -n 20 127.0.0.1 >nul' -WindowStyle Hidden -PassThru
try {
    Start-Sleep -Milliseconds 500
    $childPid = [SynthaeaReparent]::SpawnWithParent($helper.Id, "$env:SystemRoot\System32\cmd.exe /c exit")
    Write-Host "  true creator (this PowerShell) pid $PID"
    Write-Host "  spoofed parent (marked cmd.exe helper)  pid $($helper.Id)"
    Write-Host "  reparented child (cmd.exe /c exit)       pid $childPid"
}
finally {
    if (-not $helper.HasExited) { Stop-Process -Id $helper.Id -Force -ErrorAction SilentlyContinue }
}

Write-Host ""
Write-Host "Done. In the agent's exec event for the child, ppid should be the true creator"
Write-Host "($PID), not the spoofed helper. Today the sensor records the spoofed parent and"
Write-Host "raises no T1134.004: the gap this scenario records (agent#32)."
