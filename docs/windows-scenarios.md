# Windows scenarios

The Windows scenarios are PowerShell scripts that run on a stock **Windows PowerShell 5.1**,
under any display language. Most have a sidecar (`<name>.yaml`, the same
[format](sidecar-format.md) as the Linux scenarios), which the rig's Windows runner reads; the
rig's Windows catalog,
[`runner/scenarios-windows.conf`](https://github.com/synthaea-lab/rig/blob/main/runner/scenarios-windows.conf),
gives each scenario its `set` (`default`, `opt-in` or `gap`). The two self-checking ones
(`bits-job`, `windows-container`) judge their own side and carry no sidecar, so the catalog's
`expect` column holds what `bits-job` must raise.

The EDR-evasion scenarios (`amsi-bypass`, `etw-patch`, `powershell-v2-downgrade`,
`defender-exclusion-add`, `ppid-spoof`) prove whether the Windows sensors see common evasion
TTPs. Each exercises the real mechanism through a benign, marked, reversible stand-in and is
bound to its sidecar. Four assert a detection that should fire; `ppid-spoof` is a `gap`
scenario (its sidecar names the technique the agent does not raise yet). They are catalogued
`opt-in` (or `gap`) and stay out of the gated default set until a `win11` run records real
counts in their sidecar `notes`; promote one to `default` only with that evidence.

## The scenarios

| Scenario | Stimulus | Expected | Agent source |
| --- | --- | --- | --- |
| [`encoded-powershell.ps1`](../scenarios/windows/encoded-powershell.ps1) | `-Iterations` (default 3) `powershell.exe -EncodedCommand` runs of a payload that decodes to `Write-Host hello` | `T1059.001` and the Sigma `T1059.001/T1027`, one each per iteration, and one `T1059` self-spawn | ETW process start, command-line rule, Sigma content |
| [`scheduled-task-persistence.ps1`](../scenarios/windows/scheduled-task-persistence.ps1) | `schtasks.exe /Create` of tasks that run `notepad.exe` 70 years from now, deleted at the end | `T1053.005`, one per task | Security log event 4698 |
| [`service-install-persistence.ps1`](../scenarios/windows/service-install-persistence.ps1) | `sc.exe create` of demand-start services pointing at `notepad.exe`, deleted at the end | `T1543.003`, one per service | System log event 7045 |
| [`create-account-persistence.ps1`](../scenarios/windows/create-account-persistence.ps1) | `net user /add` of local accounts with random passwords, outside any privileged group, deleted at the end | `T1136.001`, one per account | Security log event 4720 |
| [`credential-hive-save.ps1`](../scenarios/windows/credential-hive-save.ps1) | `reg.exe save` of the SAM, SECURITY and SYSTEM hives to a directory that does not exist, so nothing is written | `T1003.002/T1003.004`, one per hive | ETW process start, Sigma content |
| [`lsass-open.ps1`](../scenarios/windows/lsass-open.ps1) | One `OpenProcess` on `lsass.exe` with a memory-read right, then `CloseHandle`; nothing is read | `T1003.001`, once | ETW Kernel-Audit-API-Calls (`ProcessAccess`), no driver |
| [`remote-thread-inject.ps1`](../scenarios/windows/remote-thread-inject.ps1) | `CreateRemoteThread` into a marked `ping.exe` this script starts, at `kernel32!Sleep` with argument 0; nothing is written into the target | `T1055`, once | ETW Kernel-Process thread start (`RemoteThread`), no driver |
| [`remote-create-attempt.ps1`](../scenarios/windows/remote-create-attempt.ps1) | `schtasks /create /s <host> ... /ru SYSTEM` and `sc.exe \\<host> create ... binPath= "cmd.exe /c ..."`, aimed at a `.invalid` host name that never resolves | `T1053.005` once, `T1543.003` twice (the remote and the local service rule) | ETW process start, Sigma content |
| [`recovery-inhibit.ps1`](../scenarios/windows/recovery-inhibit.ps1) | `vssadmin.exe delete shadows` of a shadow copy that does not exist | `T1490`, one per invocation | ETW process start, command-line rule |
| [`local-admin-add.ps1`](../scenarios/windows/local-admin-add.ps1) | A demo account created, added to the local Administrators group with `net localgroup`, removed and deleted | `T1098` twice (`net.exe` and `net1.exe`), `T1136.001` once | ETW process start, Sigma content; Security log event 4720 |
| [`bits-job.ps1`](../scenarios/windows/bits-job.ps1) | `bitsadmin /transfer` of a `whoami.exe` copy from a loopback HTTP listener into `%TEMP%`, then run | Two `bits_job` events, one `T1197` alert | ETW Bits-Client provider |
| [`windows-container.ps1`](../scenarios/windows/windows-container.ps1) | Processes in a process-isolated container (a long-lived one, and `hostname.exe` through `docker exec`) and one on the host | No alert: container processes carry the container id, the host process none | ETW process start, container attribution |
| [`amsi-bypass.ps1`](../scenarios/windows/amsi-bypass.ps1) | One `powershell.exe -Command` whose script names AMSI internals (assembled from fragments); AMSI scans it. The scanner is left intact -- only the content the detector keys on is presented | `T1562.001`, once | ETW AMSI provider (EID 1101); `amsi.rs` AMSI-tampering rule |
| [`etw-patch.ps1`](../scenarios/windows/etw-patch.ps1) | This PowerShell silences its own managed ETW log provider (process-local reflection, no native change), then spawns one `powershell.exe -EncodedCommand` | `T1059.001` and the Sigma `T1059.001/T1027`, once each: the kernel command line is unaffected | ETW process start, command-line rule, Sigma content |
| [`powershell-v2-downgrade.ps1`](../scenarios/windows/powershell-v2-downgrade.ps1) | Three `powershell.exe -version 2 -EncodedCommand` invocations; the down-level engine request does not evade the command-line detection | `T1059.001` and the Sigma `T1059.001/T1027`, once per invocation, and one `T1059` self-spawn | ETW process start, command-line rule, Sigma content |
| [`defender-exclusion-add.ps1`](../scenarios/windows/defender-exclusion-add.ps1) | `Set-MpPreference -ExclusionPath` of one marked, non-existent path, then `Remove-MpPreference` of the same path | `T1562.001`, once (the add; the removal is quiet) | Defender Operational 5007; `defender.rs` rule |
| [`ppid-spoof.ps1`](../scenarios/windows/ppid-spoof.ps1) | A benign `cmd.exe /c exit` child created with its parent reparented to a marked helper (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`) | **Gap**: names `T1134.004`, which the agent does not raise -- the sensor reads the reparented `ParentProcessID`, not the record-header creator (agent#32, agent#91) | ETW process start, ppid attribution |

The three persistence scenarios take `-Iterations` (default 3) and need Administrator: the tools
require it, and the agent needs it to read the Security log. They use the native tools (`schtasks.exe`,
`sc.exe`, `net user`) rather than the PowerShell cmdlets because those are what intrusions use;
Windows writes the same event either way. The agent's
[Windows sensors](https://github.com/synthaea-lab/agent/blob/main/docs/sensors/windows/README.md)
page describes ETW and Event Log collection.

`bits-job.ps1` exists because BITS downloads from its own service: without the Bits-Client
provider nothing ties the file to `bitsadmin.exe`. Its listener answers `HEAD` and ranged `GET`
requests, which is how BITS sizes and fetches a file. With `-MicrosoftJob` (needs internet) a
second job fetches a Microsoft connectivity-check URL, which the sensor must drop.

`windows-container.ps1` needs the Containers feature and Docker in Windows-containers mode
(Windows Server 2025, or Windows 11 22H2 or later Pro or Enterprise), and an image whose build
matches the host (`-Image`, default `mcr.microsoft.com/windows/nanoserver:ltsc2025`). Besides its
checks it prints what attribution rests on (each process's server silo id, `hcsdiag list`, the
Kernel-Process silo records), so a failure can be told apart from a wrong assumption.

## PowerShell 5.1 constraints

Every `.ps1` here must parse and behave the same on a fresh Windows install with any locale. That
rules out four things, and [`common.ps1`](../scenarios/windows/common.ps1) provides the replacement for
each:

| Constraint | Why | Use |
| --- | --- | --- |
| ASCII only | PowerShell 5.1 reads a file without a byte order mark in the ANSI code page; an em dash decodes into a character that breaks parsing | Plain ASCII; enforced by [`tools/check-ps1-ascii.py`](../tools/check-ps1-ascii.py) |
| No locale-formatted literals | `schtasks /SD 12/31/2099` is rejected under a locale whose date order differs | `Get-FarFutureDate`, which formats with the current culture's short date pattern |
| No unchecked native calls | A script that prints "created" after the tool failed validates nothing | `Invoke-Native`, which throws on a non-zero exit code and can redact arguments such as a password |
| No native prompts | A tool waiting for input on a console whose output is discarded hangs forever | `Invoke-Native` feeds one empty line and closes stdin, so a prompt gets Enter and a tool that needs real input fails loudly |

Cleanup uses `Invoke-NativeCleanup`, which warns instead of throwing, so one failed delete in a
`finally` block does not skip the rest. Scripts run with `$ErrorActionPreference = "Stop"` and
`Set-StrictMode -Version Latest`; `Get-OptionalProperty` reads a property that may be absent (the
agent's JSON leaves out unset optional fields) without tripping strict mode.

`.gitattributes` checks out `.ps1` files with CRLF line endings.

## Self-checking runs

`bits-job.ps1` and `windows-container.ps1` can start and judge their own agent. Pass the agent
binary from an elevated prompt with no other agent running:

```powershell
powershell -ExecutionPolicy Bypass -File scenarios\windows\bits-job.ps1 -AgentExe ..\agent\target\release\agent.exe
```

The harness in `common.ps1`:

| Function | Does |
| --- | --- |
| `Assert-Administrator` | Throws unless the session is elevated (the ETW session needs it) |
| `Get-RunDirectory` | `-OutDir` if given, else `%TEMP%\synthaea-lab-validation\<prefix>-<timestamp>` |
| `New-LabAgentConfig` | Writes an offline `agent.toml` into the run directory: control plane `https://cp.lab.invalid` with offline fallback, logs, state and certificates under the run directory, IPC on a named pipe of its own |
| `Start-ScenarioAgent` | Refuses if an `agent.exe` already runs, starts `agent --config <toml> run --alerts ... --events ...`, waits up to 30 seconds for the first event, then two more seconds, and fails if the agent logged that its ETW sensor failed (the Event Log sensor keeps writing events without ETW, so the first event alone proves nothing) |
| `Read-AgentEvents` | The events of one `type` (`exec`, `bits_job`) from `events.jsonl`, as objects |
| `Stop-ScenarioAgent` | Kills the agent and waits up to 10 seconds; a no-op without `-AgentExe` |
| `Write-Verdict`, `Test-VerdictPassed` | Print one `PASS` or `FAIL` line per check, and reduce the checks to the exit code |

Each self-checking scenario implements `Get-ScenarioVerdict`, which takes the recorded events and
returns `{ Check, Pass, Detail }` objects without printing anything. Keeping the verdict a pure
function is what lets [`tools/test-scenario-verdicts.ps1`](../tools/test-scenario-verdicts.ps1)
load it from the parsed script and feed it fixture events on any machine, Linux included.

Without `-AgentExe`, `bits-job.ps1` runs against an agent you started yourself and prints the
Bits-Client operational log records for its jobs as its own evidence.

## Exit codes

A Windows scenario exits 0 when it ran (and, with `-AgentExe`, every check passed) and 1
otherwise. There is no separate precondition code as on Linux: a missing elevation or feature is
a terminating error, exit 1.
