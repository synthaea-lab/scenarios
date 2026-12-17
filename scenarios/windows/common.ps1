<#
.SYNOPSIS
    Helpers shared by the Windows scenarios, dot-sourced by each of them.

.DESCRIPTION
    Every .ps1 here must run on a stock Windows PowerShell 5.1
    under any locale (#433), which rules out three things:
      - Non-ASCII characters. PowerShell 5.1 reads a BOM-less file as the ANSI
        code page, and an em dash decodes to a closing smart quote that breaks
        parsing. The scripts stay ASCII-only (tools/check-ps1-ascii.py).
      - Locale-formatted literals. `schtasks /SD 12/31/2099` is rejected on a
        French locale ("date de debut incorrecte"); use Get-FarFutureDate.
      - Unchecked native calls. A scenario that prints "created" after the tool
        failed cannot validate a detection; use Invoke-Native.
      - Native prompts. Invoke-Native feeds the tool one empty line and closes
        its stdin, so a prompt gets Enter instead of waiting forever on a
        console whose output goes to Out-Null. A tool that needs real input
        then fails loudly rather than hanging: `schtasks /Change` asks for the
        run-as password even with /IT or /RU, hung the first cut of the
        task-hijack scenario, and rejects the empty line (lab, fr-FR,
        2026-09-25). Rewrite a task's action with Set-ScheduledTask instead.
#>

function Invoke-Native {
    <#
    .SYNOPSIS
        Runs a native tool with one empty line on stdin, discards its output,
        throws on a non-zero exit code. Arguments listed in -Redact (e.g. a password) show as
        *** in the error.
    #>
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$Arguments = @(),
        [string[]]$Redact = @()
    )
    "" | & $FilePath @Arguments | Out-Null
    if ($LASTEXITCODE -ne 0) {
        $shown = $Arguments | ForEach-Object { if ($Redact -contains $_) { "***" } else { $_ } }
        throw "$FilePath $($shown -join ' ') failed with exit code $LASTEXITCODE"
    }
}

# What Invoke-NativeAttempt returns when Windows refused to start the tool: no exit code a
# tool can return (those are 0 and up to 32 bits, never this text).
$StartRefused = "start refused"

# ERROR_ACCESS_DENIED.
$AccessDenied = 5

function Invoke-NativeAttempt {
    <#
    .SYNOPSIS
        Runs a native tool whose command line is the point and whose failure is intended (a
        save to a path that cannot exist, a delete of something that does not exist): no
        input, output discarded, the exit code returned.

        Returns $StartRefused when Windows refuses to start the tool at all. In the lab
        (2026-11-28) `reg.exe save HKLM\SECURITY` was refused with "Access is denied" in 7 runs
        of 12, while Microsoft Defender logged detections (events 1116 and 1117).
        The refused start is still a process creation the agent reports, command line
        included, so for these scenarios it is one more way the attempt fails.

        The tool is started with one CreateProcess call, not through the call operator: on
        such a refusal `& tool` starts the tool a second time (seen as a second process 230 ms
        later, its command line carrying the program path twice), and a scenario that counts
        alerts per command then counts one too many.
    #>
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$Arguments = @()
    )
    $start = New-Object System.Diagnostics.ProcessStartInfo
    $start.FileName = $FilePath
    $start.Arguments = ($Arguments | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join " "
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    try {
        $process = [System.Diagnostics.Process]::Start($start)
    }
    catch [System.ComponentModel.Win32Exception] {
        # Only "access denied": a tool that is not there is a mistake in the scenario.
        if ($_.Exception.NativeErrorCode -ne $AccessDenied) { throw }
        return $StartRefused
    }
    try {
        $process.StandardInput.Close()
        # Both streams are drained, one of them asynchronously: a tool that fills the pipe
        # nobody reads never exits.
        $errors = $process.StandardError.ReadToEndAsync()
        [void]$process.StandardOutput.ReadToEnd()
        [void]$errors.Result
        $process.WaitForExit()
        $process.ExitCode
    }
    finally {
        $process.Dispose()
    }
}

function Invoke-NativeCleanup {
    <#
    .SYNOPSIS
        Cleanup counterpart of Invoke-Native: warns instead of throwing, so one
        failed delete in a `finally` block does not skip the remaining ones.
    #>
    param(
        [Parameter(Mandatory)][string]$Description,
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$Arguments = @()
    )
    "" | & $FilePath @Arguments | Out-Null
    if ($LASTEXITCODE -eq 0) {
        Write-Host "  deleted $Description"
    }
    else {
        Write-Warning "could not delete $Description ($FilePath exit code $LASTEXITCODE), remove it by hand"
    }
}

function Get-OptionalProperty {
    <#
    .SYNOPSIS
        The value of property $Name on $InputObject, or $null when $InputObject
        is $null or has no such property. Under Set-StrictMode a missing
        property throws, and the agent's JSON leaves out unset optional fields
        (e.g. meta.container on a host process).
    #>
    param(
        [AllowNull()]$InputObject,
        [Parameter(Mandatory)][string]$Name
    )
    if ($null -eq $InputObject) { return $null }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($property) { $property.Value } else { $null }
}

function Get-FarFutureDate {
    <#
    .SYNOPSIS
        A date 70 years out, in the current culture's short date format, which
        is what `schtasks /SD` parses (lab, fr-FR, 2026-09-25: dd/MM/yyyy). Day and
        month are padded to two digits and the year to four: schtasks refuses the
        en-US pattern's own M/d/yyyy for a single-digit day or month ("12/1/2096",
        lab, 2026-12-01).
    #>
    $pattern = (Get-Culture).DateTimeFormat.ShortDatePattern `
        -replace 'd+', 'dd' -replace 'M+', 'MM' -replace 'y+', 'yyyy'
    (Get-Date).AddYears(70).ToString($pattern)
}

# -- Files: the scenario's own shortcuts and files --

function New-ScenarioShortcut {
    <#
    .SYNOPSIS
        Writes a shortcut at $Path naming $TargetPath, through WScript.Shell (the shell's
        IShellLink save, which rewrites the whole file).
    #>
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$TargetPath
    )
    $shell = New-Object -ComObject WScript.Shell
    try {
        $shortcut = $shell.CreateShortcut($Path)
        $shortcut.TargetPath = $TargetPath
        $shortcut.Save()
        Write-Host "  wrote $Path"
    }
    finally {
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
    }
}

function Remove-ScenarioFile {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    try {
        Remove-Item -LiteralPath $Path -Force
        Write-Host "  deleted $Path"
    }
    catch {
        Write-Warning "could not delete $Path ($_), remove it by hand"
    }
}

function Assert-ScenarioFilesAbsent {
    param([Parameter(Mandatory)][string[]]$Paths)
    foreach ($path in $Paths) {
        if (Test-Path -LiteralPath $path) {
            throw "$path already exists: refusing to touch a file this scenario did not create."
        }
    }
}

# -- Registry: the scenario's own keys and values, through the .NET registry API --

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
        [Parameter(Mandatory)][AllowEmptyString()][string]$Name,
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

function Assert-ScenarioValueAbsent {
    param(
        [Parameter(Mandatory)][Microsoft.Win32.RegistryKey]$Hive,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name
    )
    $key = $Hive.OpenSubKey($Path)
    if ($null -eq $key) { return }
    try {
        if ($null -ne $key.GetValue($Name)) {
            throw "$($Hive.Name)\$Path\$Name already exists: refusing to touch a value this scenario did not create."
        }
    }
    finally {
        $key.Close()
    }
}

# -- Agent harness: the -AgentExe self-checking runs -----------------------------

function Assert-Administrator {
    <#
    .SYNOPSIS
        Throws $Message unless this PowerShell runs elevated.
    #>
    param([Parameter(Mandatory)][string]$Message)
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw $Message
    }
}

function New-LabAgentConfig {
    <#
    .SYNOPSIS
        Writes an offline lab agent.toml into $Dir, keeping certs, logs and state
        under it, with its IPC endpoint at \\.\pipe\$PipeName. Returns its path.
    #>
    param(
        [Parameter(Mandatory)][string]$Dir,
        [Parameter(Mandatory)][string]$PipeName
    )
    $config = Join-Path $Dir "agent.toml"
    # Same template as rig\runner\windows\validate-admin.ps1: offline, nothing
    # outside the run directory.
    @"
schema_version = 1

[server]
control_plane_url = "https://cp.lab.invalid"
mtls_cert = '$Dir\certs\client.crt'
mtls_key = '$Dir\certs\client.key'
mtls_passphrase = "envvar:SYNTHAEA_MTLS_PASSPHRASE"
offline_fallback = true

[log]
dir = '$Dir\logs'
level = "info"
max_mb = 64

[storage]
state_dir = '$Dir\state'
spool_max_mb = 64

[ipc]
endpoint = '\\.\pipe\$PipeName'

[resources]
worker_threads = 0
max_reconnect_backoff_ms = 60000
"@ | Set-Content -LiteralPath $config -Encoding Ascii
    $config
}

function Start-ScenarioAgent {
    <#
    .SYNOPSIS
        Starts $AgentExe on a fresh lab config in $Dir (created if missing) and
        waits until its ETW trace runs. Returns { Process, Dir, Events, Alerts }
        for Stop-ScenarioAgent and the scenario's checks. The caller asserts
        elevation first (Assert-Administrator).
    #>
    param(
        [Parameter(Mandatory)][string]$AgentExe,
        [Parameter(Mandatory)][string]$Dir,
        [Parameter(Mandatory)][string]$PipeName
    )
    if (-not (Test-Path $AgentExe)) { throw "agent.exe not found at $AgentExe (cargo build --release -p agent)" }
    if (Get-Process -Name "agent" -ErrorAction SilentlyContinue) {
        throw "An agent.exe is already running; stop it first (this run starts its own)."
    }
    $exe = (Resolve-Path $AgentExe).Path
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    $Dir = (Resolve-Path $Dir).Path
    $config = New-LabAgentConfig -Dir $Dir -PipeName $PipeName
    $events = Join-Path $Dir "events.jsonl"
    $alerts = Join-Path $Dir "alerts.ndjson"
    $agentArgs = @("--config", "`"$config`"", "run", "--alerts", "`"$alerts`"", "--events", "`"$events`"")
    $proc = Start-Process -FilePath $exe -ArgumentList $agentArgs -WorkingDirectory $Dir `
        -RedirectStandardOutput "$Dir\stdout.log" -RedirectStandardError "$Dir\stderr.log" `
        -WindowStyle Hidden -PassThru
    Write-Host "agent started (pid $($proc.Id)), output in $Dir"
    # Ready once the first event lands: the pid store is seeded and the trace runs.
    $deadline = (Get-Date).AddSeconds(30)
    while (-not ((Test-Path $events) -and (Get-Item $events).Length -gt 0)) {
        if ($proc.HasExited) { throw "the agent exited at startup; see $Dir\stderr.log" }
        if ((Get-Date) -gt $deadline) { throw "the agent produced no events in 30s; see $Dir\stderr.log" }
        Start-Sleep -Milliseconds 500
    }
    # The Event Log sensor keeps writing events when ETW is down, so the first
    # event alone does not prove the trace is up.
    Start-Sleep -Seconds 2
    if ((Get-Content -LiteralPath "$Dir\stderr.log" -Raw -ErrorAction SilentlyContinue) -match "ETW sensor failed") {
        Stop-Process -Id $proc.Id -Force
        throw "the agent's ETW sensor failed to start; see $Dir\stderr.log"
    }
    [pscustomobject]@{ Process = $proc; Dir = $Dir; Events = $events; Alerts = $alerts }
}

function Stop-ScenarioAgent {
    <#
    .SYNOPSIS
        Kills an agent Start-ScenarioAgent started and waits up to 10 s for it to
        exit. A $null $Agent (no -AgentExe run) is a no-op.
    #>
    param($Agent)
    if ($Agent -and -not $Agent.Process.HasExited) {
        Stop-Process -Id $Agent.Process.Id -Force
        $Agent.Process.WaitForExit(10000) | Out-Null
    }
}

function Get-RunDirectory {
    <#
    .SYNOPSIS
        Where a self-checking run keeps its files: $OutDir when given, else a
        fresh %TEMP%\synthaea-lab-validation\<Prefix>-<timestamp>. Creates nothing.
    #>
    param(
        [string]$OutDir = "",
        [Parameter(Mandatory)][string]$Prefix
    )
    if ($OutDir) { return $OutDir }
    Join-Path $env:TEMP ("synthaea-lab-validation\$Prefix-" + (Get-Date -Format "yyyyMMdd-HHmmss"))
}

function Read-AgentEvents {
    <#
    .SYNOPSIS
        The events of one $Type (e.g. "exec", "bits_job") in the agent's
        events.jsonl at $Path, as objects.
    #>
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Type
    )
    $prefix = '{"type":"' + $Type + '"'
    Get-Content -LiteralPath $Path | Where-Object { $_.StartsWith($prefix) } | ForEach-Object { $_ | ConvertFrom-Json }
}

# -- Self-check verdict -----------------------------------------------------------
# A scenario's Get-ScenarioVerdict returns its checks as { Check, Pass, Detail }
# objects and prints nothing; these two print them and reduce them to the exit code.

function Write-Verdict {
    <#
    .SYNOPSIS
        Prints one "PASS  <check>: <detail>" or "FAIL  ..." line per result.
    #>
    param([AllowEmptyCollection()][object[]]$Results = @())
    foreach ($result in $Results) {
        $verdict = if ($result.Pass) { "PASS" } else { "FAIL" }
        $color = if ($result.Pass) { "Green" } else { "Red" }
        Write-Host ("{0}  {1}: {2}" -f $verdict, $result.Check, $result.Detail) -ForegroundColor $color
    }
}

function Test-VerdictPassed {
    <#
    .SYNOPSIS
        True when no result failed. Prints nothing.
    #>
    param([AllowEmptyCollection()][object[]]$Results = @())
    @($Results | Where-Object { -not $_.Pass }).Count -eq 0
}
