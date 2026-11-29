#Requires -Version 5.1
<#
.SYNOPSIS
Live control-plane smoke gate for AdaptiveDPI.

.DESCRIPTION
Drives only the control-plane commands exposed by adpi-cli.exe:

  help -> install -> start -> status -> doctor -> config apply -> stop -> uninstall

The last two commands run from a finally block, even when an earlier step
fails, but only after this run installed the service itself. The script starts
only the CLI executable supplied in -CliPath; it never starts a supervisor, a
driver utility or a network tool.

Two independent gates must pass before any command is started:
  * -ConfirmLive must be present;
  * the current token must be elevated.

Both gates run before a log directory is created or a process is started.
Without them the script refuses and exits 1. A refused run cannot leave
files or touch a service.

Doctor is the only step allowed to exit 1: the installed service answers over
IPC with a complete DoctorReport where service.state=running, config.state=valid,
driver.state=unknown (the IPC path does not probe the driver) and
verdict=degraded. Any other report, or any other exit code, fails the gate.

Config apply must exit 0 with JSON applied=false: the control-plane reload is
wired, so there is no config_apply_unavailable fallback any more.

Cleanup only touches what this run created. If install reports
already_installed, or its outcome cannot be read, the pre-existing
installation is left untouched: no stop and no uninstall are issued.

Each command runs with a bounded timeout. A failing stop/uninstall or an
unwritable transcript is recorded but never replaces the first failure.

Each command's stdout and stderr are saved as separate files in an isolated
log root, together with a transcript. File names derive from a fixed command
label and the step number, never from a path argument. Output is diagnostic
evidence only: this build does not attach a packet pipeline, so no traffic
result is implied.

.PARAMETER CliPath
Path to adpi-cli.exe from the portable package.

.PARAMETER ConfigPath
Directory containing service.toml, domains.toml and strategies.toml.

.PARAMETER ConfirmLive
Explicit authorisation to run the live sequence. Required.

.PARAMETER LogDir
Optional output directory. Defaults to an isolated directory under
%LOCALAPPDATA%/Temp/opencode.

.PARAMETER Help
Print usage and exit without running any command.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/live/control-plane-smoke.ps1 -CliPath .\dist\portable\AdaptiveDPI\adpi-cli.exe -ConfigPath .\dist\portable\AdaptiveDPI -ConfirmLive
#>
[CmdletBinding()]
param(
    [string]$CliPath,
    [string]$ConfigPath,
    [switch]$ConfirmLive,
    [switch]$Help,
    [string]$LogDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Bounded wait for every CLI step: a hung command must not block the gate.
$script:SmokeCommandTimeoutSeconds = 120

function Get-SmokeUsage {
    return @'
Usage:
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts/live/control-plane-smoke.ps1 -CliPath <path> -ConfigPath <path> -ConfirmLive [-LogDir <path>]

Runs only the control-plane sequence: install, start, status, doctor, config apply, then stop and uninstall in finally.
Cleanup runs only when this run installed the service; a pre-existing installation is left untouched.
-ConfirmLive and administrator elevation are required before any command runs.
Only the supplied CLI is started; no other system command is executed.
Every CLI step waits with a bounded timeout.
'@
}

function Assert-SafeText([string]$Value, [string]$What) {
    if ($Value -match '[\r\n;"''&|<>*?]') {
        throw "$What contains unsupported characters"
    }
}

function Test-IsElevated {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch {
        return $false
    }
}

function Assert-LiveGate([bool]$ConfirmLiveRequested) {
    if (-not $ConfirmLiveRequested) {
        throw 'REFUSED: -ConfirmLive is required; no live command was authorised'
    }
    if (-not (Test-IsElevated)) {
        throw 'REFUSED: administrator rights are required; no command was run'
    }
}

function Resolve-SmokeInputFile([string]$Path, [string]$What) {
    if ([string]::IsNullOrWhiteSpace($Path)) { throw "$What is required" }
    Assert-SafeText $Path $What
    $full = [System.IO.Path]::GetFullPath($Path)
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
        throw "$What is not a file: $full"
    }
    return $full
}

function Resolve-SmokeInputDirectory([string]$Path, [string]$What) {
    if ([string]::IsNullOrWhiteSpace($Path)) { throw "$What is required" }
    Assert-SafeText $Path $What
    $full = [System.IO.Path]::GetFullPath($Path)
    if (-not (Test-Path -LiteralPath $full -PathType Container)) {
        throw "$What is not a directory: $full"
    }
    return $full
}

function New-SmokeLogRoot([string]$Directory) {
    if ([string]::IsNullOrWhiteSpace($Directory)) {
        $base = Join-Path (Join-Path $env:LOCALAPPDATA 'Temp') 'opencode'
        $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
        $Directory = Join-Path $base ('control-plane-smoke-' + $stamp + '-' + $PID)
    }
    Assert-SafeText $Directory 'LogDir'
    $root = [System.IO.Path]::GetFullPath($Directory)
    if (-not (Test-Path -LiteralPath $root -PathType Container)) {
        New-Item -ItemType Directory -Path $root -Force | Out-Null
    }
    return $root
}

function Assert-SafeArguments([string[]]$Arguments, [string]$ConfigFullPath) {
    if ($null -eq $Arguments -or $Arguments.Count -eq 0) {
        throw 'empty CLI argument list'
    }
    $allowed = @('--help', '--json', 'install', 'start', 'stop', 'uninstall',
        'status', 'doctor', 'config', 'apply')
    foreach ($argument in $Arguments) {
        Assert-SafeText $argument 'CLI argument'
        if ($allowed -cnotcontains $argument -and $argument -cne $ConfigFullPath) {
            throw "unexpected CLI argument: $argument"
        }
    }

    if ($Arguments.Count -eq 1 -and $Arguments[0] -ceq '--help') { return }
    if ($Arguments.Count -eq 2 -and $Arguments[0] -ceq '--json' -and
        @('install', 'start', 'stop', 'uninstall', 'status', 'doctor') -ccontains $Arguments[1]) {
        return
    }
    if ($Arguments.Count -eq 4 -and $Arguments[0] -ceq '--json' -and
        $Arguments[1] -ceq 'config' -and $Arguments[2] -ceq 'apply' -and
        $Arguments[3] -ceq $ConfigFullPath) {
        return
    }
    throw "unexpected CLI command: $($Arguments -join ' ')"
}

function Format-SmokeArgument([string]$Value) {
    if ($Value -notmatch '\s') { return $Value }
    # A quoted argument ending in a backslash would escape the closing quote,
    # so the trailing separator is doubled for the child command line.
    $quoted = $Value
    if ($quoted.EndsWith('\')) { $quoted = $quoted + '\' }
    return '"' + $quoted + '"'
}

function Get-SmokeCommandLabel([string[]]$Arguments) {
    # Labels come from a fixed allowlist, never from a path argument: a config
    # path carries spaces, a drive colon and backslashes, none of which may end
    # up in a log file name.
    $rest = @($Arguments | Where-Object { $_ -cne '--json' })
    if ($rest.Count -eq 1) {
        switch -CaseSensitive ($rest[0]) {
            '--help' { return 'help' }
            'install' { return 'install' }
            'start' { return 'start' }
            'stop' { return 'stop' }
            'uninstall' { return 'uninstall' }
            'status' { return 'status' }
            'doctor' { return 'doctor' }
        }
    }
    if ($rest.Count -eq 3 -and $rest[0] -ceq 'config' -and $rest[1] -ceq 'apply') {
        return 'config-apply'
    }
    throw "cannot label an unexpected CLI command: $($Arguments -join ' ')"
}

function Read-SmokeLogFile([string]$Path) {
    # A killed process can leave a child still holding the redirect handle, so
    # the read is retried briefly and degrades to empty evidence instead of
    # replacing the command result with an I/O error.
    for ($attempt = 1; $attempt -le 10; $attempt++) {
        try {
            if (Test-Path -LiteralPath $Path -PathType Leaf) {
                return [System.IO.File]::ReadAllText($Path)
            }
            return ''
        }
        catch {
            Start-Sleep -Milliseconds 100
        }
    }
    return ''
}

function Invoke-AdpiCommand {
    param(
        [Parameter(Mandatory = $true)]
        [string]$CliPath,
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath,
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments,
        [Parameter(Mandatory = $true)]
        [string]$LogDir,
        [Parameter(Mandatory = $true)]
        [int]$Sequence,
        [int]$TimeoutSeconds = 0
    )

    Assert-SafeArguments -Arguments $Arguments -ConfigFullPath $ConfigPath
    $cliFull = $CliPath
    $label = Get-SmokeCommandLabel -Arguments $Arguments
    $stamp = '{0:d2}' -f $Sequence
    $stdoutPath = Join-Path $LogDir ($stamp + '-' + $label + '.stdout.txt')
    $stderrPath = Join-Path $LogDir ($stamp + '-' + $label + '.stderr.txt')
    $argumentLine = (@($Arguments | ForEach-Object { Format-SmokeArgument $_ })) -join ' '
    $budget = if ($TimeoutSeconds -gt 0) { $TimeoutSeconds } else { $script:SmokeCommandTimeoutSeconds }

    $process = Start-Process -FilePath $cliFull -ArgumentList $argumentLine -WorkingDirectory (Split-Path -Parent $cliFull) -NoNewWindow -PassThru -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath
    # Without a cached handle this host reports ExitCode as null for a process
    # started with -PassThru instead of -Wait.
    try { $null = $process.Handle } catch { }

    $timedOut = $false
    $finished = $false
    try {
        # WaitForExit(milliseconds) bounds the wait; the parameterless overload
        # below is what flushes redirected streams in this host.
        $finished = $process.WaitForExit($budget * 1000)
    }
    catch {
        $finished = $true
    }
    if (-not $finished) {
        $timedOut = $true
        try { $process.Kill() } catch { }
        try { [void]$process.WaitForExit(5000) } catch { }
    }
    elseif ($process.HasExited) {
        try { $process.WaitForExit() } catch { }
    }

    $stdoutText = Read-SmokeLogFile -Path $stdoutPath
    $stderrText = Read-SmokeLogFile -Path $stderrPath
    $exitCode = -1
    if (-not $timedOut) {
        try { $exitCode = $process.ExitCode } catch { $exitCode = -1 }
    }
    if ($timedOut) {
        $stderrText = "command timed out after $budget" + "s; stdout and stderr may be partial"
    }

    return [pscustomobject]@{
        ExitCode       = $exitCode
        StdOut         = $stdoutText
        StdErr         = $stderrText
        StdOutPath     = $stdoutPath
        StdErrPath     = $stderrPath
        TimedOut       = $timedOut
        TimeoutSeconds = $budget
    }
}

function ConvertFrom-SmokeJson([string]$Text, [string]$Step) {
    if ([string]::IsNullOrWhiteSpace($Text)) {
        throw "${Step}: expected JSON output, got nothing"
    }
    try {
        return ($Text | ConvertFrom-Json -ErrorAction Stop)
    }
    catch {
        throw "${Step}: output is not valid JSON ($($_.Exception.Message))"
    }
}

function Assert-SmokeStatus($Document, [string]$Expected, [string]$Step) {
    if ($null -eq $Document.PSObject.Properties['status']) {
        throw "${Step}: JSON has no status field"
    }
    if ($Document.status -cne $Expected) {
        throw "${Step}: expected status $Expected, got $($Document.status)"
    }
}

function Assert-ControlPlaneHelp([string]$Text) {
    if ([string]::IsNullOrWhiteSpace($Text)) {
        throw 'help: the CLI produced no help text'
    }
    foreach ($token in @('--json', 'status', 'doctor', 'config apply', 'install', 'start', 'stop', 'uninstall')) {
        if (-not $Text.Contains($token)) {
            throw "help does not list the control-plane command '$token'"
        }
    }
    # Pure string patterns: no command built from these values is ever started.
    $outsideScope = @(
        '(?i)\bwindivert\b', '(?i)\broute\s+(add|delete|change)\b',
        '(?i)\bdnscmd\b', '(?i)\bnetsh\b', '(?i)\bfirewall\b',
        '(?i)\bping\b', '(?i)\bcurl\b', '(?i)\bwget\b',
        '(?i)invoke-webrequest', '(?i)test-netconnection',
        '(?i)packet\s+inject', '(?i)driver\s+load', '(?i)\bsc\.exe\b', '(?i)\breg\.exe\b'
    )
    foreach ($pattern in $outsideScope) {
        if ($Text -match $pattern) {
            throw "help advertises an operation outside the control-plane: $pattern"
        }
    }
}

function Assert-NotTimedOut($Result, [string]$Step) {
    if ($Result.TimedOut) {
        throw "${Step}: command timed out after $($Result.TimeoutSeconds)s"
    }
}

function Assert-OkResult($Result, [string]$Step, [string]$ExpectedStatus, [string]$ExpectedState) {
    Assert-NotTimedOut $Result $Step
    if ($Result.ExitCode -ne 0) {
        $detail = if (-not [string]::IsNullOrWhiteSpace($Result.StdErr)) { $Result.StdErr } else { $Result.StdOut }
        throw "${Step}: command failed (exit $($Result.ExitCode)): $detail"
    }
    $document = ConvertFrom-SmokeJson $Result.StdOut $Step
    if (-not [string]::IsNullOrEmpty($ExpectedStatus)) {
        Assert-SmokeStatus $document $ExpectedStatus $Step
    }
    if (-not [string]::IsNullOrEmpty($ExpectedState) -and $document.state -cne $ExpectedState) {
        throw "${Step}: expected state $ExpectedState, got $($document.state)"
    }
}

function Assert-StatusResult($Result) {
    Assert-NotTimedOut $Result 'status'
    if ($Result.ExitCode -ne 0) {
        $detail = if (-not [string]::IsNullOrWhiteSpace($Result.StdErr)) { $Result.StdErr } else { $Result.StdOut }
        throw "status: command failed (exit $($Result.ExitCode)): $detail"
    }
    $document = ConvertFrom-SmokeJson $Result.StdOut 'status'
    if ($document.service -cne 'AdaptiveDPI') {
        throw "status: expected service AdaptiveDPI, got $($document.service)"
    }
    if ($document.state -cne 'running') {
        throw "status: expected state running, got $($document.state)"
    }
    if ($document.pipeline -cne 'not_attached') {
        throw "status: pipeline must be not_attached, got $($document.pipeline)"
    }
    if ($document.windivert -cne 'not_loaded') {
        throw "status: driver must be not_loaded, got $($document.windivert)"
    }
    if ($document.applied -ne $false) {
        throw "status: applied must stay false, got $($document.applied)"
    }
}

function Assert-DoctorResult($Result) {
    Assert-NotTimedOut $Result 'doctor'
    $document = ConvertFrom-SmokeJson $Result.StdOut 'doctor'
    foreach ($field in @('service', 'driver', 'config', 'conflicts', 'fail_open', 'verdict')) {
        if ($null -eq $document.PSObject.Properties[$field]) {
            throw "doctor: report has no '$field' field"
        }
    }
    if ($null -eq $document.driver.PSObject.Properties['state']) {
        throw 'doctor: driver has no state'
    }
    if ($Result.ExitCode -eq 0) {
        if ($document.verdict -cne 'healthy') {
            throw "doctor: exit 0 requires verdict healthy, got $($document.verdict)"
        }
        return 'pass'
    }
    if ($Result.ExitCode -ne 1) {
        throw "doctor: unexpected exit code $($Result.ExitCode)"
    }
    # The installed service answers over IPC and does not probe the driver, so
    # the honest report is driver=unknown with a degraded verdict. A report that
    # claims the driver is missing describes the local probe path, not this one.
    if ($document.driver.state -cne 'unknown') {
        throw "doctor: exit 1 is allowed only with driver=unknown, got $($document.driver.state)"
    }
    if ($document.verdict -cne 'degraded') {
        throw "doctor: an unprobed driver must give verdict degraded, got $($document.verdict)"
    }
    if ($document.service.state -cne 'running') {
        throw "doctor: control-plane service is $($document.service.state), expected running"
    }
    if ($document.config.state -cne 'valid') {
        throw "doctor: configuration check is $($document.config.state), expected valid"
    }
    return 'expected'
}

function Assert-ApplyResult($Result) {
    Assert-NotTimedOut $Result 'config apply'
    if ($Result.ExitCode -ne 0) {
        $detail = if (-not [string]::IsNullOrWhiteSpace($Result.StdErr)) { $Result.StdErr } else { $Result.StdOut }
        throw "config apply: command failed (exit $($Result.ExitCode)): $detail"
    }
    # Task 6 wired the control-plane reload, so applied=false is the honest
    # success result and config_apply_unavailable is no longer expected.
    $document = ConvertFrom-SmokeJson $Result.StdOut 'config apply'
    if ($null -eq $document.PSObject.Properties['applied']) {
        throw 'config apply: JSON has no applied field'
    }
    if ($document.applied -ne $false) {
        throw "config apply: applied must stay false, got $($document.applied)"
    }
    return 'pass'
}

function Add-Step($Result, [string]$Name, [int]$ExitCode, [string]$Outcome, [string]$Note) {
    $Result.Steps += [pscustomobject]@{
        Name     = $Name
        ExitCode = $ExitCode
        Outcome  = $Outcome
        Note     = $Note
    }
}

function Write-SmokeTranscript($Result, [string]$Directory) {
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $lines.Add('control-plane smoke transcript')
    $lines.Add('success: ' + $Result.Success)
    if (-not [string]::IsNullOrEmpty($Result.Failure)) {
        $lines.Add('failure: ' + $Result.Failure)
    }
    foreach ($step in $Result.Steps) {
        $lines.Add(('{0} | exit={1} | {2} | {3}' -f $step.Name, $step.ExitCode, $step.Outcome, $step.Note))
    }
    $path = Join-Path $Directory 'transcript.log'
    [System.IO.File]::WriteAllText(
        $path,
        (($lines -join [Environment]::NewLine) + [Environment]::NewLine),
        [System.Text.UTF8Encoding]::new($false))
}

function Invoke-Smoke {
    param(
        [string]$CliPath,
        [string]$ConfigPath,
        [switch]$ConfirmLive,
        [switch]$Help,
        [string]$LogDir
    )

    $result = [pscustomobject]@{
        Success = $false
        Steps   = @()
        Failure = $null
        LogDir  = $null
        Help    = $false
        Usage   = $null
    }

    if ($Help) {
        $result.Help = $true
        $result.Success = $true
        $result.Usage = Get-SmokeUsage
        return $result
    }

    # Refusals happen here: before input resolution, log creation or any call.
    Assert-LiveGate -ConfirmLiveRequested ([bool]$ConfirmLive)
    $cliFull = Resolve-SmokeInputFile -Path $CliPath -What 'CLI path'
    $cfgFull = Resolve-SmokeInputDirectory -Path $ConfigPath -What 'config path'
    $logRoot = New-SmokeLogRoot -Directory $LogDir
    $result.LogDir = $logRoot
    $sequence = 0
    # Ownership marker: only what this run installed may be removed again.
    $installedByThisRun = $false

    try {
        $sequence++
        $reply = Invoke-AdpiCommand -CliPath $cliFull -ConfigPath $cfgFull -Arguments @('--help') -LogDir $logRoot -Sequence $sequence
        if ($reply.ExitCode -ne 0) {
            throw "help: CLI exited with $($reply.ExitCode)"
        }
        Assert-ControlPlaneHelp -Text $reply.StdOut
        Add-Step $result 'help' $reply.ExitCode 'pass' 'control-plane commands only'

        $sequence++
        $reply = Invoke-AdpiCommand -CliPath $cliFull -ConfigPath $cfgFull -Arguments @('--json', 'install') -LogDir $logRoot -Sequence $sequence
        Assert-OkResult $reply 'install' 'installed' $null
        # Reached only for a confirmed install by this run: already_installed
        # and unreadable outcomes leave the marker false.
        $installedByThisRun = $true
        Add-Step $result 'install' $reply.ExitCode 'pass' 'installed by this run'

        $sequence++
        $reply = Invoke-AdpiCommand -CliPath $cliFull -ConfigPath $cfgFull -Arguments @('--json', 'start') -LogDir $logRoot -Sequence $sequence
        Assert-OkResult $reply 'start' $null 'running'
        Add-Step $result 'start' $reply.ExitCode 'pass' 'service running'

        $sequence++
        $reply = Invoke-AdpiCommand -CliPath $cliFull -ConfigPath $cfgFull -Arguments @('--json', 'status') -LogDir $logRoot -Sequence $sequence
        Assert-StatusResult $reply
        Add-Step $result 'status' $reply.ExitCode 'pass' 'honest not_attached status'

        $sequence++
        $reply = Invoke-AdpiCommand -CliPath $cliFull -ConfigPath $cfgFull -Arguments @('--json', 'doctor') -LogDir $logRoot -Sequence $sequence
        $outcome = Assert-DoctorResult $reply
        Add-Step $result 'doctor' $reply.ExitCode $outcome 'unprobed driver is the expected degraded report'

        $sequence++
        $reply = Invoke-AdpiCommand -CliPath $cliFull -ConfigPath $cfgFull -Arguments @('--json', 'config', 'apply', $cfgFull) -LogDir $logRoot -Sequence $sequence
        $outcome = Assert-ApplyResult $reply
        Add-Step $result 'config-apply' $reply.ExitCode $outcome 'applied=false is the expected honest result'

        $result.Success = $true
    }
    catch {
        $result.Success = $false
        $result.Failure = $_.Exception.Message
    }
    finally {
        # Cleanup is bounded to this run: a pre-existing installation is never
        # stopped or removed, because that would destroy foreign state.
        if ($installedByThisRun) {
            $cleanup = @(
                @{ Name = 'stop'; Arguments = @('--json', 'stop') },
                @{ Name = 'uninstall'; Arguments = @('--json', 'uninstall') }
            )
            foreach ($step in $cleanup) {
                try {
                    $sequence++
                    $reply = Invoke-AdpiCommand -CliPath $cliFull -ConfigPath $cfgFull -Arguments $step.Arguments -LogDir $logRoot -Sequence $sequence
                    if ($step.Name -eq 'stop') {
                        Assert-OkResult $reply 'stop' $null 'stopped'
                    }
                    else {
                        Assert-OkResult $reply 'uninstall' 'uninstalled' $null
                    }
                    Add-Step $result $step.Name $reply.ExitCode 'pass' 'cleanup of this run'
                }
                catch {
                    Add-Step $result $step.Name -1 'fail' $_.Exception.Message
                    if ($result.Success) {
                        $result.Success = $false
                        $result.Failure = ($step.Name + ': ' + $_.Exception.Message)
                    }
                }
            }
        }
        else {
            Add-Step $result 'cleanup' -1 'skipped' 'install did not succeed in this run; pre-existing installation left untouched'
        }

        # A transcript is evidence, not a result: failing to write it must not
        # replace the failure that ended the sequence.
        try {
            Write-SmokeTranscript $result $logRoot
        }
        catch {
            Add-Step $result 'transcript' -1 'fail' $_.Exception.Message
            if ($result.Success) {
                $result.Success = $false
                $result.Failure = 'transcript: ' + $_.Exception.Message
            }
        }
    }

    return $result
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        $smoke = Invoke-Smoke -CliPath $CliPath -ConfigPath $ConfigPath -ConfirmLive:$ConfirmLive -Help:$Help -LogDir $LogDir
        if ($smoke.Help) {
            Write-Output $smoke.Usage
            exit 0
        }
        foreach ($step in $smoke.Steps) {
            Write-Output ('{0}: exit={1} {2} {3}' -f $step.Name, $step.ExitCode, $step.Outcome, $step.Note)
        }
        Write-Output ('Log: ' + $smoke.LogDir)
        if ($smoke.Success) {
            Write-Output 'Control-plane smoke: PASS (no traffic result is implied)'
            exit 0
        }
        [Console]::Error.WriteLine('Control-plane smoke: FAIL - ' + $smoke.Failure)
        exit 1
    }
    catch {
        [Console]::Error.WriteLine($_.Exception.Message)
        exit 1
    }
}
