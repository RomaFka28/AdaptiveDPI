#Requires -Version 5.1
<#
.SYNOPSIS
Safety-first tests for scripts/live/control-plane-smoke.ps1.

.DESCRIPTION
Every case is local and read-only with respect to the system under test:

  * the smoke script is dot-sourced, so its gate and step runner can be
    exercised without starting a real CLI process;
  * a recording stub replaces Invoke-AdpiCommand, so "before side effects"
    means literally zero CLI invocations in the refusal cases;
  * the only real processes are throw-away .cmd shims in an isolated temp
    directory, used to verify argument passing, stream capture, log naming,
    the bounded wait and the transcript failure path;
  * no service, SCM mutation, registry write, driver, route, DNS, firewall or
    network operation is performed.

The script is expected to refuse without -ConfirmLive and without elevation,
to keep CLI help honest, to accept only the installed service's degraded
DoctorReport, to require config apply applied=false, to clean up only what this
run installed, and never to let cleanup open a bounded wait forever.
#>
$ErrorActionPreference = 'Stop'

$scriptRoot = Split-Path -Parent $PSScriptRoot
$smokeScript = Join-Path $scriptRoot 'live/control-plane-smoke.ps1'
if (-not (Test-Path -LiteralPath $smokeScript -PathType Leaf)) {
    throw "smoke script not found: $smokeScript"
}

$script:passed = 0
$script:failed = 0
$script:tempRoots = New-Object 'System.Collections.Generic.List[string]'

function New-TestRoot {
    $base = Join-Path (Join-Path $env:LOCALAPPDATA 'Temp') 'opencode'
    if (-not (Test-Path -LiteralPath $base -PathType Container)) {
        New-Item -ItemType Directory -Path $base -Force | Out-Null
    }
    $root = Join-Path $base ('adpi-smoke-test-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $root | Out-Null
    $script:tempRoots.Add($root)
    return $root
}

function New-CliResult([int]$ExitCode, [string]$StdOut, [string]$StdErr) {
    return [pscustomobject]@{
        ExitCode       = $ExitCode
        StdOut         = $StdOut
        StdErr         = $StdErr
        TimedOut       = $false
        TimeoutSeconds = 120
    }
}

function New-FakeCliPath([string]$Root) {
    $path = Join-Path $Root 'adpi-cli.exe'
    [System.IO.File]::WriteAllText($path, '', [System.Text.Encoding]::ASCII)
    return $path
}

function New-Shim([string]$Root, [string]$Name, [int]$ExitCode, [string]$CallLog, [switch]$Hang) {
    $shim = Join-Path $Root $Name
    $quote = [char]34
    $body = @(
        '@echo off'
        ('>>' + $quote + $CallLog + $quote + ' echo %*')
        'echo {"status":"ok","state":"running","applied":false}'
        '>&2 echo fake-diagnostic'
    )
    if ($Hang) {
        $body += 'powershell -NoProfile -Command "Start-Sleep -Seconds 5"'
    }
    $body += ('exit /b ' + $ExitCode)
    [System.IO.File]::WriteAllText($shim, ($body -join [Environment]::NewLine), [System.Text.Encoding]::ASCII)
    return $shim
}

$fakeHelp = @'
AdaptiveDPI commands (exit codes: 0 ok, 1 runtime, 2 usage):
  --json                     one JSON document per run
  status
  doctor                     reads a DoctorReport from the service
  config validate <dir>      local schema and semantic validation
  config apply <dir>         validate locally, then apply through the installed service
  install                    registers a demand-start service
  start                      start the installed AdaptiveDPI service
  stop                       stop the installed AdaptiveDPI service
  uninstall                  remove only the recorded AdaptiveDPI install
Service management (local; no IPC):
  install start stop uninstall
'@

$fakeInstall  = '{"status":"installed","state":"stopped"}'
$fakeStart    = '{"status":"ok","state":"running"}'
$fakeStatus   = '{"service":"AdaptiveDPI","state":"running","pipeline":"not_attached","windivert":"not_loaded","applied":false}'
# Report produced by the installed service over IPC: the service does not probe
# the driver, so driver=unknown and the verdict is degraded with exit 1.
$fakeDoctorInstalled = '{"service":{"state":"running"},"driver":{"state":"unknown"},"config":{"state":"valid"},"conflicts":{"checked":false,"zapret_service":null,"standalone_winws":null,"windivert_service":null},"fail_open":{"state":"unknown"},"verdict":"degraded"}'
$fakeApply    = '{"scope":"control_plane","old_version":1,"new_version":2,"warnings":[],"applied":false}'
$fakeStop     = '{"status":"ok","state":"stopped"}'
$fakeUninstall = '{"status":"uninstalled"}'
$fakeAlreadyInstalled = '{"status":"error","code":"already_installed","message":"the service is already installed"}'

$script:recordingStub = {
    function Invoke-AdpiCommand {
        param(
            [string]$CliPath, [string]$ConfigPath, [string[]]$Arguments,
            [string]$LogDir, [int]$Sequence, [int]$TimeoutSeconds
        )
        $key = $Arguments -join ' '
        $global:calls.Add($key)
        if (-not $global:replies.ContainsKey($key)) {
            throw "unexpected CLI call: $key"
        }
        return $global:replies[$key]
    }
}

function New-RecordingStub {
    param([hashtable]$Replies)
    $global:replies = $Replies
    $global:calls = New-Object 'System.Collections.Generic.List[string]'
}

function Get-ExpectedSequence([string]$ConfigFullPath) {
    return @(
        '--help',
        '--json install',
        '--json start',
        '--json status',
        '--json doctor',
        ('--json config apply ' + $ConfigFullPath),
        '--json stop',
        '--json uninstall'
    )
}

function Assert-Equal($Expected, $Actual, [string]$Message) {
    if ($Expected -cne $Actual) {
        throw "$Message (expected '$Expected', got '$Actual')"
    }
}

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

function Assert-Case([string]$Name, [scriptblock]$Body) {
    try {
        & $Body
        $script:passed++
        Write-Output "ok   $Name"
    }
    catch {
        $script:failed++
        Write-Output "FAIL $Name : $($_.Exception.Message)"
    }
}

try {
    Assert-Case 'missing -ConfirmLive refuses before any system call' {
        $root = New-TestRoot
        . $smokeScript
        $script:elevatedProbes = 0
        function Test-IsElevated { $script:elevatedProbes++; return $true }
        function Invoke-AdpiCommand {
            param([string]$CliPath, [string]$ConfigPath, [string[]]$Arguments, [string]$LogDir, [int]$Sequence, [int]$TimeoutSeconds)
            throw "CLI MUST NOT RUN: $($Arguments -join ' ')"
        }
        $logDir = Join-Path $root 'forbidden-log'
        $failure = $null
        try {
            Invoke-Smoke -CliPath (New-FakeCliPath $root) -ConfigPath $root -LogDir $logDir -ConfirmLive:$false | Out-Null
        }
        catch { $failure = $_.Exception.Message }
        Assert-True ($null -ne $failure) 'expected a refusal'
        Assert-True ($failure -match 'ConfirmLive') "refusal must name -ConfirmLive: $failure"
        Assert-Equal 0 $script:elevatedProbes 'elevation must not be probed before the confirm gate'
        Assert-True (-not (Test-Path -LiteralPath $logDir)) 'no log directory may be created before the gate'
    }

    Assert-Case 'non-elevated refuses before any system call' {
        $root = New-TestRoot
        . $smokeScript
        $global:calls = New-Object 'System.Collections.Generic.List[string]'
        function Test-IsElevated { return $false }
        function Invoke-AdpiCommand {
            param([string]$CliPath, [string]$ConfigPath, [string[]]$Arguments, [string]$LogDir, [int]$Sequence, [int]$TimeoutSeconds)
            $global:calls.Add($Arguments -join ' ')
            throw "CLI MUST NOT RUN: $($Arguments -join ' ')"
        }
        $logDir = Join-Path $root 'forbidden-log'
        $failure = $null
        try {
            Invoke-Smoke -CliPath (New-FakeCliPath $root) -ConfigPath $root -LogDir $logDir -ConfirmLive | Out-Null
        }
        catch { $failure = $_.Exception.Message }
        Assert-True ($null -ne $failure) 'expected a refusal'
        Assert-True ($failure -match 'administrator') "refusal must name administrator: $failure"
        Assert-Equal 0 $global:calls.Count 'no CLI call may happen without elevation'
        Assert-True (-not (Test-Path -LiteralPath $logDir)) 'no log directory may be created before the gate'
    }

    Assert-Case 'help check accepts control-plane commands and rejects driver or network commands' {
        . $smokeScript
        Assert-ControlPlaneHelp -Text $fakeHelp
        $badHelp = $fakeHelp + [Environment]::NewLine + '  route add 0.0.0.0 mask 0.0.0.0 192.0.2.1'
        $failure = $null
        try { Assert-ControlPlaneHelp -Text $badHelp } catch { $failure = $_.Exception.Message }
        Assert-True ($null -ne $failure) 'a help text with a routing command must be rejected'
        Assert-True ($failure -match 'control-plane') "expected a control-plane error: $failure"

        $missingHelp = 'AdaptiveDPI commands:' + [Environment]::NewLine + '  status' + [Environment]::NewLine + '  doctor'
        $failure = $null
        try { Assert-ControlPlaneHelp -Text $missingHelp } catch { $failure = $_.Exception.Message }
        Assert-True ($null -ne $failure) 'a help text without install/start/stop/uninstall must be rejected'
    }

    Assert-Case 'full control-plane sequence with the installed-service doctor and config apply' {
        $root = New-TestRoot
        . $smokeScript
        $cfgFull = [System.IO.Path]::GetFullPath($root)
        $replies = @{
            '--help' = (New-CliResult 0 $fakeHelp '')
            '--json install' = (New-CliResult 0 $fakeInstall '')
            '--json start' = (New-CliResult 0 $fakeStart '')
            '--json status' = (New-CliResult 0 $fakeStatus '')
            '--json doctor' = (New-CliResult 1 $fakeDoctorInstalled '')
            ('--json config apply ' + $cfgFull) = (New-CliResult 0 $fakeApply '')
            '--json stop' = (New-CliResult 0 $fakeStop '')
            '--json uninstall' = (New-CliResult 0 $fakeUninstall '')
        }
        New-RecordingStub -Replies $replies
        . $script:recordingStub
        function Test-IsElevated { return $true }
        $result = Invoke-Smoke -CliPath (New-FakeCliPath $root) -ConfigPath $root -LogDir (Join-Path $root 'log') -ConfirmLive
        Assert-True $result.Success "smoke should pass: $($result.Failure)"
        Assert-Equal ((Get-ExpectedSequence $cfgFull) -join '|') ($global:calls -join '|') 'commands must run in the documented order'
        $doctor = @($result.Steps | Where-Object { $_.Name -eq 'doctor' })
        Assert-Equal 1 $doctor.Count 'doctor must be recorded exactly once'
        Assert-Equal 'expected' $doctor[0].Outcome 'the IPC report with an unprobed driver must be the expected degraded result'
        $apply = @($result.Steps | Where-Object { $_.Name -eq 'config-apply' })
        Assert-Equal 1 $apply.Count 'config apply must be recorded exactly once'
        Assert-Equal 'pass' $apply[0].Outcome 'config apply exit 0 with applied=false must pass'
        Assert-True (Test-Path -LiteralPath (Join-Path $result.LogDir 'transcript.log')) 'a transcript must be written'
    }

    Assert-Case 'doctor exit 1 with driver=missing fails' {
        $root = New-TestRoot
        . $smokeScript
        $missingDriver = $fakeDoctorInstalled.Replace('"driver":{"state":"unknown"}', '"driver":{"state":"missing"}').Replace('"verdict":"degraded"', '"verdict":"failed"')
        $replies = @{
            '--help' = (New-CliResult 0 $fakeHelp '')
            '--json install' = (New-CliResult 0 $fakeInstall '')
            '--json start' = (New-CliResult 0 $fakeStart '')
            '--json status' = (New-CliResult 0 $fakeStatus '')
            '--json doctor' = (New-CliResult 1 $missingDriver '')
            '--json stop' = (New-CliResult 0 $fakeStop '')
            '--json uninstall' = (New-CliResult 0 $fakeUninstall '')
        }
        New-RecordingStub -Replies $replies
        . $script:recordingStub
        function Test-IsElevated { return $true }
        $result = Invoke-Smoke -CliPath (New-FakeCliPath $root) -ConfigPath $root -LogDir (Join-Path $root 'log') -ConfirmLive
        Assert-True (-not $result.Success) 'a locally probed driver=missing report must not pass the installed-service gate'
        Assert-True ($result.Failure -match 'driver') "expected a driver error: $($result.Failure)"
        Assert-True ($global:calls -contains '--json stop') 'finally must attempt stop for an install made by this run'
        Assert-True ($global:calls -contains '--json uninstall') 'finally must attempt uninstall for an install made by this run'
    }

    Assert-Case 'doctor exit 1 with a service that is not running fails' {
        $root = New-TestRoot
        . $smokeScript
        $stopped = $fakeDoctorInstalled.Replace('{"service":{"state":"running"}', '{"service":{"state":"stopped"}')
        $replies = @{
            '--help' = (New-CliResult 0 $fakeHelp '')
            '--json install' = (New-CliResult 0 $fakeInstall '')
            '--json start' = (New-CliResult 0 $fakeStart '')
            '--json status' = (New-CliResult 0 $fakeStatus '')
            '--json doctor' = (New-CliResult 1 $stopped '')
            '--json stop' = (New-CliResult 0 $fakeStop '')
            '--json uninstall' = (New-CliResult 0 $fakeUninstall '')
        }
        New-RecordingStub -Replies $replies
        . $script:recordingStub
        function Test-IsElevated { return $true }
        $result = Invoke-Smoke -CliPath (New-FakeCliPath $root) -ConfigPath $root -LogDir (Join-Path $root 'log') -ConfirmLive
        Assert-True (-not $result.Success) 'a stopped service must fail the doctor step'
        Assert-True ($result.Failure -match 'service is stopped|expected running') "expected a service error: $($result.Failure)"
    }

    Assert-Case 'doctor exit 1 with malformed JSON fails' {
        $root = New-TestRoot
        . $smokeScript
        $replies = @{
            '--help' = (New-CliResult 0 $fakeHelp '')
            '--json install' = (New-CliResult 0 $fakeInstall '')
            '--json start' = (New-CliResult 0 $fakeStart '')
            '--json status' = (New-CliResult 0 $fakeStatus '')
            '--json doctor' = (New-CliResult 1 'not json at all' '')
            '--json stop' = (New-CliResult 0 $fakeStop '')
            '--json uninstall' = (New-CliResult 0 $fakeUninstall '')
        }
        New-RecordingStub -Replies $replies
        . $script:recordingStub
        function Test-IsElevated { return $true }
        $result = Invoke-Smoke -CliPath (New-FakeCliPath $root) -ConfigPath $root -LogDir (Join-Path $root 'log') -ConfirmLive
        Assert-True (-not $result.Success) 'malformed doctor output must fail the smoke'
        Assert-True ($result.Failure -match 'JSON') "expected a JSON error: $($result.Failure)"
    }

    Assert-Case 'doctor exit 0 with a degraded verdict fails' {
        $root = New-TestRoot
        . $smokeScript
        $replies = @{
            '--help' = (New-CliResult 0 $fakeHelp '')
            '--json install' = (New-CliResult 0 $fakeInstall '')
            '--json start' = (New-CliResult 0 $fakeStart '')
            '--json status' = (New-CliResult 0 $fakeStatus '')
            '--json doctor' = (New-CliResult 0 $fakeDoctorInstalled '')
            '--json stop' = (New-CliResult 0 $fakeStop '')
            '--json uninstall' = (New-CliResult 0 $fakeUninstall '')
        }
        New-RecordingStub -Replies $replies
        . $script:recordingStub
        function Test-IsElevated { return $true }
        $result = Invoke-Smoke -CliPath (New-FakeCliPath $root) -ConfigPath $root -LogDir (Join-Path $root 'log') -ConfirmLive
        Assert-True (-not $result.Success) 'exit 0 with verdict degraded must not be reported as healthy'
        Assert-True ($result.Failure -match 'verdict') "expected a verdict error: $($result.Failure)"
    }

    Assert-Case 'config apply exit 1 with config_apply_unavailable fails' {
        $root = New-TestRoot
        . $smokeScript
        $cfgFull = [System.IO.Path]::GetFullPath($root)
        $replies = @{
            '--help' = (New-CliResult 0 $fakeHelp '')
            '--json install' = (New-CliResult 0 $fakeInstall '')
            '--json start' = (New-CliResult 0 $fakeStart '')
            '--json status' = (New-CliResult 0 $fakeStatus '')
            '--json doctor' = (New-CliResult 1 $fakeDoctorInstalled '')
            ('--json config apply ' + $cfgFull) = (New-CliResult 1 '' '{"status":"error","code":"config_apply_unavailable","message":"reload is not attached"}')
            '--json stop' = (New-CliResult 0 $fakeStop '')
            '--json uninstall' = (New-CliResult 0 $fakeUninstall '')
        }
        New-RecordingStub -Replies $replies
        . $script:recordingStub
        function Test-IsElevated { return $true }
        $result = Invoke-Smoke -CliPath (New-FakeCliPath $root) -ConfigPath $root -LogDir (Join-Path $root 'log') -ConfirmLive
        Assert-True (-not $result.Success) 'config_apply_unavailable is no longer an accepted outcome after Task 6'
        Assert-True ($result.Failure -match 'config apply') "expected a config apply error: $($result.Failure)"
        Assert-True ($global:calls -contains '--json uninstall') 'cleanup must still run'
    }

    Assert-Case 'config apply exit 0 with applied=true fails' {
        $root = New-TestRoot
        . $smokeScript
        $cfgFull = [System.IO.Path]::GetFullPath($root)
        $applied = '{"scope":"control_plane","old_version":1,"new_version":2,"warnings":[],"applied":true}'
        $replies = @{
            '--help' = (New-CliResult 0 $fakeHelp '')
            '--json install' = (New-CliResult 0 $fakeInstall '')
            '--json start' = (New-CliResult 0 $fakeStart '')
            '--json status' = (New-CliResult 0 $fakeStatus '')
            '--json doctor' = (New-CliResult 1 $fakeDoctorInstalled '')
            ('--json config apply ' + $cfgFull) = (New-CliResult 0 $applied '')
            '--json stop' = (New-CliResult 0 $fakeStop '')
            '--json uninstall' = (New-CliResult 0 $fakeUninstall '')
        }
        New-RecordingStub -Replies $replies
        . $script:recordingStub
        function Test-IsElevated { return $true }
        $result = Invoke-Smoke -CliPath (New-FakeCliPath $root) -ConfigPath $root -LogDir (Join-Path $root 'log') -ConfirmLive
        Assert-True (-not $result.Success) 'applied=true must fail this build''s honesty gate'
        Assert-True ($result.Failure -match 'applied') "expected an applied error: $($result.Failure)"
    }

    Assert-Case 'already_installed leaves the pre-existing service untouched' {
        $root = New-TestRoot
        . $smokeScript
        $replies = @{
            '--help' = (New-CliResult 0 $fakeHelp '')
            '--json install' = (New-CliResult 1 '' $fakeAlreadyInstalled)
        }
        New-RecordingStub -Replies $replies
        . $script:recordingStub
        function Test-IsElevated { return $true }
        $result = Invoke-Smoke -CliPath (New-FakeCliPath $root) -ConfigPath $root -LogDir (Join-Path $root 'log') -ConfirmLive
        Assert-True (-not $result.Success) 'already_installed must fail the smoke'
        Assert-True ($result.Failure -match 'install') "expected an install error: $($result.Failure)"
        Assert-Equal '--help|--json install' ($global:calls -join '|') 'no stop or uninstall may touch a pre-existing installation'
        $skipped = @($result.Steps | Where-Object { $_.Name -eq 'cleanup' })
        Assert-Equal 1 $skipped.Count 'the skipped cleanup must be recorded'
        Assert-Equal 'skipped' $skipped[0].Outcome 'cleanup must be reported as skipped'
    }

    Assert-Case 'an unreadable install outcome does not uninstall' {
        $root = New-TestRoot
        . $smokeScript
        $replies = @{
            '--help' = (New-CliResult 0 $fakeHelp '')
            '--json install' = (New-CliResult 0 '{"status":"ok","state":"running"}' '')
        }
        New-RecordingStub -Replies $replies
        . $script:recordingStub
        function Test-IsElevated { return $true }
        $result = Invoke-Smoke -CliPath (New-FakeCliPath $root) -ConfigPath $root -LogDir (Join-Path $root 'log') -ConfirmLive
        Assert-True (-not $result.Success) 'an install that does not report installed must fail'
        Assert-Equal '--help|--json install' ($global:calls -join '|') 'an unknown install outcome must not trigger uninstall'
    }

    Assert-Case 'cleanup attempts stop and uninstall after an early failure' {
        $root = New-TestRoot
        . $smokeScript
        $replies = @{
            '--help' = (New-CliResult 0 $fakeHelp '')
            '--json install' = (New-CliResult 0 $fakeInstall '')
            '--json start' = (New-CliResult 1 '' '{"status":"error","code":"access_denied","message":"denied"}')
            '--json stop' = (New-CliResult 0 $fakeStop '')
            '--json uninstall' = (New-CliResult 0 $fakeUninstall '')
        }
        New-RecordingStub -Replies $replies
        . $script:recordingStub
        function Test-IsElevated { return $true }
        $result = Invoke-Smoke -CliPath (New-FakeCliPath $root) -ConfigPath $root -LogDir (Join-Path $root 'log') -ConfirmLive
        Assert-True (-not $result.Success) 'a failed start must fail the smoke'
        Assert-Equal '--help|--json install|--json start|--json stop|--json uninstall' ($global:calls -join '|') 'stop and uninstall must be last even after a failure'
    }

    Assert-Case 'status must assert the service name and the running state' {
        $root = New-TestRoot
        . $smokeScript
        $wrongName = $fakeStatus.Replace('"service":"AdaptiveDPI"', '"service":"AdaptiveDPI-other"')
        $replies = @{
            '--help' = (New-CliResult 0 $fakeHelp '')
            '--json install' = (New-CliResult 0 $fakeInstall '')
            '--json start' = (New-CliResult 0 $fakeStart '')
            '--json status' = (New-CliResult 0 $wrongName '')
            '--json stop' = (New-CliResult 0 $fakeStop '')
            '--json uninstall' = (New-CliResult 0 $fakeUninstall '')
        }
        New-RecordingStub -Replies $replies
        . $script:recordingStub
        function Test-IsElevated { return $true }
        $result = Invoke-Smoke -CliPath (New-FakeCliPath $root) -ConfigPath $root -LogDir (Join-Path $root 'log') -ConfirmLive
        Assert-True (-not $result.Success) 'a foreign service name must fail the status step'
        Assert-True ($result.Failure -match 'status') "expected a status error: $($result.Failure)"

        $stoppedStatus = $fakeStatus.Replace('"state":"running"', '"state":"stopped"')
        $replies['--json status'] = (New-CliResult 0 $stoppedStatus '')
        New-RecordingStub -Replies $replies
        . $script:recordingStub
        $result = Invoke-Smoke -CliPath (New-FakeCliPath $root) -ConfigPath $root -LogDir (Join-Path $root 'log2') -ConfirmLive
        Assert-True (-not $result.Success) 'a stopped service must fail the status step'
        Assert-True ($result.Failure -match 'running') "expected a running-state error: $($result.Failure)"
    }

    Assert-Case 'script source contains no driver, routing, DNS, firewall or network operations' {
        $lines = @(Get-Content -LiteralPath $smokeScript)
        $scanLines = New-Object 'System.Collections.Generic.List[string]'
        $skip = $false
        foreach ($line in $lines) {
            if ($line -like 'function Assert-ControlPlaneHelp*') { $skip = $true }
            if ($skip) {
                if ($line -ceq '}') { $skip = $false }
                continue
            }
            $scanLines.Add($line)
        }
        $text = $scanLines -join [Environment]::NewLine
        $forbidden = @(
            'sc\.exe', 'netsh\b', 'dnscmd\b', 'route\s+(add|delete|change)\b',
            'firewall\b', 'Invoke-WebRequest', 'Test-NetConnection',
            'curl\b', 'ping\b', 'WinDivert64\.sys', 'reg\.exe',
            'Start-Service', 'Stop-Service', 'New-Service', 'Remove-Service', 'Set-Service'
        )
        foreach ($pattern in $forbidden) {
            Assert-True ($text -notmatch $pattern) "forbidden operation in smoke script: $pattern"
        }
        $starts = @([regex]::Matches($text, 'Start-Process\s+-FilePath\s+\$cliFull'))
        Assert-Equal 1 $starts.Count 'the only process started must be the supplied CLI'
    }

    Assert-Case 'real invocation passes arguments and captures both streams' {
        $root = New-TestRoot
        . $smokeScript
        $callLog = Join-Path $root 'cli-calls.log'
        $shim = New-Shim -Root $root -Name 'fake-cli.cmd' -ExitCode 3 -CallLog $callLog
        $logDir = Join-Path $root 'logdir'
        New-Item -ItemType Directory -Path $logDir | Out-Null

        $result = Invoke-AdpiCommand -CliPath $shim -ConfigPath $root -Arguments @('--json', 'status') -LogDir $logDir -Sequence 1
        Assert-Equal 3 $result.ExitCode 'the shim exit code must be preserved'
        Assert-True (-not $result.TimedOut) 'a fast command must not be marked as timed out'
        Assert-True ($result.StdOut -match '"status":"ok"') "stdout must be captured: $($result.StdOut)"
        Assert-True ($result.StdErr -match 'fake-diagnostic') "stderr must be captured: $($result.StdErr)"
        Assert-True ((Get-Content -LiteralPath $callLog -Raw) -match '--json status') 'arguments must reach the CLI verbatim'
        Assert-Equal 2 @(Get-ChildItem -LiteralPath $logDir -File).Count 'one stdout and one stderr file must be written'
        Assert-True (Test-Path -LiteralPath (Join-Path $logDir '01-status.stdout.txt')) 'the log name must come from the command label'
    }

    Assert-Case 'config path with spaces, colon and backslashes keeps the CLI startable' {
        $root = New-TestRoot
        . $smokeScript
        $cfgDir = Join-Path $root 'config dir'
        New-Item -ItemType Directory -Path $cfgDir | Out-Null
        $cfgFull = [System.IO.Path]::GetFullPath($cfgDir)
        Assert-True ($cfgFull -match ':') 'the fixture path must carry a drive colon'
        Assert-True ($cfgFull -match '\\') 'the fixture path must carry backslashes'
        Assert-True ($cfgFull -match ' ') 'the fixture path must carry a space'

        $callLog = Join-Path $root 'cli-calls.log'
        $shim = New-Shim -Root $root -Name 'fake-cli.cmd' -ExitCode 0 -CallLog $callLog
        $logDir = Join-Path $root 'logdir'
        New-Item -ItemType Directory -Path $logDir | Out-Null

        $result = Invoke-AdpiCommand -CliPath $shim -ConfigPath $cfgFull -Arguments @('--json', 'config', 'apply', $cfgFull) -LogDir $logDir -Sequence 1
        Assert-Equal 0 $result.ExitCode "the CLI must start and exit cleanly, stderr: $($result.StdErr)"
        Assert-True ($result.StdOut -match '"applied":false') "stdout must be captured: $($result.StdOut)"
        Assert-True ($result.StdErr -match 'fake-diagnostic') "stderr must be captured: $($result.StdErr)"
        $files = @(Get-ChildItem -LiteralPath $logDir -File | Select-Object -ExpandProperty Name)
        Assert-Equal 2 $files.Count 'exactly one stdout and one stderr file must be written'
        Assert-True ($files -contains '01-config-apply.stdout.txt') "stdout log name must be derived from the label: $($files -join ', ')"
        Assert-True ($files -contains '01-config-apply.stderr.txt') "stderr log name must be derived from the label: $($files -join ', ')"
        Assert-True ((Get-Content -LiteralPath $callLog -Raw).Contains($cfgFull)) 'the config path must reach the CLI as one argument'
    }

    Assert-Case 'a hung command is stopped by the bounded timeout' {
        $root = New-TestRoot
        . $smokeScript
        $callLog = Join-Path $root 'cli-calls.log'
        $shim = New-Shim -Root $root -Name 'hang-cli.cmd' -ExitCode 0 -CallLog $callLog -Hang
        $logDir = Join-Path $root 'logdir'
        New-Item -ItemType Directory -Path $logDir | Out-Null

        $previous = $script:SmokeCommandTimeoutSeconds
        $script:SmokeCommandTimeoutSeconds = 1
        try {
            $watch = [System.Diagnostics.Stopwatch]::StartNew()
            $result = Invoke-AdpiCommand -CliPath $shim -ConfigPath $root -Arguments @('--json', 'status') -LogDir $logDir -Sequence 1
            $watch.Stop()
        }
        finally {
            $script:SmokeCommandTimeoutSeconds = $previous
        }

        Assert-True $result.TimedOut 'a hung command must be reported as timed out'
        Assert-Equal 1 $result.TimeoutSeconds 'the configured budget must be used'
        Assert-True ($result.ExitCode -ne 0) 'a timed out command must not report success'
        Assert-True ($result.StdErr -match 'timed out') "the timeout must be visible: $($result.StdErr)"
        Assert-True ($watch.Elapsed.TotalSeconds -lt 30) "the wait must stay bounded, took $($watch.Elapsed.TotalSeconds)s"
    }

    Assert-Case 'a transcript failure cannot replace the original failure' {
        $root = New-TestRoot
        . $smokeScript
        function Write-SmokeTranscript { throw 'transcript disk is full' }
        $replies = @{
            '--help' = (New-CliResult 0 $fakeHelp '')
            '--json install' = (New-CliResult 0 $fakeInstall '')
            '--json start' = (New-CliResult 1 '' '{"status":"error","code":"access_denied","message":"denied"}')
            '--json stop' = (New-CliResult 0 $fakeStop '')
            '--json uninstall' = (New-CliResult 0 $fakeUninstall '')
        }
        New-RecordingStub -Replies $replies
        . $script:recordingStub
        function Test-IsElevated { return $true }
        $result = Invoke-Smoke -CliPath (New-FakeCliPath $root) -ConfigPath $root -LogDir (Join-Path $root 'log') -ConfirmLive
        Assert-True (-not $result.Success) 'the run must stay failed'
        Assert-True ($result.Failure -match 'start') "the original failure must survive: $($result.Failure)"
        Assert-True ($result.Failure -notmatch 'transcript') 'the transcript error must not replace the first failure'
        $transcript = @($result.Steps | Where-Object { $_.Name -eq 'transcript' })
        Assert-Equal 1 $transcript.Count 'the transcript failure must still be recorded'
        Assert-Equal 'fail' $transcript[0].Outcome 'the transcript step must be marked failed'
    }

    Assert-Case '-Help prints usage without a gate or a CLI call' {
        $root = New-TestRoot
        . $smokeScript
        $global:calls = New-Object 'System.Collections.Generic.List[string]'
        function Invoke-AdpiCommand {
            param([string]$CliPath, [string]$ConfigPath, [string[]]$Arguments, [string]$LogDir, [int]$Sequence, [int]$TimeoutSeconds)
            $global:calls.Add($Arguments -join ' ')
        }
        $logDir = Join-Path $root 'forbidden-log'
        $helped = Invoke-Smoke -Help -LogDir $logDir
        $output = $helped.Usage | Out-String
        Assert-True $helped.Help 'help result must be flagged'
        Assert-True ($output -match 'ConfirmLive') "usage must mention -ConfirmLive: $output"
        Assert-True ($output -match 'install') "usage must list control-plane commands: $output"
        Assert-Equal 0 $global:calls.Count 'help must not call the CLI'
        Assert-True (-not (Test-Path -LiteralPath $logDir)) 'help must not create a log directory'
    }

    Write-Output "control-plane smoke safety tests: $($script:passed) passed, $($script:failed) failed"
    if ($script:failed -gt 0) { exit 1 }
}
finally {
    foreach ($root in $script:tempRoots) {
        if (Test-Path -LiteralPath $root) {
            Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
