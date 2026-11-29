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
  * the only real process is a throw-away .cmd shim in an isolated temp
    directory, used once to verify argument passing and stream capture;
  * no service, SCM mutation, registry write, driver, route, DNS, firewall or
    network operation is performed.

The script is expected to refuse without -ConfirmLive and without elevation,
to keep CLI help honest, to tolerate only the documented doctor/config-apply
degraded outcomes, and to always attempt stop + uninstall in finally.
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
    return [pscustomobject]@{ ExitCode = $ExitCode; StdOut = $StdOut; StdErr = $StdErr }
}

function New-FakeCliPath([string]$Root) {
    $path = Join-Path $Root 'adpi-cli.exe'
    [System.IO.File]::WriteAllText($path, '', [System.Text.Encoding]::ASCII)
    return $path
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
$fakeDoctorOk = '{"service":{"state":"running"},"driver":{"state":"missing"},"config":{"state":"valid"},"conflicts":{"checked":true},"fail_open":{"state":"adapter_not_running"},"verdict":"failed"}'
$fakeApply    = '{"status":"error","code":"config_apply_unavailable","message":"configuration reload is not attached"}'
$fakeStop     = '{"status":"ok","state":"stopped"}'
$fakeUninstall = '{"status":"uninstalled"}'

$script:recordingStub = {
    function Invoke-AdpiCommand {
        param(
            [string]$CliPath, [string]$ConfigPath, [string[]]$Arguments,
            [string]$LogDir, [int]$Sequence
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
            param([string]$CliPath, [string]$ConfigPath, [string[]]$Arguments, [string]$LogDir, [int]$Sequence)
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
            param([string]$CliPath, [string]$ConfigPath, [string[]]$Arguments, [string]$LogDir, [int]$Sequence)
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

    Assert-Case 'full control-plane sequence with documented degraded doctor and config apply' {
        $root = New-TestRoot
        . $smokeScript
        $cfgFull = [System.IO.Path]::GetFullPath($root)
        $replies = @{
            '--help' = (New-CliResult 0 $fakeHelp '')
            '--json install' = (New-CliResult 0 $fakeInstall '')
            '--json start' = (New-CliResult 0 $fakeStart '')
            '--json status' = (New-CliResult 0 $fakeStatus '')
            '--json doctor' = (New-CliResult 1 $fakeDoctorOk '')
            ('--json config apply ' + $cfgFull) = (New-CliResult 1 '' $fakeApply)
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
        Assert-Equal 'expected' $doctor[0].Outcome 'missing driver must be an expected degraded result'
        $apply = @($result.Steps | Where-Object { $_.Name -eq 'config-apply' })
        Assert-Equal 1 $apply.Count 'config apply must be recorded exactly once'
        Assert-Equal 'expected' $apply[0].Outcome 'config_apply_unavailable must be an expected degraded result'
        Assert-True (Test-Path -LiteralPath (Join-Path $result.LogDir 'transcript.log')) 'a transcript must be written'
    }

    Assert-Case 'doctor exit 1 with a driver other than missing fails' {
        $root = New-TestRoot
        . $smokeScript
        $badDoctor = $fakeDoctorOk.Replace('"missing"', '"present_unverified"').Replace('"failed"', '"degraded"')
        $replies = @{
            '--help' = (New-CliResult 0 $fakeHelp '')
            '--json install' = (New-CliResult 0 $fakeInstall '')
            '--json start' = (New-CliResult 0 $fakeStart '')
            '--json status' = (New-CliResult 0 $fakeStatus '')
            '--json doctor' = (New-CliResult 1 $badDoctor '')
            '--json stop' = (New-CliResult 0 $fakeStop '')
            '--json uninstall' = (New-CliResult 0 $fakeUninstall '')
        }
        New-RecordingStub -Replies $replies
        . $script:recordingStub
        function Test-IsElevated { return $true }
        $result = Invoke-Smoke -CliPath (New-FakeCliPath $root) -ConfigPath $root -LogDir (Join-Path $root 'log') -ConfirmLive
        Assert-True (-not $result.Success) 'a non-missing driver must fail the smoke'
        Assert-True ($result.Failure -match 'driver') "expected a driver error: $($result.Failure)"
        Assert-True ($global:calls -contains '--json stop') 'finally must attempt stop'
        Assert-True ($global:calls -contains '--json uninstall') 'finally must attempt uninstall'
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
        Assert-True ($global:calls -contains '--json stop') 'finally must attempt stop'
        Assert-True ($global:calls -contains '--json uninstall') 'finally must attempt uninstall'
    }

    Assert-Case 'doctor exit 0 with a non-healthy verdict fails' {
        $root = New-TestRoot
        . $smokeScript
        $replies = @{
            '--help' = (New-CliResult 0 $fakeHelp '')
            '--json install' = (New-CliResult 0 $fakeInstall '')
            '--json start' = (New-CliResult 0 $fakeStart '')
            '--json status' = (New-CliResult 0 $fakeStatus '')
            '--json doctor' = (New-CliResult 0 $fakeDoctorOk '')
            '--json stop' = (New-CliResult 0 $fakeStop '')
            '--json uninstall' = (New-CliResult 0 $fakeUninstall '')
        }
        New-RecordingStub -Replies $replies
        . $script:recordingStub
        function Test-IsElevated { return $true }
        $result = Invoke-Smoke -CliPath (New-FakeCliPath $root) -ConfigPath $root -LogDir (Join-Path $root 'log') -ConfirmLive
        Assert-True (-not $result.Success) 'exit 0 with verdict failed must not be reported as healthy'
        Assert-True ($result.Failure -match 'verdict') "expected a verdict error: $($result.Failure)"
    }

    Assert-Case 'unexpected config apply error fails and cleanup still runs' {
        $root = New-TestRoot
        . $smokeScript
        $cfgFull = [System.IO.Path]::GetFullPath($root)
        $healthyDoctor = $fakeDoctorOk.Replace('"verdict":"failed"', '"verdict":"healthy"').Replace('"missing"', '"ready"')
        $replies = @{
            '--help' = (New-CliResult 0 $fakeHelp '')
            '--json install' = (New-CliResult 0 $fakeInstall '')
            '--json start' = (New-CliResult 0 $fakeStart '')
            '--json status' = (New-CliResult 0 $fakeStatus '')
            '--json doctor' = (New-CliResult 0 $healthyDoctor '')
            ('--json config apply ' + $cfgFull) = (New-CliResult 1 '' '{"status":"error","code":"access_denied","message":"denied"}')
            '--json stop' = (New-CliResult 0 $fakeStop '')
            '--json uninstall' = (New-CliResult 0 $fakeUninstall '')
        }
        New-RecordingStub -Replies $replies
        . $script:recordingStub
        function Test-IsElevated { return $true }
        $result = Invoke-Smoke -CliPath (New-FakeCliPath $root) -ConfigPath $root -LogDir (Join-Path $root 'log') -ConfirmLive
        Assert-True (-not $result.Success) 'access_denied must fail the smoke'
        Assert-True ($result.Failure -match 'config apply') "expected a config apply error: $($result.Failure)"
        Assert-True ($global:calls -contains '--json stop') 'finally must attempt stop'
        Assert-True ($global:calls -contains '--json uninstall') 'finally must attempt uninstall'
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
        $shim = Join-Path $root 'fake-cli.cmd'
        $callLog = Join-Path $root 'cli-calls.log'
        $quote = [char]34
        $body = @(
            '@echo off'
            ('>>' + $quote + $callLog + $quote + ' echo %*')
            'echo {"status":"ok","state":"running"}'
            '>&2 echo fake-diagnostic'
            'exit /b 3'
        ) -join [Environment]::NewLine
        [System.IO.File]::WriteAllText($shim, $body, [System.Text.Encoding]::ASCII)
        $logDir = Join-Path $root 'logdir'
        New-Item -ItemType Directory -Path $logDir | Out-Null

        $result = Invoke-AdpiCommand -CliPath $shim -ConfigPath $root -Arguments @('--json', 'status') -LogDir $logDir -Sequence 1
        Assert-Equal 3 $result.ExitCode 'the shim exit code must be preserved'
        Assert-True ($result.StdOut -match '"status":"ok"') "stdout must be captured: $($result.StdOut)"
        Assert-True ($result.StdErr -match 'fake-diagnostic') "stderr must be captured: $($result.StdErr)"
        Assert-True ((Get-Content -LiteralPath $callLog -Raw) -match '--json status') 'arguments must reach the CLI verbatim'
        Assert-Equal 2 @(Get-ChildItem -LiteralPath $logDir -File).Count 'one stdout and one stderr file must be written'
    }

    Assert-Case '-Help prints usage without a gate or a CLI call' {
        $root = New-TestRoot
        . $smokeScript
        $global:calls = New-Object 'System.Collections.Generic.List[string]'
        function Invoke-AdpiCommand {
            param([string]$CliPath, [string]$ConfigPath, [string[]]$Arguments, [string]$LogDir, [int]$Sequence)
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
