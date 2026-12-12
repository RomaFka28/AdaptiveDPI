# Local gate: fmt, clippy, workspace tests, optional review diff.
#
# The AdaptiveDPI service must be stopped while the workspace tests run: the
# CLI contract tests expect an unreachable service. When the elevated agent is
# alive this script stops and restarts it around the gate; pass -NoService to
# skip that and run against the current state.
#
#   powershell -File scripts\gate.ps1
#   powershell -File scripts\gate.ps1 -NoService
#   powershell -File scripts\gate.ps1 -Range d6250c8..HEAD
param(
    [switch]$NoService,
    [string]$Range = ''
)
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$agentDir = Join-Path $root 'live\agent'
$request = Join-Path $agentDir 'request.json'
$result = Join-Path $agentDir 'result.json'

function Invoke-Agent([string]$Action, [int]$TimeoutSeconds = 120) {
    # A freshly started agent has no result file yet; the request itself is
    # enough, and any answer newer than the previous one counts.
    $before = if (Test-Path $result) { (Get-Item $result).LastWriteTimeUtc.Ticks } else { 0 }
    $payload = @{ action = $Action } | ConvertTo-Json -Compress
    Set-Content -Path $request -Value $payload -Encoding utf8
    $attempts = [math]::Max(1, [math]::Ceiling($TimeoutSeconds / 2))
    for ($i = 0; $i -lt $attempts; $i++) {
        Start-Sleep -Seconds 2
        if ((Test-Path $result) -and (Get-Item $result).LastWriteTimeUtc.Ticks -gt $before) {
            $text = Get-Content $result -Raw
            try { $parsed = $text | ConvertFrom-Json } catch { continue }
            # The agent is a shared channel: ignore an answer to a request
            # another console sent while this gate was waiting.
            if ($parsed.action -ne $Action) { continue }
            return $parsed
        }
    }
    throw "agent did not answer '$Action' in $TimeoutSeconds s"
}

function Test-Agent {
    # The directory survives a dead agent, so liveness needs a round trip. Any
    # matching answer proves the loop is running; `status` itself fails when
    # the service is down, which says nothing about the agent.
    if (-not (Test-Path $agentDir)) { return $false }
    try {
        # The agent answers synchronously, so a console busy with another
        # action needs more than a moment; a truly dead agent still fails the
        # real stop within its own budget.
        $reply = Invoke-Agent 'status' 30
        return ($null -ne $reply)
    }
    catch {
        return $false
    }
}

$service = Get-Service AdaptiveDPI -ErrorAction SilentlyContinue
$serviceWasRunning = $service -and $service.Status -eq 'Running'
$agentAvailable = Test-Agent
$stopAttempted = $false

$failed = @()
try {
    if ($serviceWasRunning -and -not $NoService) {
        if (-not $agentAvailable) {
            throw 'service is running and the elevated agent is not available; stop it or pass -NoService'
        }
        Write-Host 'gate: stopping the service'
        # The flag is set before the call: if the agent stops the service but
        # the answer is lost, the finally block must still try to restart it.
        $stopAttempted = $true
        $reply = Invoke-Agent 'stop'
        if ($reply.exit -ne 0) { throw "service stop failed: $($reply.output)" }
    }

    Write-Host 'gate: cargo fmt --check'
    cargo fmt --all -- --check
    if ($LASTEXITCODE -ne 0) { $failed += 'fmt' }

    Write-Host 'gate: cargo clippy -D warnings'
    cargo clippy --workspace --all-targets --offline -- -D warnings
    if ($LASTEXITCODE -ne 0) { $failed += 'clippy' }

    Write-Host 'gate: cargo test --workspace'
    cargo test --workspace --offline
    if ($LASTEXITCODE -ne 0) { $failed += 'test' }

    if ($Range) {
        $diff = Join-Path $env:TEMP ('adpi-review-' + ($Range -replace '[^0-9A-Za-z]', '-') + '.diff')
        python (Join-Path $env:USERPROFILE '.local\share\opencode\scripts\git_diff.py') $root $Range $diff
        if ($LASTEXITCODE -ne 0) { $failed += 'diff' } else { Write-Host "gate: review diff $diff" }
    }
}
finally {
    if ($stopAttempted -and $agentAvailable) {
        Write-Host 'gate: starting the service'
        try {
            $reply = Invoke-Agent 'start'
            if ($reply.exit -ne 0) { throw "service start failed: $($reply.output)" }
            $state = Get-Service AdaptiveDPI -ErrorAction SilentlyContinue
            if (-not $state -or $state.Status -ne 'Running') {
                throw 'service is not running after start'
            }
        }
        catch {
            Write-Warning "service start failed: $_"
            $failed += 'service-restart'
        }
    }
}

if ($failed.Count -gt 0) {
    Write-Host ('gate: FAILED ' + ($failed -join ', '))
    exit 1
}
Write-Host 'gate: OK'
exit 0