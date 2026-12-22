[CmdletBinding()]
param(
    [Parameter(Mandatory)][guid]$VmId,
    [Parameter(Mandatory)][pscredential]$Credential,
    [Parameter(Mandatory)][ValidateSet('Clean', 'Upgrade')][string]$Scenario,
    [Parameter(Mandatory)][string]$CandidateSetup,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$CandidateSha256,
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$CandidateVersion,
    [string]$PreviousSetup,
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$PreviousSha256,
    [ValidatePattern('^\d+\.\d+\.\d+$')][string]$PreviousVersion,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{40}$')][string]$SourceCommit,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidateRange(60, 900)][int]$TimeoutSeconds = 180,
    [switch]$AllowVmRollback
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Lifecycle.Checks.ps1')
$guest = Join-Path $PSScriptRoot 'Lifecycle.Guest.ps1'
$runId = [guid]::NewGuid()
$started = [datetime]::UtcNow
if (Test-Path -LiteralPath $OutputDirectory) { throw 'ADPI_OUTPUT_ALREADY_EXISTS' }
$outputPath = (New-Item -ItemType Directory -Path $OutputDirectory).FullName
$snapshotPath = (New-Item -ItemType Directory -Path (Join-Path $outputPath 'snapshots')).FullName
$report = [ordered]@{
    schemaVersion = 1; runId = $runId.ToString(); scenario = $Scenario
    sourceCommit = $SourceCommit.ToLowerInvariant(); status = 'BLOCKED'; rollback = 'NOT_REQUIRED'
    startedUtc = $started.ToString('o'); finishedUtc = $null; durationSeconds = $null
    environment = @{ provider = 'Hyper-V PowerShell Direct'; windowsVersion = $null; windowsBuild = $null; architecture = $null }
    candidate = @{ version = $CandidateVersion; sha256 = $CandidateSha256.ToLowerInvariant() }; previous = $null
    phases = @(); negatives = @(); errors = @()
}
if ($Scenario -eq 'Upgrade' -and $PreviousVersion -and $PreviousSha256) {
    $report.previous = @{ version = $PreviousVersion; sha256 = $PreviousSha256.ToLowerInvariant() }
}
$session = $null
$mutex = $null
$ownsLock = $false
$checkpointRequested = $false
$checkpointName = "AdaptiveDPI-Lifecycle-$runId"
$context = @{ baseline = $null; installed = $null; config = $null; guestPath = $null }

function Get-ErrorCode($Failure) {
    if ($Failure.Exception.Message -match '^ADPI_[A-Z0-9_]+$') { return $Failure.Exception.Message }
    'ADPI_OPERATION_FAILED'
}

function Receive-LifecycleJob($Job, [int]$Timeout = $TimeoutSeconds) {
    try {
        if (!(Wait-Job -Job $Job -Timeout $Timeout) -or $Job.State -ne 'Completed') {
            # Receive first to surface a guest error code.
            Receive-Job -Job $Job -ErrorAction Stop | Out-Null
            throw 'ADPI_JOB_FAILED_OR_TIMED_OUT'
        }
        Receive-Job -Job $Job -ErrorAction Stop
    } finally { Remove-Job -Job $Job -Force }
}

function Connect-LifecycleGuest([datetime]$Deadline) {
    do {
        try { return (New-PSSession -VMId $VmId -Credential $Credential -ErrorAction Stop) }
        catch {
            if ([datetime]::UtcNow -ge $Deadline) { throw 'ADPI_GUEST_CONNECT_TIMEOUT' }
            Start-Sleep -Seconds 2
        }
    } while ([datetime]::UtcNow -lt $Deadline)
    throw 'ADPI_GUEST_CONNECT_TIMEOUT'
}

function Invoke-Guest([string]$Action, [string]$Slot = '', $Artifact = $null) {
    Receive-LifecycleJob (Invoke-Command -Session $session -FilePath $guest -AsJob -ArgumentList @(
        $VmId, $runId, $Action, $Slot, $Artifact.version, $Artifact.sha256, $TimeoutSeconds
    )) ($TimeoutSeconds + 15)
}

function Test-Artifact([string]$Path, $Artifact) {
    if (!(Test-Path -LiteralPath $Path -PathType Leaf)) { throw 'ADPI_SETUP_MISSING' }
    if ((Get-FileHash -LiteralPath $Path).Hash -ne $Artifact.sha256) { throw 'ADPI_SETUP_HASH_MISMATCH' }
}

function Add-GuestSetup([string]$Slot, [string]$Path) {
    $destination = Join-Path $context.guestPath $Slot
    Invoke-Command -Session $session -ScriptBlock { param($Path) New-Item -Type Directory -Path $Path -ErrorAction Stop } -ArgumentList $destination | Out-Null
    Copy-Item -LiteralPath (Resolve-Path -LiteralPath $Path).ProviderPath -Destination (Join-Path $destination 'AdaptiveDPI-Setup.exe') -ToSession $session
}

function Save-Snapshot([string]$Stage) {
    $raw = Invoke-Guest Snapshot
    $snapshot = $raw | Select-Object owned, shared, pending
    $snapshot | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $snapshotPath "$Stage.json") -Encoding UTF8
    $snapshot
}

function Assert-Restored($Snapshot, [string]$Stage) {
    $changes = @(Compare-LifecycleSnapshot $context.baseline $Snapshot $Stage $context.installed)
    ConvertTo-Json -InputObject $changes -Depth 6 | Set-Content -LiteralPath (Join-Path $snapshotPath "$Stage.diff.json") -Encoding UTF8
    if (@($changes | Where-Object { $_.classification -in @('UNEXPECTED', 'UNKNOWN') }).Count) {
        throw 'ADPI_RESIDUE_OR_UNKNOWN'
    }
}

function Assert-GuestConfig {
    Assert-LifecycleConfig $context.config (Invoke-Guest CheckConfig)
}

function Get-GuestReadiness($Artifact, [string]$Mode = '') {
    $status = Invoke-Guest Ready $Mode $Artifact
    Assert-LifecycleReady $status $Artifact.version
    $status | Select-Object version, bootUtc, state, pipeline, windivert, fatal, applied, metrics, processId, startMode, delayedAutoStart
}

function Restart-LifecycleGuest {
    $before = Invoke-Guest Boot
    Invoke-Guest Reboot | Out-Null
    Remove-PSSession -Session $session
    $script:session = $null
    $deadline = [datetime]::UtcNow.AddSeconds($TimeoutSeconds)
    do {
        Start-Sleep -Seconds 3
        $script:session = Connect-LifecycleGuest $deadline
        try {
            $after = Invoke-Guest Boot
            Assert-LifecycleBoot $before $after
            return @{ bootBeforeUtc = $before; bootAfterUtc = $after }
        } catch {
            if ((Get-ErrorCode $_) -notin @('ADPI_BOOT_UNCHANGED', 'ADPI_OPERATION_FAILED', 'ADPI_JOB_FAILED_OR_TIMED_OUT')) { throw }
            Remove-PSSession -Session $session
            $script:session = $null
        }
    } while ([datetime]::UtcNow -lt $deadline)
    throw 'ADPI_BOOT_UNCONFIRMED'
}

function Invoke-Phase([string]$Name, [scriptblock]$Operation) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $phase = [ordered]@{ name = $Name; status = 'FAIL'; durationSeconds = 0; evidence = $null }
    try {
        $phase.evidence = & $Operation
        $phase.status = 'PASS'
    } finally {
        $phase.durationSeconds = [Math]::Round($timer.Elapsed.TotalSeconds, 3)
        $report.phases += $phase
    }
}

function Add-NegativePass([string]$Id) { $report.negatives += @{ id = $Id; status = 'PASS' } }

try {
    if ($PSVersionTable.PSVersion.Major -ne 5 -or ![Environment]::Is64BitProcess) { throw 'ADPI_REQUIRE_WINDOWS_POWERSHELL_51' }
    if (!$AllowVmRollback) { throw 'ADPI_ROLLBACK_NOT_AUTHORIZED' }
    $head = & git -C (Join-Path $PSScriptRoot '../..') rev-parse HEAD
    if ($LASTEXITCODE -ne 0 -or $head -ne $SourceCommit) { throw 'ADPI_SOURCE_COMMIT_MISMATCH' }
    Test-Artifact $CandidateSetup $report.candidate
    if ($Scenario -eq 'Upgrade') {
        if (!$PreviousSetup -or !$report.previous -or [version]$PreviousVersion -ge [version]$CandidateVersion -or
            $PreviousSha256 -eq $CandidateSha256) { throw 'ADPI_PREVIOUS_SETUP_REQUIRED' }
        Test-Artifact $PreviousSetup $report.previous
    }
    Import-Module Hyper-V -ErrorAction Stop
    $mutex = [Threading.Mutex]::new($false, "Global\AdaptiveDPI-Lifecycle-$VmId")
    $ownsLock = $mutex.WaitOne(0)
    if (!$ownsLock) { throw 'ADPI_VM_BUSY' }
    $vm = Get-VM -Id $VmId
    if ($vm.State -ne 'Off' -or $vm.Notes -cne 'AdaptiveDPI disposable lifecycle VM' -or
        @(Get-VMNetworkAdapter -VM $vm | Where-Object { $_.SwitchName }).Count) { throw 'ADPI_VM_PRECONDITION' }
    $checkpointRequested = $true
    Receive-LifecycleJob (Checkpoint-VM -VM $vm -SnapshotName $checkpointName -AsJob) | Out-Null
    $checkpoint = Get-VMSnapshot -VM $vm -Name $checkpointName
    if (!$checkpoint) { throw 'ADPI_CHECKPOINT_MISSING' }
    Receive-LifecycleJob (Start-VM -VM $vm -AsJob) | Out-Null
    $session = Connect-LifecycleGuest ([datetime]::UtcNow.AddSeconds($TimeoutSeconds))
    $init = Invoke-Guest Init
    $context.guestPath = $init.path
    foreach ($field in @('windowsVersion', 'windowsBuild', 'architecture')) { $report.environment[$field] = $init.$field }

    Invoke-Phase Baseline {
        $context.baseline = Save-Snapshot Baseline
        if ($context.baseline.owned.Count -or $context.baseline.pending.Count) { throw 'ADPI_BASELINE_NOT_CLEAN' }
    }
    $initialSlot = 'Candidate'
    $initialArtifact = $report.candidate
    if ($Scenario -eq 'Upgrade') {
        Add-GuestSetup Previous $PreviousSetup
        $initialSlot = 'Previous'
        $initialArtifact = $report.previous
    }
    Add-GuestSetup Candidate $CandidateSetup
    $report.status = 'FAIL'
    Invoke-Phase Installed {
        Invoke-Guest Install $initialSlot $initialArtifact | Out-Null
        $status = Get-GuestReadiness $initialArtifact
        $context.installed = Save-Snapshot Installed
        $status
    }
    Invoke-Phase Customized {
        $context.config = Invoke-Guest Customize
        Get-GuestReadiness $initialArtifact
    }
    if ($Scenario -eq 'Upgrade') {
        Invoke-Phase Upgraded {
            $old = Get-GuestReadiness $report.previous
            Invoke-Guest Install Candidate $report.candidate | Out-Null
            $status = Get-GuestReadiness $report.candidate
            if ($old.processId -eq $status.processId) { throw 'ADPI_OLD_PROCESS_RETAINED' }
            if ($old.startMode -ne $status.startMode -or $old.delayedAutoStart -ne $status.delayedAutoStart) {
                throw 'ADPI_STARTUP_MODE_CHANGED'
            }
            Assert-GuestConfig
            $context.installed = Save-Snapshot Upgraded
            $status
        }
        Add-NegativePass 'NEG-03'
    }
    Add-NegativePass 'NEG-13'
    Add-NegativePass 'NEG-15'
    Invoke-Phase Rebooted {
        $boot = Restart-LifecycleGuest
        $boot.readiness = Get-GuestReadiness $report.candidate AfterReboot
        Assert-GuestConfig
        $context.installed = Save-Snapshot Rebooted
        $boot
    }
    if ($Scenario -eq 'Clean') {
        Invoke-Phase SameVersion {
            Invoke-Guest Install Candidate $report.candidate | Out-Null
            $status = Get-GuestReadiness $report.candidate
            Assert-GuestConfig
            $status
        }
        Add-NegativePass 'NEG-02'
    }
    Invoke-Phase Removed {
        Invoke-Guest Remove | Out-Null
        Assert-Restored (Save-Snapshot Removed) Removed
    }
    if ($Scenario -eq 'Clean') {
        Invoke-Phase Reinstalled {
            $boot = Restart-LifecycleGuest
            Assert-Restored (Save-Snapshot BeforeReinstall) Final
            Invoke-Guest Install Candidate $report.candidate | Out-Null
            $boot.readiness = Get-GuestReadiness $report.candidate
            $context.installed = Save-Snapshot Reinstalled
            $boot
        }
        Add-NegativePass 'NEG-12'
        Invoke-Phase RemovedAgain {
            Invoke-Guest Remove | Out-Null
            Assert-Restored (Save-Snapshot RemovedAgain) RemovedAgain
        }
    }
    Invoke-Phase Final {
        $boot = Restart-LifecycleGuest
        Assert-Restored (Save-Snapshot Final) Final
        $boot
    }
    $report.status = 'PASS'
} catch {
    $report.errors += Get-ErrorCode $_
    Write-Warning $_.Exception.Message
    if ($session -and $context.guestPath) {
        try { Save-Snapshot Failure | Out-Null } catch { $report.errors += 'ADPI_FAILURE_SNAPSHOT_UNAVAILABLE' }
    }
} finally {
    if ($session -and $context.guestPath) {
        try {
            $logs = @(Invoke-Command -Session $session -ScriptBlock {
                param($Path)
                Get-ChildItem -LiteralPath $Path -Filter '*.txt' -File | Where-Object {
                    $_.Length -le 1048576 -and $_.Name -match '^[A-Za-z]+-[0-9a-f]{32}\.(out|err)\.txt$'
                } | Select-Object -First 100 -ExpandProperty FullName
            } -ArgumentList $context.guestPath)
            if ($logs.Count) {
                $private = New-Item -ItemType Directory -Path (Join-Path $outputPath 'private-logs')
                foreach ($log in $logs) { Copy-Item -LiteralPath $log -FromSession $session -Destination $private.FullName }
            }
        } catch { $report.errors += 'ADPI_PRIVATE_LOG_EXPORT_FAILED' }
    }
    if ($session) { Remove-PSSession -Session $session -ErrorAction Continue }
    if ($checkpointRequested) {
        try {
            $vm = Get-VM -Id $VmId
            $checkpoint = Get-VMSnapshot -VM $vm -Name $checkpointName
            if (!$checkpoint) { throw 'ADPI_CHECKPOINT_MISSING' }
            if ($vm.State -ne 'Off') {
                Receive-LifecycleJob (Stop-VM -VM $vm -TurnOff -Confirm:$false -AsJob) | Out-Null
            }
            Receive-LifecycleJob (Restore-VMSnapshot -VMSnapshot $checkpoint -Confirm:$false -AsJob) | Out-Null
            if ((Get-VM -Id $VmId).State -ne 'Off') { throw 'ADPI_VM_NOT_OFF_AFTER_RESTORE' }
            Receive-LifecycleJob (Remove-VMSnapshot -VMSnapshot $checkpoint -Confirm:$false -AsJob) | Out-Null
            $report.rollback = 'PASSED'
        } catch {
            $report.rollback = 'FAILED'
            $report.errors += Get-ErrorCode $_
            Write-Warning "Rollback: $($_.Exception.Message)"
        }
    }
    if ($ownsLock) { $mutex.ReleaseMutex() }
    if ($mutex) { $mutex.Dispose() }
    if ($report.status -eq 'PASS' -and ($report.errors.Count -or $report.rollback -ne 'PASSED')) { $report.status = 'FAIL' }
    $ended = [datetime]::UtcNow
    $report.finishedUtc = $ended.ToString('o')
    $report.durationSeconds = [Math]::Round(($ended - $started).TotalSeconds, 3)
    $report | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $outputPath 'report.json') -Encoding UTF8
    @(
        '# AdaptiveDPI lifecycle'
        ''
        "- Run: $runId"
        "- Scenario: $Scenario"
        "- Result: $($report.status)"
        "- Rollback: $($report.rollback)"
        "- Candidate: $CandidateVersion / $CandidateSha256"
        if ($report.previous) { "- Previous: $PreviousVersion / $PreviousSha256" }
        ''
        foreach ($phase in $report.phases) { "- $($phase.name) - $($phase.status) ($($phase.durationSeconds) s)" }
        foreach ($code in $report.errors) { "- Error: $code" }
    ) | Set-Content -LiteralPath (Join-Path $outputPath 'report.md') -Encoding UTF8
}

if ($report.status -ne 'PASS') { throw "ADPI_LIFECYCLE_$($report.status)" }
