function Get-DoctorCliPath {
    param([string] $InstallRoot)

    $preferred = Join-Path (Join-Path $InstallRoot 'service') 'adpi-cli.exe'
    try {
        $null = Get-Item -LiteralPath $preferred -ErrorAction Stop
    } catch [System.Management.Automation.ItemNotFoundException] {
        return (Join-Path $InstallRoot 'adpi-cli.exe')
    } catch {
        # Keep the preferred path so the probe can report why it is unavailable.
    }
    $preferred
}

function Invoke-DoctorCli {
    param([string] $Path, [string] $Arguments)

    $result = @{ document = $null; error = $null; exit_code = $null }
    $process = $null
    try {
        $file = Get-Item -LiteralPath $Path -ErrorAction Stop
        if ($file -isnot [IO.FileInfo]) { throw 'Expected an installed CLI file.' }
        $process = [Diagnostics.Process]::new()
        $process.StartInfo.FileName = $file.FullName
        $process.StartInfo.WorkingDirectory = $file.DirectoryName
        $process.StartInfo.Arguments = $Arguments
        $process.StartInfo.UseShellExecute = $false
        $process.StartInfo.CreateNoWindow = $true
        $process.StartInfo.RedirectStandardOutput = $true
        $process.StartInfo.RedirectStandardError = $true
        [void] $process.Start()
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(15000)) {
            $result.error = 'cli_timeout'
            try { $process.Kill() } catch [InvalidOperationException] { }
            return $result
        }
        $result.exit_code = $process.ExitCode
        $output = $stdout.GetAwaiter().GetResult()
        $errorOutput = $stderr.GetAwaiter().GetResult()
        try {
            if ($output) {
                $result.document = ConvertFrom-Json -InputObject $output -ErrorAction Stop
            } elseif ($errorOutput) {
                $errorDocument = ConvertFrom-Json -InputObject $errorOutput -ErrorAction Stop
                $result.error = ConvertTo-DoctorToken $errorDocument.code
            }
        } catch {
            $result.error = 'cli_invalid_response'
        }
        if (!$result.document -and !$result.error) {
            $result.error = 'cli_response_missing'
        }
    } catch [System.Management.Automation.ItemNotFoundException] {
        $result.error = 'cli_missing'
    } catch {
        if (!$result.error) { $result.error = 'cli_unavailable' }
    } finally {
        if ($process) { $process.Dispose() }
    }

    $result
}

function ConvertTo-DoctorToken {
    param($Value)
    if ($Value -is [string] -and $Value -cmatch '\A[a-z][a-z0-9_.-]{0,63}\z') { $Value }
}

function ConvertTo-DoctorVersion {
    param($Value)
    if ($Value -is [string] -and $Value -cmatch '\A[0-9]{1,10}\.[0-9]{1,10}\.[0-9]{1,10}\z') {
        $Value
    }
}

function Read-DoctorVersionRecord {
    param([string] $Root, [string] $Field)

    $stream = $null
    try {
        $file = Get-Item -LiteralPath (Join-Path $Root 'install.json') -Force -ErrorAction Stop
        if ($file -isnot [IO.FileInfo] -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            return @{ state = 'invalid' }
        }
        $stream = [IO.File]::OpenRead($file.FullName)
        if ($stream.Length -gt 8192) { return @{ state = 'invalid' } }
        $raw = [byte[]]::new([int]$stream.Length)
        $read = 0
        while ($read -lt $raw.Length) {
            $count = $stream.Read($raw, $read, $raw.Length - $read)
            if ($count -eq 0) { return @{ state = 'unreadable' } }
            $read += $count
        }
        if ($stream.ReadByte() -ne -1) { return @{ state = 'unreadable' } }
        try {
            $jsonText = [Text.UTF8Encoding]::new($false, $true).GetString($raw)
            $document = ConvertFrom-Json -InputObject $jsonText -ErrorAction Stop
            $version = ConvertTo-DoctorVersion $document.$Field
        } catch {
            return @{ state = 'invalid' }
        }
        if (!$version) { return @{ state = 'invalid' } }
        @{ state = 'recorded'; version = $version }
    } catch [System.Management.Automation.ItemNotFoundException] {
        @{ state = 'missing' }
    } catch {
        @{ state = 'unreadable' }
    } finally {
        if ($stream) { $stream.Dispose() }
    }
}

function Get-DoctorInstallation {
    param([string] $InstallRoot, [string] $DataRoot)

    $managed = Read-DoctorVersionRecord $DataRoot 'product_version'
    $legacy = Read-DoctorVersionRecord $InstallRoot 'version'
    if ($managed.state -in @('invalid', 'unreadable')) { return $managed }
    if ($legacy.state -in @('invalid', 'unreadable')) { return $legacy }
    if ($managed.state -eq 'missing') { return $legacy }
    if ($legacy.state -eq 'recorded' -and $legacy.version -ne $managed.version) {
        return @{ state = 'conflict' }
    }
    $managed
}

function New-DoctorReport {
    param($Status, $Doctor, $Installation)

    $runtime = $Status.document
    $local = $Doctor.document
    $state = ConvertTo-DoctorToken $runtime.state
    $pipeline = ConvertTo-DoctorToken $runtime.pipeline
    $runningVersion = ConvertTo-DoctorVersion $runtime.version
    $scm = ConvertTo-DoctorToken $local.service.state
    $driver = ConvertTo-DoctorToken $local.driver.state
    $bfe = ConvertTo-DoctorToken $local.bfe.state
    $validation = ConvertTo-DoctorToken $local.config.state
    $activation = ConvertTo-DoctorToken $runtime.config.state
    $configProblems = @($local.config.problems | ForEach-Object { ConvertTo-DoctorToken $_ })
    $verdict = ConvertTo-DoctorToken $local.verdict
    $readiness = 'unknown'
    $readinessReason = 'insufficient_evidence'
    if ($Status.exit_code -eq 0 -and $state -and $pipeline -and $runtime.fatal -is [bool]) {
        $readiness = 'not_ready'
        if ($runtime.fatal) {
            $readinessReason = 'runtime_fatal'
        } elseif ($state -cne 'running') {
            $readinessReason = 'runtime_not_running'
        } elseif ($pipeline -cne 'attached') {
            $readinessReason = 'pipeline_not_attached'
        } else {
            $readiness = 'ready'
            $readinessReason = $null
        }
    } elseif ($scm -in @('stopped', 'paused', 'not_installed')) {
        $readiness = 'not_ready'
        $readinessReason = "service_${scm}"
    }

    $issues = @(
        if ($Installation.state -ne 'recorded') {
            @{ id = "installation_record_$($Installation.state)"; action = 'Check the installation and see the recovery guide before editing its records.' }
        } elseif ($runningVersion -and $runningVersion -ne $Installation.version) {
            @{ id = 'installation_running_version_mismatch'; action = 'Compare the running build with the intended release and consult the rollback guide.' }
        }
        if ($readiness -eq 'unknown') {
            @{ id = 'readiness_unconfirmed'; action = 'Check the service and its Windows events.' }
        } elseif ($readiness -eq 'not_ready') {
            @{ id = 'service_not_ready'; action = 'Check SCM state and the Windows events before starting or restarting the service.' }
        }
        if ($validation -eq 'invalid') {
            @{ id = 'configuration_invalid'; action = 'Check the problem codes and follow the configuration recovery guide.' }
        }
        if ($activation -in @('failed', 'requires_restart', 'pending')) {
            @{ id = "configuration_${activation}"; action = 'Check status and the Windows events for the configuration activation state.' }
        }
        if ($Status.exit_code -eq 0 -and (!$runningVersion -or $activation -notin @('active', 'failed', 'requires_restart', 'pending'))) {
            @{ id = 'status_incomplete'; action = 'Check the running version and configuration activation in adpi-cli.exe status --json.' }
        }
        if (!$verdict) {
            @{ id = 'local_doctor_unavailable'; action = 'Check that adpi-cli.exe can run from the installation directory.' }
        } elseif ($verdict -ne 'healthy') {
            @{ id = 'local_doctor_findings'; action = 'Read the full report with adpi-cli.exe doctor --local.' }
        } elseif ($Doctor.exit_code -ne 0 -or $scm -ne 'running' -or $driver -ne 'ready' -or $validation -ne 'valid' -or $bfe -ne 'running') {
            @{ id = 'local_doctor_incomplete'; action = 'Verify the service, driver, configuration and BFE in adpi-cli.exe doctor --local.' }
        }
    )
    $outcome = 'ok'
    if ($issues.Count) { $outcome = 'attention' }

    [ordered]@{
        schema_version = 1
        outcome = $outcome
        installation = $Installation
        service = $scm
        runtime = [ordered]@{
            state = $state
            pipeline = $pipeline
            version = $runningVersion
            readiness = $readiness
            readiness_reason = $readinessReason
            query_error = $Status.error
        }
        configuration = [ordered]@{
            validation = $validation
            activation = $activation
            problems = $configProblems
        }
        components = [ordered]@{ windivert = $driver; bfe = $bfe }
        local_doctor = [ordered]@{ verdict = $verdict; query_error = $Doctor.error }
        log = [ordered]@{ channel = 'Application'; source = 'AdaptiveDPI' }
        issues = $issues
    }
}

function Format-DoctorText {
    param($Report)

    "AdaptiveDPI doctor | $($Report.outcome)"
    "Installed version (record): $($Report.installation.version)"
    "Running version: $($Report.runtime.version)"
    "SCM: $($Report.service) | readiness: $($Report.runtime.readiness) | config: $($Report.configuration.validation) | activation: $($Report.configuration.activation)"
    "WinDivert: $($Report.components.windivert) | BFE: $($Report.components.bfe)"
    if ($Report.runtime.readiness_reason) { "Readiness reason: $($Report.runtime.readiness_reason)" }
    if ($Report.runtime.query_error) { "Status query: $($Report.runtime.query_error)" }
    if ($Report.local_doctor.query_error) { "Local doctor query: $($Report.local_doctor.query_error)" }
    if ($Report.configuration.problems.Count) { "Configuration problems: $($Report.configuration.problems -join ', ')" }
    "Windows Event Viewer > Windows Logs > $($Report.log.channel), source $($Report.log.source)"
    foreach ($issue in $Report.issues) {
        "$($issue.id) - $($issue.action)"
    }
}
