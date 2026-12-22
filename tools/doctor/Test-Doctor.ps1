#requires -Version 5.1
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Doctor.ps1')

function Assert-Doctor {
    param([bool] $Condition, [string] $Label)
    if (!$Condition) { throw "Doctor test failed: $Label" }
}

$status = @{
    exit_code = 0
    document = @{
        state = 'running'; pipeline = 'attached'; fatal = $false; version = '1.1.3'
        config = @{ state = 'active' }
    }
}
$local = @{
    exit_code = 0
    document = @{
        service = @{ state = 'running' }; driver = @{ state = 'ready' }
        config = @{ state = 'valid' }; bfe = @{ state = 'running' }; verdict = 'healthy'
    }
}
$installed = @{ state = 'recorded'; version = '1.1.3' }
$report = New-DoctorReport $status $local $installed
$document = $report | ConvertTo-Json -Depth 6 | ConvertFrom-Json
Assert-Doctor ($document.schema_version -eq 1 -and $document.outcome -eq 'ok') 'Healthy JSON contract'
Assert-Doctor ($document.runtime.readiness -eq 'ready' -and $document.log.source -eq 'AdaptiveDPI') 'Ready service and log'

$status.document.Remove('version')
$report = New-DoctorReport $status $local $installed
Assert-Doctor ($report.runtime.readiness -eq 'ready' -and $report.outcome -eq 'attention' -and $report.issues.id -contains 'status_incomplete') 'Status without running version needs attention'
$status.document.version = '1.1.3'
$status.document.config.Remove('state')
$report = New-DoctorReport $status $local $installed
Assert-Doctor ($report.outcome -eq 'attention' -and $report.issues.id -contains 'status_incomplete') 'Status without activation state needs attention'
$status.document.config.state = 'active'

$verdictOnly = @{ exit_code = 0; document = @{ verdict = 'healthy' } }
$report = New-DoctorReport $status $verdictOnly $installed
Assert-Doctor ($report.outcome -eq 'attention' -and $report.issues.id -contains 'local_doctor_incomplete') 'Verdict without checks needs attention'
$local.exit_code = 1
$report = New-DoctorReport $status $local $installed
Assert-Doctor ($report.outcome -eq 'attention' -and $report.issues.id -contains 'local_doctor_incomplete') 'Failed invocation cannot report a healthy doctor'
$local.exit_code = 0

$status.document.fatal = $true
$report = New-DoctorReport $status $local $installed
Assert-Doctor ($report.runtime.readiness_reason -eq 'runtime_fatal') 'Fatal service with attached pipeline'
$status.document.fatal = $false
$status.document.pipeline = 'not_attached'
$report = New-DoctorReport $status $local $installed
Assert-Doctor ($report.runtime.readiness_reason -eq 'pipeline_not_attached') 'Running service without pipeline'
$status.document.pipeline = 'attached'
$status.document.version = '1.1.2'
$report = New-DoctorReport $status $local $installed
Assert-Doctor ($report.issues.id -contains 'installation_running_version_mismatch') 'Different running version'
$status.document.Remove('fatal')
$report = New-DoctorReport $status $local $installed
Assert-Doctor ($report.runtime.readiness -eq 'unknown') 'Incomplete IPC response'

$status = @{ exit_code = 1; error = 'transport_closed' }
$local.document.service.state = 'stopped'
$local.document.driver.state = 'missing'
$local.document.bfe.state = 'stopped'
$local.document.config = @{ state = 'invalid'; problems = @('incompatible_snapshot') }
$local.document.verdict = 'failed'
$report = New-DoctorReport $status $local $installed
Assert-Doctor ($report.runtime.readiness_reason -eq 'service_stopped' -and $report.runtime.query_error -eq 'transport_closed') 'Stopped with unavailable IPC'
Assert-Doctor ($report.components.windivert -eq 'missing' -and $report.components.bfe -eq 'stopped') 'Component evidence'
Assert-Doctor ($report.configuration.problems -contains 'incompatible_snapshot') 'Stable configuration problem'
$text = (Format-DoctorText $report) -join "`n"
Assert-Doctor ($text -match 'service_stopped' -and $text -match 'transport_closed' -and $text -match 'incompatible_snapshot') 'Known causes appear in text output'
$local.document.service.state = 'access_denied'
$report = New-DoctorReport $status $local $installed
Assert-Doctor ($report.runtime.readiness -eq 'unknown') 'Access denied is inconclusive'

$fixture = Join-Path ([IO.Path]::GetTempPath()) "AdaptiveDPI-doctor-$([guid]::NewGuid())"
$installRoot = Join-Path $fixture 'install'
$dataRoot = Join-Path $fixture 'data'
$legacyRecord = Join-Path $installRoot 'install.json'
$managedRecord = Join-Path $dataRoot 'install.json'
$serviceDir = Join-Path $installRoot 'service'
$preferredCli = Join-Path $serviceDir 'adpi-cli.exe'
$legacyCli = Join-Path $installRoot 'adpi-cli.exe'
try {
    [void] [IO.Directory]::CreateDirectory($installRoot)
    [void] [IO.Directory]::CreateDirectory($dataRoot)
    $entry = Join-Path $PSScriptRoot 'Invoke-AdaptiveDPIDoctor.ps1'
    $output = & $entry -InstallRoot $installRoot -DataRoot $dataRoot -Json
    $code = $LASTEXITCODE
    $report = ConvertFrom-Json -InputObject ($output -join "`n")
    Assert-Doctor ($code -eq 1 -and $report.installation.state -eq 'missing') 'Missing installation entry point'
    Assert-Doctor ($report.runtime.query_error -eq 'cli_missing' -and $report.runtime.readiness -eq 'unknown') 'Missing CLI is inconclusive'
    Assert-Doctor (@(Get-ChildItem -LiteralPath $fixture -Recurse -File).Count -eq 0) 'Missing installation stays untouched'

    [void] [IO.Directory]::CreateDirectory($serviceDir)
    [IO.File]::WriteAllText($legacyCli, 'synthetic file, never executed')
    Assert-Doctor ((Get-DoctorCliPath $installRoot) -eq $legacyCli) 'Legacy CLI path fallback'
    [IO.File]::WriteAllText($preferredCli, 'synthetic file, never executed')
    Assert-Doctor ((Get-DoctorCliPath $installRoot) -eq $preferredCli) 'Managed CLI path takes precedence'

    [IO.File]::WriteAllText($legacyRecord, '{"version":"1.1.2"}')
    Assert-Doctor ((Get-DoctorInstallation $installRoot $dataRoot).version -eq '1.1.2') 'Legacy version record'
    [IO.File]::WriteAllText($managedRecord, '{"product_version":"1.1.3"}')
    Assert-Doctor ((Get-DoctorInstallation $installRoot $dataRoot).state -eq 'conflict') 'Conflicting version records'
    [IO.File]::WriteAllText($legacyRecord, '{"version":"1.1.3"}')
    Assert-Doctor ((Get-DoctorInstallation $installRoot $dataRoot).version -eq '1.1.3') 'Matching version records'
    [IO.File]::WriteAllText($managedRecord, '{invalid')
    Assert-Doctor ((Get-DoctorInstallation $installRoot $dataRoot).state -eq 'invalid') 'Invalid managed record blocks legacy fallback'
    [IO.File]::WriteAllText($managedRecord, ('{"product_version":"1.1.3"}' + (' ' * 8192)))
    Assert-Doctor ((Get-DoctorInstallation $installRoot $dataRoot).state -eq 'invalid') 'Record size limit'
} finally {
    foreach ($file in @($legacyRecord, $managedRecord, $legacyCli, $preferredCli)) {
        if ([IO.File]::Exists($file)) { [IO.File]::Delete($file) }
    }
    foreach ($directory in @($serviceDir, $installRoot, $dataRoot, $fixture)) {
        if ([IO.Directory]::Exists($directory)) { [IO.Directory]::Delete($directory) }
    }
}

'Doctor synthetic tests passed.'
