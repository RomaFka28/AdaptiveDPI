#requires -Version 5.1
[CmdletBinding()]
param(
    [string] $InstallRoot = (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'AdaptiveDPI'),
    [string] $DataRoot = (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'AdaptiveDPI'),
    [switch] $Json
)

. (Join-Path $PSScriptRoot 'Doctor.ps1')

# The CLI is invoked only by its explicit path, never via PATH.
$cli = Join-Path $InstallRoot 'adpi-cli.exe'
$status = Invoke-DoctorCli $cli 'status --json'
$doctor = Invoke-DoctorCli $cli 'doctor --local --json'
$installation = Get-DoctorInstallation $InstallRoot $DataRoot
$report = New-DoctorReport $status $doctor $installation

if ($Json) {
    $report | ConvertTo-Json -Depth 6
} else {
    "AdaptiveDPI doctor | $($report.outcome)"
    "Installed version (record): $($report.installation.version)"
    "Running version: $($report.runtime.version)"
    "SCM: $($report.service) | readiness: $($report.runtime.readiness) | config: $($report.configuration.validation) | activation: $($report.configuration.activation)"
    "WinDivert: $($report.components.windivert) | BFE: $($report.components.bfe)"
    "Windows Event Viewer > Windows Logs > $($report.log.channel), source $($report.log.source)"
    foreach ($issue in $report.issues) {
        "$($issue.id) - $($issue.action)"
    }
}

if ($report.outcome -eq 'ok') { exit 0 }
exit 1
