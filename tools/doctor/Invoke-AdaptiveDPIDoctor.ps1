#requires -Version 5.1
[CmdletBinding()]
param(
    [string] $InstallRoot = (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'AdaptiveDPI'),
    [string] $DataRoot = (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'AdaptiveDPI'),
    [switch] $Json
)

. (Join-Path $PSScriptRoot 'Doctor.ps1')

# The CLI is invoked only by its explicit path, never via PATH.
$cli = Get-DoctorCliPath $InstallRoot
$status = Invoke-DoctorCli $cli 'status --json'
$doctor = Invoke-DoctorCli $cli 'doctor --local --json'
$installation = Get-DoctorInstallation $InstallRoot $DataRoot
$report = New-DoctorReport $status $doctor $installation

if ($Json) {
    $report | ConvertTo-Json -Depth 6
} else {
    Format-DoctorText $report
}

if ($report.outcome -eq 'ok') { exit 0 }
exit 1
