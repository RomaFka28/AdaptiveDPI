#Requires -Version 5.1
<#
.SYNOPSIS
Restores AdaptiveDPI own files from an updater backup directory.

.DESCRIPTION
The Task 15 updater keeps a copy of every own file that existed before an
install under <install root>/.update-backup/<target-version>/. Only files that
were actually copied are recorded there: nothing on disk records which files
the update created anew, and the install state file does not list them either.

This script therefore follows the recorded backup, not a guessed file list:

  * it restores exactly the flat own files present in the backup directory;
  * it never deletes an install-root file because that file is absent from the
    backup, because "absent from backup" can equally mean "pre-existing file
    that the release did not touch" or "foreign file";
  * it deletes only files named explicitly in -NewFiles (from the update report
    or operator notes), after rejecting path-like, foreign and recorded names;
  * it accepts an existing but empty backup directory only together with an
    explicit -NewFiles list, because an update that installed only new files has
    nothing to record;
  * it refuses a missing backup version outright;
  * it refuses to guess the previous version: -PreviousVersion is required
    unless install.json already records a different version than the backup.

Run it only while no updater holds <install root>/.update.lock.

.PARAMETER InstallRoot
Install directory. Defaults to ADPI_INSTALL_ROOT.

.PARAMETER BackupVersion
Target version of the failed update, i.e. the name of the .update-backup
subdirectory to restore from.

.PARAMETER PreviousVersion
Version to write back into install.json. Take it from the update report
(previous_version) or from the note made before the update.

.PARAMETER NewFiles
Own file names that the failed update created and that should be removed.
Names are flat and restricted to the AdaptiveDPI artifact list.

.PARAMETER DryRun
Print the plan without copying, deleting or writing anything.

.EXAMPLE
powershell -NoProfile -File scripts/rollback-restore.ps1 -BackupVersion 0.2.0 -PreviousVersion 0.1.0 -NewFiles strategies.toml
#>
[CmdletBinding()]
param(
    [string]$InstallRoot = $env:ADPI_INSTALL_ROOT,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string]$BackupVersion,

    [string]$PreviousVersion,

    [string[]]$NewFiles = @(),

    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$OwnNames = @(
    'adpi-cli.exe',
    'adpi-service.exe',
    'service.toml',
    'domains.toml',
    'strategies.toml',
    # An update installs the verifier beside the CLI, so a backup of a second
    # or later update contains it.
    'verify-windivert-package.ps1'
)
$VersionPattern = '^\d+\.\d+\.\d+$'
# Marker the updater leaves in a backup whose rollback did not finish. It is not
# an artifact to restore, and it must be cleared once recovery succeeds.
$RollbackMarker = '.rollback-pending'

if ([string]::IsNullOrWhiteSpace($InstallRoot)) {
    throw 'ADPI_INSTALL_ROOT is not set and -InstallRoot was not given'
}
$InstallRoot = [System.IO.Path]::GetFullPath($InstallRoot)
if (-not (Test-Path -LiteralPath $InstallRoot -PathType Container)) {
    throw "Install root not found: $InstallRoot"
}

$lockPath = Join-Path $InstallRoot '.update.lock'
if (Test-Path -LiteralPath $lockPath) {
    throw "Update lock present: $lockPath. Confirm that no updater is running before a rollback."
}

$backup = Join-Path (Join-Path $InstallRoot '.update-backup') $BackupVersion
if (-not (Test-Path -LiteralPath $backup -PathType Container)) {
    throw "No backup for target version $BackupVersion at $backup"
}

# The backup directory is the only record of what must be restored. Anything
# that is not a flat AdaptiveDPI file means the directory was tampered with or
# belongs to another product, so stop instead of guessing.
$recorded = New-Object 'System.Collections.Generic.List[string]'
foreach ($entry in @(Get-ChildItem -LiteralPath $backup -Force)) {
    if ($entry.PSIsContainer) {
        throw "Backup entry is not a flat file: $($entry.Name)"
    }
    if ($entry.Name -ceq $RollbackMarker) {
        continue
    }
    if ($OwnNames -cnotcontains $entry.Name) {
        throw "Backup contains a file that is not an AdaptiveDPI artifact: $($entry.Name)"
    }
    $recorded.Add($entry.Name)
}
if ($recorded.Count -eq 0) {
    # The update may have installed only files that did not exist before, so a
    # backup directory can legitimately be empty. It is still a usable rollback
    # only when the operator names the files to remove.
    Write-Output "Backup $backup has no recorded files; only explicit -NewFiles entries will be handled"
}

$deletable = New-Object 'System.Collections.Generic.List[string]'
foreach ($name in @($NewFiles)) {
    if ([string]::IsNullOrWhiteSpace($name)) {
        throw 'NewFiles contains an empty name'
    }
    if ($name.Contains('/') -or $name.Contains('\') -or $name -ceq '.' -or $name -ceq '..') {
        throw "Refusing to delete a path-like name: $name"
    }
    if ($OwnNames -cnotcontains $name) {
        throw "Refusing to delete a file that is not an AdaptiveDPI artifact: $name"
    }
    if ($recorded.Contains($name)) {
        Write-Output "Not deleting $name : it is recorded in the backup and will be restored"
        continue
    }
    $deletable.Add($name)
}

if ($recorded.Count -eq 0 -and $deletable.Count -eq 0) {
    throw "Backup directory has no recorded files and -NewFiles lists nothing to remove: $backup"
}

$statePath = Join-Path $InstallRoot 'install.json'
$stateVersion = $null
if (Test-Path -LiteralPath $statePath -PathType Leaf) {
    try {
        $state = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
    }
    catch {
        throw "install.json is not valid JSON: $($_.Exception.Message)"
    }
    if (-not ($state.version -is [string]) -or $state.version -notmatch $VersionPattern) {
        throw 'install.json does not record a major.minor.patch version'
    }
    $stateVersion = $state.version
}

if ([string]::IsNullOrWhiteSpace($PreviousVersion)) {
    if ($null -ne $stateVersion -and $stateVersion -cne $BackupVersion) {
        $PreviousVersion = $stateVersion
        Write-Output "install.json already records $PreviousVersion; using it as the previous version"
    }
    else {
        throw ('Previous version is unknown: pass -PreviousVersion from the update report ' +
            "(previous_version) or from the note made before the update; install.json records '$stateVersion'")
    }
}
if ($PreviousVersion -notmatch $VersionPattern) {
    throw "Invalid previous version: $PreviousVersion"
}

if ($DryRun) {
    if (Test-Path -LiteralPath (Join-Path $backup $RollbackMarker) -PathType Leaf) {
        Write-Output "Dry run: would clear the $RollbackMarker marker"
    }
    Write-Output "Dry run: backup $backup holds $($recorded -join ', ')"
    Write-Output "Dry run: would restore $($recorded -join ', ') into $InstallRoot"
    if ($deletable.Count -gt 0) {
        Write-Output "Dry run: would delete newly installed $($deletable -join ', ') after verifying absence from the backup"
    }
    Write-Output "Dry run: would set install.json to $PreviousVersion and leave every unrecorded file untouched"
    return
}

foreach ($name in $recorded) {
    Copy-Item -LiteralPath (Join-Path $backup $name) -Destination (Join-Path $InstallRoot $name) -Force
    Write-Output "Restored $name from $backup"
}

$deleted = New-Object 'System.Collections.Generic.List[string]'
foreach ($name in $deletable) {
    $live = Join-Path $InstallRoot $name
    if (Test-Path -LiteralPath $live -PathType Leaf) {
        Remove-Item -LiteralPath $live -Force
        $deleted.Add($name)
        Write-Output "Deleted newly installed $name"
    }
}

$json = [ordered]@{ version = $PreviousVersion; channel = 'stable' } | ConvertTo-Json
[System.IO.File]::WriteAllText($statePath, $json, [System.Text.UTF8Encoding]::new($false))
Write-Output "Set install.json to version $PreviousVersion (channel stable)"

$markerPath = Join-Path $backup $RollbackMarker
if (Test-Path -LiteralPath $markerPath -PathType Leaf) {
    Remove-Item -LiteralPath $markerPath -Force
    Write-Output "Cleared the $RollbackMarker marker; the next update is no longer blocked"
}

$retained = @(Get-ChildItem -LiteralPath $InstallRoot -File -Force |
    Where-Object { $OwnNames -ccontains $_.Name -and -not $recorded.Contains($_.Name) -and -not $deleted.Contains($_.Name) })
if ($retained.Count -gt 0) {
    Write-Output ("Left in place (not recorded in the backup, not listed in -NewFiles): " +
        (($retained.Name) -join ', '))
}
Write-Output 'Only the files listed above were touched; drivers, other services, routes and DNS were not changed.'
