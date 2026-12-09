#Requires -Version 5.1
<#
.SYNOPSIS
Fake-root test for scripts/rollback-restore.ps1.

.DESCRIPTION
Builds throw-away install roots that mimic the Task 15 updater layout
(.update-backup/<target>/ with only the files that existed before the update,
install.json, and own files added by the update) and checks that the restore
script
  * restores exactly the recorded files,
  * deletes only files listed in -NewFiles,
  * never deletes an install-root file merely because it is absent from the
    backup,
  * refuses path-like, foreign and recorded names,
  * leaves everything untouched in -DryRun.
No real installation is read or written.
#>
$ErrorActionPreference = 'Stop'

$restoreScript = Join-Path (Split-Path -Parent $PSScriptRoot) 'rollback-restore.ps1'
if (-not (Test-Path -LiteralPath $restoreScript -PathType Leaf)) {
    throw "restore script not found: $restoreScript"
}

$script:passed = 0
$script:failed = 0
$script:roots = New-Object 'System.Collections.Generic.List[string]'

function Set-File([string]$Root, [string]$Name, [string]$Text) {
    [System.IO.File]::WriteAllText((Join-Path $Root $Name), $Text, [System.Text.UTF8Encoding]::new($false))
}

function Get-FileText([string]$Root, [string]$Name) {
    return [System.IO.File]::ReadAllText((Join-Path $Root $Name))
}

function New-Root {
    $root = Join-Path $env:TEMP ("adpi-rollback-test-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $root | Out-Null
    $script:roots.Add($root)
    return $root
}

function New-FakeInstall {
    $root = New-Root
    $backup = Join-Path (Join-Path $root '.update-backup') '0.2.0'
    New-Item -ItemType Directory -Path $backup -Force | Out-Null
    # Files that existed before the 0.1.0 -> 0.2.0 update; only these are recorded.
    Set-File $backup 'adpi-cli.exe' 'old cli'
    Set-File $backup 'service.toml' 'old service'
    Set-File $backup 'verify-windivert-package.ps1' 'old verifier'
    # State after the updater replaced the files and added a config.
    Set-File $root 'adpi-cli.exe' 'new cli'
    Set-File $root 'service.toml' 'new service'
    Set-File $root 'strategies.toml' 'new strategies'
    # Pre-existing own file the release did not touch: must survive.
    Set-File $root 'domains.toml' 'pre-existing but not backed up'
    # Foreign file: must survive.
    Set-File $root 'windivert.dll' 'foreign driver copy'
    Set-File $root 'install.json' '{"version":"0.2.0","channel":"stable"}'
    return $root
}

# Runs the restore script in-process so that -NewFiles can be a real array
# (powershell -File would bind only the first value) and its terminating errors
# are visible. The script sets its own StrictMode and ErrorActionPreference.
function Invoke-Restore {
    param(
        [string]$Root,
        [string]$BackupVersion = '0.2.0',
        [string]$PreviousVersion,
        [string[]]$NewFiles = @(),
        [switch]$DryRun
    )
    $arguments = @{ InstallRoot = $Root; BackupVersion = $BackupVersion }
    if ($PSBoundParameters.ContainsKey('PreviousVersion')) {
        $arguments['PreviousVersion'] = $PreviousVersion
    }
    if ($NewFiles.Count -gt 0) {
        $arguments['NewFiles'] = $NewFiles
    }
    if ($DryRun) {
        $arguments['DryRun'] = $true
    }
    try {
        $text = (& $restoreScript @arguments *>&1 | Out-String)
        return [pscustomobject]@{ Exit = 0; Output = $text }
    }
    catch {
        return [pscustomobject]@{ Exit = 1; Output = $_.Exception.Message }
    }
}

function Assert-Equal($Expected, $Actual, [string]$Message) {
    if ($Expected -cne $Actual) {
        throw "$Message (expected '$Expected', got '$Actual')"
    }
}

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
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
    Assert-Case 'restores recorded files and deletes only -NewFiles' {
        $root = New-FakeInstall
        $result = Invoke-Restore -Root $root -PreviousVersion '0.1.0' -NewFiles 'strategies.toml'
        Assert-Equal 0 $result.Exit "restore should succeed: $($result.Output)"
        Assert-Equal 'old cli' (Get-FileText $root 'adpi-cli.exe') 'adpi-cli.exe must be restored'
        Assert-Equal 'old service' (Get-FileText $root 'service.toml') 'service.toml must be restored'
        Assert-Equal 'old verifier' (Get-FileText $root 'verify-windivert-package.ps1') 'the verifier must be restored'
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $root 'strategies.toml'))) 'newly installed strategies.toml must be deleted'
        Assert-Equal 'pre-existing but not backed up' (Get-FileText $root 'domains.toml') 'unrecorded own file must survive'
        Assert-Equal 'foreign driver copy' (Get-FileText $root 'windivert.dll') 'foreign file must survive'
        $state = Get-Content -LiteralPath (Join-Path $root 'install.json') -Raw | ConvertFrom-Json
        Assert-Equal '0.1.0' $state.version 'install.json must record the previous version'
    }

    Assert-Case 'ignores and clears the rollback-pending marker' {
        $root = New-FakeInstall
        $backup = Join-Path (Join-Path $root '.update-backup') '0.2.0'
        Set-File $backup '.rollback-pending' 'pending'
        $dry = Invoke-Restore -Root $root -PreviousVersion '0.1.0' -DryRun
        Assert-Equal 0 $dry.Exit "dry run must accept the marker: $($dry.Output)"
        Assert-True (Test-Path -LiteralPath (Join-Path $backup '.rollback-pending')) 'a dry run must not delete the marker'
        $result = Invoke-Restore -Root $root -PreviousVersion '0.1.0'
        Assert-Equal 0 $result.Exit "restore must succeed: $($result.Output)"
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $backup '.rollback-pending'))) 'the marker must be cleared after recovery'
    }

    Assert-Case 'keeps own files absent from the backup when not listed in -NewFiles' {
        $root = New-FakeInstall
        $result = Invoke-Restore -Root $root -PreviousVersion '0.1.0'
        Assert-Equal 0 $result.Exit "restore should succeed: $($result.Output)"
        Assert-True (Test-Path -LiteralPath (Join-Path $root 'strategies.toml')) 'absent-from-backup file must not be deleted without an explicit -NewFiles entry'
        Assert-Equal 'new strategies' (Get-FileText $root 'strategies.toml') 'unlisted own file must be left as is'
        Assert-True ($result.Output -match 'Left in place') 'the retained file must be reported'
    }

    Assert-Case 'refuses to delete a foreign file named in -NewFiles' {
        $root = New-FakeInstall
        $result = Invoke-Restore -Root $root -PreviousVersion '0.1.0' -NewFiles 'windivert.dll'
        Assert-True ($result.Exit -ne 0) 'foreign -NewFiles entry must fail the restore'
        Assert-True ($result.Output -match 'not an AdaptiveDPI artifact') "expected artifact rejection: $($result.Output)"
        Assert-Equal 'new cli' (Get-FileText $root 'adpi-cli.exe') 'validation must happen before any file is touched'
        Assert-Equal 'foreign driver copy' (Get-FileText $root 'windivert.dll') 'foreign file must survive the rejection'
    }

    Assert-Case 'refuses a path-like -NewFiles entry' {
        $root = New-FakeInstall
        $result = Invoke-Restore -Root $root -PreviousVersion '0.1.0' -NewFiles '..\evil.exe'
        Assert-True ($result.Exit -ne 0) 'path-like -NewFiles entry must fail the restore'
        Assert-True ($result.Output -match 'path-like') "expected path rejection: $($result.Output)"
        Assert-Equal 'new cli' (Get-FileText $root 'adpi-cli.exe') 'nothing may be restored after a rejected name'
    }

    Assert-Case 'refuses to guess the previous version' {
        $root = New-FakeInstall
        $result = Invoke-Restore -Root $root
        Assert-True ($result.Exit -ne 0) 'missing previous version must fail the restore'
        Assert-True ($result.Output -match 'Previous version is unknown') "expected version rejection: $($result.Output)"
        Assert-Equal 'new cli' (Get-FileText $root 'adpi-cli.exe') 'no file may change without a known previous version'
    }

    Assert-Case 'uses a differing install.json version as the previous version' {
        $root = New-FakeInstall
        Set-File $root 'install.json' '{"version":"0.1.0","channel":"stable"}'
        $result = Invoke-Restore -Root $root
        Assert-Equal 0 $result.Exit "restore should succeed: $($result.Output)"
        Assert-Equal 'old cli' (Get-FileText $root 'adpi-cli.exe') 'recorded file must be restored'
        Assert-True ($result.Output -match 'already records 0.1.0') 'the reused state version must be reported'
    }

    Assert-Case 'dry run changes nothing' {
        $root = New-FakeInstall
        $result = Invoke-Restore -Root $root -PreviousVersion '0.1.0' -NewFiles 'strategies.toml' -DryRun
        Assert-Equal 0 $result.Exit "dry run should succeed: $($result.Output)"
        Assert-Equal 'new cli' (Get-FileText $root 'adpi-cli.exe') 'dry run must not restore'
        Assert-Equal 'new strategies' (Get-FileText $root 'strategies.toml') 'dry run must not delete'
        $state = Get-Content -LiteralPath (Join-Path $root 'install.json') -Raw | ConvertFrom-Json
        Assert-Equal '0.2.0' $state.version 'dry run must not rewrite install.json'
    }

    Assert-Case 'refuses a tampered backup directory' {
        $root = New-FakeInstall
        Set-File (Join-Path (Join-Path $root '.update-backup') '0.2.0') 'windivert.sys' 'driver'
        $result = Invoke-Restore -Root $root -PreviousVersion '0.1.0'
        Assert-True ($result.Exit -ne 0) 'foreign backup entry must fail the restore'
        Assert-True ($result.Output -match 'not an AdaptiveDPI artifact') "expected backup rejection: $($result.Output)"
        Assert-Equal 'new cli' (Get-FileText $root 'adpi-cli.exe') 'tampered backup must not be applied'
    }

    Assert-Case 'refuses to run while the updater lock exists' {
        $root = New-FakeInstall
        Set-File $root '.update.lock' 'pid=1234'
        $result = Invoke-Restore -Root $root -PreviousVersion '0.1.0'
        Assert-True ($result.Exit -ne 0) 'lock file must fail the restore'
        Assert-True ($result.Output -match 'Update lock present') "expected lock rejection: $($result.Output)"
    }

    Assert-Case 'restores a name listed in -NewFiles when the backup recorded it' {
        $root = New-FakeInstall
        $result = Invoke-Restore -Root $root -PreviousVersion '0.1.0' -NewFiles 'adpi-cli.exe', 'strategies.toml'
        Assert-Equal 0 $result.Exit "restore should succeed: $($result.Output)"
        Assert-True ($result.Output -match 'Not deleting adpi-cli.exe') 'a recorded name must be reported as restored, not deleted'
        Assert-Equal 'old cli' (Get-FileText $root 'adpi-cli.exe') 'recorded name in -NewFiles must be restored'
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $root 'strategies.toml'))) 'the genuinely new file must still be deleted'
    }

    Assert-Case 'missing backup version fails without changing anything' {
        $root = New-FakeInstall
        $result = Invoke-Restore -Root $root -PreviousVersion '0.1.0' -BackupVersion '9.9.9'
        Assert-True ($result.Exit -ne 0) 'a missing backup version must fail the restore'
        Assert-True ($result.Output -match 'No backup for target version 9.9.9') "expected a missing-backup error: $($result.Output)"
        Assert-Equal 'new cli' (Get-FileText $root 'adpi-cli.exe') 'no file may change when the backup is missing'
        $state = Get-Content -LiteralPath (Join-Path $root 'install.json') -Raw | ConvertFrom-Json
        Assert-Equal '0.2.0' $state.version 'install.json must stay untouched when the backup is missing'
    }

    Assert-Case 'empty backup with explicit -NewFiles removes only those files' {
        $root = New-FakeInstall
        $backup = Join-Path (Join-Path $root '.update-backup') '0.2.0'
        Get-ChildItem -LiteralPath $backup -File | Remove-Item -Force
        $result = Invoke-Restore -Root $root -PreviousVersion '0.1.0' -NewFiles 'strategies.toml'
        Assert-Equal 0 $result.Exit "an empty backup with -NewFiles should succeed: $($result.Output)"
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $root 'strategies.toml'))) 'the newly installed file must be deleted'
        Assert-Equal 'new cli' (Get-FileText $root 'adpi-cli.exe') 'no recorded file exists to restore, so the live file must stay'
        Assert-Equal 'pre-existing but not backed up' (Get-FileText $root 'domains.toml') 'unrecorded own file must survive'
        Assert-Equal 'foreign driver copy' (Get-FileText $root 'windivert.dll') 'foreign file must survive'
        $state = Get-Content -LiteralPath (Join-Path $root 'install.json') -Raw | ConvertFrom-Json
        Assert-Equal '0.1.0' $state.version 'install.json must still be restored to the previous version'
    }

    Assert-Case 'empty backup without -NewFiles fails closed' {
        $root = New-FakeInstall
        $backup = Join-Path (Join-Path $root '.update-backup') '0.2.0'
        Get-ChildItem -LiteralPath $backup -File | Remove-Item -Force
        $result = Invoke-Restore -Root $root -PreviousVersion '0.1.0'
        Assert-True ($result.Exit -ne 0) 'an empty backup without -NewFiles must fail'
        Assert-True ($result.Output -match 'no recorded files') "expected an empty-backup error: $($result.Output)"
        Assert-Equal 'new cli' (Get-FileText $root 'adpi-cli.exe') 'nothing may change when the rollback is refused'
        $state = Get-Content -LiteralPath (Join-Path $root 'install.json') -Raw | ConvertFrom-Json
        Assert-Equal '0.2.0' $state.version 'install.json must stay untouched when the rollback is refused'
    }

    Write-Output "rollback restore tests: $($script:passed) passed, $($script:failed) failed"
    if ($script:failed -gt 0) {
        exit 1
    }
}
finally {
    foreach ($root in $script:roots) {
        if (Test-Path -LiteralPath $root) {
            Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
