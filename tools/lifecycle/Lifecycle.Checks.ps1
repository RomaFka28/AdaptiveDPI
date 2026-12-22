function Assert-LifecycleReady($Status, [string]$Version) {
    if ($Status.version -cne $Version -or $Status.state -cne 'running' -or
        $Status.pipeline -cne 'attached' -or $Status.windivert -cne 'loaded' -or
        $Status.fatal -isnot [bool] -or $Status.fatal -or
        $Status.metrics.driver_composition -isnot [bool] -or !$Status.metrics.driver_composition -or
        $Status.applied -isnot [bool] -or !$Status.applied) {
        throw 'ADPI_NOT_READY'
    }
}

function Assert-LifecycleConfig($Expected, $Current) {
    foreach ($name in @('service.toml', 'domains.toml', 'strategies.toml')) {
        if (!$Current.$name -or $Current.$name -cne $Expected.$name) { throw 'ADPI_CONFIG_CHANGED' }
    }
}

function Assert-LifecycleBoot([string]$Before, [string]$After) {
    if ([datetimeoffset]::Parse($After) -le [datetimeoffset]::Parse($Before)) {
        throw 'ADPI_BOOT_UNCHANGED'
    }
}

function Compare-LifecycleSnapshot($Baseline, $Current, [string]$Stage, $Installed) {
    foreach ($scope in @('owned', 'shared', 'pending')) {
        if ($null -eq $Baseline.PSObject.Properties[$scope] -or
            $null -eq $Current.PSObject.Properties[$scope]) {
            [pscustomobject]@{ classification = 'UNKNOWN'; resource = $scope }
            continue
        }
        $original = @($Baseline.$scope | Where-Object { $null -ne $_ })
        $currentItems = @($Current.$scope | Where-Object { $null -ne $_ })
        $installedItems = @($Installed.$scope | Where-Object { $null -ne $_ })
        if ($Stage -in @('Removed', 'RemovedAgain', 'Final')) {
            foreach ($item in $installedItems) {
                if ($item -cnotin $currentItems -and $item -cnotin $original) {
                    [pscustomobject]@{ classification = 'RESTORED'; resource = $item }
                }
            }
        }
        foreach ($item in @($original + $currentItems | Sort-Object -Unique)) {
            $existsBefore = $item -cin $original
            $existsNow = $item -cin $currentItems
            $classification = 'UNEXPECTED'
            if ($existsBefore -and $existsNow) {
                $classification = 'PRESERVED'
                if ($Installed -and $item -cnotin $installedItems) { $classification = 'RESTORED' }
            }
            if (!$existsBefore -and $scope -eq 'owned' -and $Stage -in @('Installed', 'Upgraded', 'Rebooted', 'Reinstalled', 'SameVersion')) {
                $classification = 'EXPECTED'
            }
            if (!$existsBefore -and $Stage -in @('Removed', 'RemovedAgain')) {
                if ($scope -eq 'pending' -and $item -match '^pending:setup-') {
                    $classification = 'EXPECTED'
                }
                if ($scope -eq 'owned' -and $item -match '^deferred:' -and
                    ('pending:' + $item.Substring(9)) -cin $Current.pending) {
                    $classification = 'EXPECTED'
                }
            }
            [pscustomobject]@{ classification = $classification; resource = $item }
        }
    }
}
