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
        if ($Baseline.$scope -isnot [System.Collections.IList] -or
            $Current.$scope -isnot [System.Collections.IList]) {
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
function Invoke-LifecycleWorker([string]$Path, $Request, [int]$TimeoutMilliseconds,
    [string]$Executable = (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe')) {
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $Executable
    $info.Arguments = '-NoLogo -NoProfile -NonInteractive -File "' + $Path + '"'
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($info)
    try {
        # PSCredential serialization stays on redirected stdin. DPAPI uses the same host user in both processes.
        $xml = [System.Management.Automation.PSSerializer]::Serialize($Request, 7)
        $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($xml))
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $inputWrite = $process.StandardInput.WriteLineAsync($encoded)
        if (!$inputWrite.Wait($TimeoutMilliseconds) -or
            !$process.WaitForExit([Math]::Max(0, $TimeoutMilliseconds - [int]$timer.ElapsedMilliseconds))) {
            throw 'ADPI_GUEST_TRANSPORT_TIMEOUT'
        }
        if (!$output.Wait(500) -or !$errors.Wait(500) -or $process.ExitCode -ne 0 -or !$output.Result.Trim()) {
            throw 'ADPI_GUEST_WORKER_FAILED'
        }
        $resultXml = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($output.Result.Trim()))
        $result = [System.Management.Automation.PSSerializer]::Deserialize($resultXml)
        if (!$result.ok) {
            if ($errors.Result.Trim()) { Write-Verbose $errors.Result.Trim() }
            throw $result.code
        }
        $result.data
    } finally {
        if (!$process.HasExited) { $process.Kill() }
        $process.Dispose()
    }
}

function Assert-LifecycleProcess([bool]$Completed, [int]$ExitCode) {
    if (!$Completed) { throw 'ADPI_PROCESS_TIMEOUT' }
    if ($ExitCode -ne 0) { throw "ADPI_PROCESS_EXIT_$ExitCode" }
}

function Invoke-LifecycleProcess([string]$File, [string[]]$Arguments, [string]$WorkingDirectory,
    [string]$LogName, [int]$TimeoutMilliseconds) {
    $stdout = Join-Path $WorkingDirectory "$LogName.out.txt"
    $stderr = Join-Path $WorkingDirectory "$LogName.err.txt"
    $process = Start-Process -FilePath $File -ArgumentList $Arguments -WorkingDirectory $WorkingDirectory `
        -WindowStyle Hidden -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    try {
        # Windows PowerShell may lose the exit code of a quickly exiting process unless its handle is opened.
        $null = $process.Handle
        if (!$process.WaitForExit($TimeoutMilliseconds)) {
            if (!$process.HasExited) { $process.Kill() }
            Assert-LifecycleProcess $false 0
        }
        $exitCode = $process.ExitCode
        if ($null -eq $exitCode) { throw 'ADPI_PROCESS_EXIT_UNKNOWN' }
        Assert-LifecycleProcess $true $exitCode
        Get-Content -LiteralPath $stdout -Raw
    } finally { $process.Dispose() }
}

function Assert-LifecycleStartup($Service, [bool]$Delayed, [string]$Expected, [switch]$BeforeStart) {
    if (!$Service -or $Service.StartName -ne 'LocalSystem' -or
        $Service.StartMode -notin @('Manual', 'Auto') -or ($Service.StartMode -eq 'Manual' -and $Delayed)) {
        throw 'ADPI_SERVICE_REGISTRATION'
    }
    $startup = "$($Service.StartMode):$Delayed"
    if ($Expected -and $startup -cne $Expected) { throw 'ADPI_STARTUP_MODE_CHANGED' }
    if ($BeforeStart -and $Service.StartMode -eq 'Manual' -and
        ($Service.State -ne 'Stopped' -or $Service.ProcessId -ne 0)) { throw 'ADPI_DEMAND_UNEXPECTED_AUTOSTART' }
    $startup
}

function Select-LifecycleSnapshot($Snapshot) {
    foreach ($name in @('owned', 'shared', 'pending')) {
        if ($Snapshot.$name -isnot [System.Collections.IList]) { throw 'ADPI_SNAPSHOT_UNKNOWN' }
    }
    foreach ($key in @('hosts', 'dns', 'proxy', 'routes', 'firewall')) {
        if (@($Snapshot.shared -cmatch ("^" + $key + ':[A-F0-9]{64}$')).Count -ne 1) {
            throw 'ADPI_SNAPSHOT_UNKNOWN'
        }
    }
    $Snapshot | Select-Object owned, shared, pending
}

function Assert-LifecycleInstalled($Snapshot) {
    foreach ($resource in @('present:install', 'present:data', 'present:uninstall', 'present:eventSource',
        'present:service', 'present:startMenu', 'present:desktop', 'file:startMenu:AdaptiveDPI.lnk',
        'shortcut:desktop', 'shortcut:launch', 'shortcut:uninstall', 'file:data:install.json',
        'file:data:owner.sid', 'file:data:windivert.json')) {
        if ($resource -cnotin $Snapshot.owned) { throw 'ADPI_INSTALLED_RESOURCE_MISSING' }
    }
}

function Assert-LifecycleShortcutLeaf($Item) {
    if (!$Item -or $Item.PSIsContainer -ne $false -or
        $Item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'ADPI_SHORTCUT_NOT_LEAF' }
}

function Assert-LifecycleShortcutTarget($Shortcut, [string]$ExpectedTarget, [string]$ExpectedArguments) {
    if (![string]::Equals($Shortcut.TargetPath, $ExpectedTarget, [StringComparison]::OrdinalIgnoreCase) -or
        $Shortcut.Arguments -isnot [string] -or $Shortcut.Arguments -cne $ExpectedArguments) {
        throw 'ADPI_SHORTCUT_TARGET_MISMATCH'
    }
}

function Assert-LifecycleSnapshotStage([string]$Stage, $Baseline, $Snapshot) {
    if ($Stage -in @('Installed', 'Upgraded', 'Rebooted', 'SameVersion', 'Reinstalled')) {
        Assert-LifecycleInstalled $Snapshot
        $change = Compare-Object -ReferenceObject $Baseline.shared -DifferenceObject $Snapshot.shared -CaseSensitive
        if ($change) { throw 'ADPI_SHARED_RESOURCE_CHANGED' }
    }
}

function ConvertTo-LifecycleFirewallRule($Rule, [object[]]$Address, [object[]]$Port, [object[]]$Application) {
    if ($Address.Count -ne 1 -or $Port.Count -ne 1 -or $Application.Count -ne 1 -or
        !$Address[0] -or !$Port[0] -or !$Application[0]) {
        throw 'ADPI_FIREWALL_FILTER_UNKNOWN'
    }
    [pscustomobject]@{
        rule = $Rule | Select-Object Name, Enabled, Profile, Direction, Action
        address = $Address[0] | Select-Object LocalAddress, RemoteAddress
        port = $Port[0] | Select-Object Protocol, LocalPort, RemotePort, IcmpType, DynamicTarget
        application = $Application[0] | Select-Object Program, Package, PolicyAppId
    }
}

function Get-SharedHash([string]$Category, [object[]]$Values) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $json = ConvertTo-Json -InputObject $Values -Depth 6 -Compress
        $digest = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($json))).Replace('-', '')
        "${Category}:$digest"
    } finally { $sha.Dispose() }
}
