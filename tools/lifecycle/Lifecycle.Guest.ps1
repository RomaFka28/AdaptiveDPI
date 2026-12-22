[CmdletBinding()]
param(
    [Parameter(Mandatory)][guid]$VmId,
    [Parameter(Mandatory)][guid]$RunId,
    [Parameter(Mandatory)][ValidateSet('Init', 'Snapshot', 'Install', 'Remove', 'Ready', 'Customize', 'CheckConfig', 'Reboot', 'Boot')][string]$Action,
    [string]$Slot,
    [string]$Version,
    [string]$Sha256,
    [int]$TimeoutSeconds = 120,
    [string]$ExpectedStartup
)

$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
$computer = Get-CimInstance Win32_ComputerSystem
if ($Host.Name -ne 'ServerRemoteHost' -or
    !$identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
    $computer.Manufacturer -ne 'Microsoft Corporation' -or $computer.Model -ne 'Virtual Machine') {
    throw 'ADPI_GUEST_GUARD'
}
$marker = Join-Path $env:SystemRoot 'AdaptiveDPI-Lifecycle-VM.txt'
if (!(Test-Path -LiteralPath $marker -PathType Leaf) -or
    (Get-Content -LiteralPath $marker -Raw).Trim() -ne $VmId.ToString()) {
    throw 'ADPI_GUEST_MARKER'
}

$suffix = [string][char]0x0442 + [char]0x0435 + [char]0x0441 + [char]0x0442
$run = Join-Path $env:ProgramFiles "AdaptiveDPI Lifecycle $suffix $RunId"
$bin = Join-Path $env:ProgramFiles 'AdaptiveDPI'
$data = Join-Path $env:ProgramData 'AdaptiveDPI'
$serviceDir = Join-Path $bin 'service'
$cli = Join-Path $serviceDir 'adpi-cli.exe'
$setupCopy = Join-Path $bin 'adpi-setup.exe'
$uninstallKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AdaptiveDPI'
$logKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\AdaptiveDPI'
$scmKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\AdaptiveDPI'
$configFiles = @('service.toml', 'strategies.toml', 'domains.toml')
$logName = '{0}-{1}' -f $Action, [guid]::NewGuid().ToString('N')

function Invoke-GuestProcess([string]$File, [string[]]$Arguments) {
    Invoke-LifecycleProcess $File $Arguments $run $logName ($TimeoutSeconds * 1000)
}

function Get-ConfigHashes {
    $hashes = [ordered]@{}
    foreach ($name in $configFiles) { $hashes[$name] = (Get-FileHash -LiteralPath (Join-Path $data $name)).Hash }
    $activePath = Join-Path $data 'active.toml'
    if (Test-Path -LiteralPath $activePath -PathType Leaf) {
        $activeText = Get-Content -LiteralPath $activePath -Raw -Encoding UTF8
        $match = [regex]::Match($activeText, '(?m)^\s*batch_size\s*=\s*(\d+)\s*$')
        $hashes['active_batch_size'] = if ($match.Success) { $match.Groups[1].Value } else { '' }
    } else {
        $hashes['active_batch_size'] = ''
    }
    [pscustomobject]$hashes
}

function Get-TreeEntries([string]$Root) {
    $item = Get-Item -LiteralPath $Root -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'ADPI_SNAPSHOT_REPARSE_POINT' }
    if (!$item.PSIsContainer) { return }
    foreach ($child in Get-ChildItem -LiteralPath $Root -Force) {
        $child.FullName
        if ($child.PSIsContainer) { Get-TreeEntries $child.FullName }
    }
}

function Get-SharedResources {
    $hostsHash = (Get-FileHash -LiteralPath (Join-Path $env:SystemRoot 'System32\drivers\etc\hosts')).Hash
    "hosts:$hostsHash"
    Get-SharedHash dns @(Get-DnsClientServerAddress | Sort-Object InterfaceAlias, AddressFamily |
        Select-Object InterfaceAlias, AddressFamily, ServerAddresses)
    Get-SharedHash proxy @(foreach ($path in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections')) {
        if (Test-Path -LiteralPath $path) {
            Get-ItemProperty -LiteralPath $path | Select-Object ProxyEnable, ProxyServer, ProxyOverride, AutoConfigURL, WinHttpSettings
        } else { 'absent' }
    })
    Get-SharedHash routes @(Get-NetRoute -PolicyStore PersistentStore |
        Sort-Object InterfaceAlias, DestinationPrefix, NextHop, RouteMetric |
        Select-Object InterfaceAlias, DestinationPrefix, NextHop, RouteMetric)
    Get-SharedHash firewall @(
        Get-NetFirewallProfile -PolicyStore PersistentStore | Sort-Object Name |
            Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction, AllowInboundRules, AllowLocalFirewallRules
        foreach ($rule in @(Get-NetFirewallRule -PolicyStore PersistentStore | Sort-Object Name)) {
            $address = @(Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $rule)
            $port = @(Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule)
            $application = @(Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $rule)
            ConvertTo-LifecycleFirewallRule $rule $address $port $application
        }
    )
}

function Get-ValidatedShortcut([string]$Path, [string]$Role, [string]$ExpectedArguments) {
    if (!(Test-Path -LiteralPath $Path)) { return }
    Assert-LifecycleShortcutLeaf (Get-Item -LiteralPath $Path -Force)
    $shell = New-Object -ComObject WScript.Shell
    try {
        $shortcut = $shell.CreateShortcut($Path)
        try {
            Assert-LifecycleShortcutTarget $shortcut $setupCopy $ExpectedArguments
        } finally {
            if ($shortcut) { [Runtime.InteropServices.Marshal]::ReleaseComObject($shortcut) | Out-Null }
        }
    } finally { [Runtime.InteropServices.Marshal]::ReleaseComObject($shell) | Out-Null }
    "shortcut:$Role"
}

function Get-Snapshot {
    $startMenu = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'AdaptiveDPI'
    $desktopLink = Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) 'AdaptiveDPI.lnk'
    $uninstallLink = -join (@(0x0423, 0x0434, 0x0430, 0x043b, 0x0438, 0x0442, 0x044c) | ForEach-Object { [char]$_ })
    $owned = @(
        foreach ($item in @{
            install = $bin; data = $data; uninstall = $uninstallKey; eventSource = $logKey
            service = $scmKey
            startMenu = $startMenu
            desktop = $desktopLink
        }.GetEnumerator()) {
            if (Test-Path -LiteralPath $item.Value) {
                "present:$($item.Key)"
                if ($item.Key -in @('install', 'data', 'startMenu')) {
                    Get-TreeEntries $item.Value | ForEach-Object {
                        "file:$($item.Key):$($_.Substring($item.Value.Length + 1))"
                    }
                }
            }
        }
        Get-ValidatedShortcut $desktopLink desktop ''
        Get-ValidatedShortcut (Join-Path $startMenu 'AdaptiveDPI.lnk') launch ''
        Get-ValidatedShortcut (Join-Path $startMenu "$uninstallLink AdaptiveDPI.lnk") uninstall '--uninstall'
        Get-CimInstance Win32_SystemDriver | Where-Object { $_.Name -match '^WinDivert' } | ForEach-Object {
            "driver:$($_.Name):$($_.State):$($_.StartMode)"
        }
        Get-CimInstance Win32_Process | Where-Object { $_.Name -match '^(adpi-(cli|service|setup|window)|AdaptiveDPI-Setup)\.exe$' } |
            ForEach-Object { "process:$($_.Name):$($_.ProcessId)" }
        Get-ChildItem -LiteralPath $env:ProgramFiles -Force -Filter '.adpi-setup-*' | ForEach-Object {
            "staging:$($_.Name)"
            Get-TreeEntries $_.FullName | ForEach-Object {
                "staging:$($_.Substring($env:ProgramFiles.Length + 1))"
            }
        }
    )
    $pending = @((Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager').PendingFileRenameOperations)
    $other = @()
    $deferred = @(
        for ($i = 0; $i -lt $pending.Count; $i += 2) {
            if (!$pending[$i]) { continue }
            $from = ([string]$pending[$i]) -replace '^\\\?\?\\', ''
            $to = $pending[$i + 1]
            if (!$to -and $from -match ('^' + [regex]::Escape($env:ProgramFiles) + '\\(?:AdaptiveDPI(?:\\adpi-setup\.exe)?|\.adpi-setup-uninstall-\d+-\d+(?:\\adpi-setup\.exe\.old-\d+)?)$')) {
                $relative = $from.Substring($env:ProgramFiles.Length + 1)
                $name = "setup-$relative"
                "pending:$name"
                $owned = @($owned | Where-Object {
                    if ($relative -eq 'AdaptiveDPI') { return $_ -ne 'present:install' }
                    if ($relative -eq 'AdaptiveDPI\adpi-setup.exe') { return $_ -ne 'file:install:adpi-setup.exe' }
                    $_ -ne "staging:$relative"
                })
                if (Test-Path -LiteralPath $from) { $owned += "deferred:$name" }
            } else {
                $other += $pending[$i], $to
            }
        }
    )
    [pscustomobject]@{
        owned = @($owned | Sort-Object)
        shared = @(Get-SharedResources)
        # Compare as an ordered value, retaining pair boundaries without putting raw system paths in the report.
        pending = @(
            $deferred
            if ($other.Count) {
                $sha = [Security.Cryptography.SHA256]::Create()
                try {
                    $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $other -Compress))
                    'queue:' + [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '')
                } finally { $sha.Dispose() }
            }
        )
    }
}

if ($Action -eq 'Init') {
    if (Test-Path -LiteralPath $run) { throw 'ADPI_RUN_ALREADY_EXISTS' }
    $os = Get-CimInstance Win32_OperatingSystem
    New-Item -ItemType Directory -Path $run | Out-Null
    Set-Content -LiteralPath (Join-Path $run 'run-id') -Value $RunId -Encoding Ascii
    return [pscustomobject]@{
        path = $run; windowsVersion = $os.Version; windowsBuild = $os.BuildNumber
        architecture = $env:PROCESSOR_ARCHITECTURE
    }
}

if (!(Test-Path -LiteralPath (Join-Path $run 'run-id') -PathType Leaf) -or
    (Get-Content -LiteralPath (Join-Path $run 'run-id') -Raw).Trim() -ne $RunId.ToString()) {
    throw 'ADPI_RUN_MARKER'
}

switch ($Action) {
    'Snapshot' { Get-Snapshot }
    'Install' {
        if ($Slot -notin @('Previous', 'Candidate')) { throw 'ADPI_BAD_SLOT' }
        $exe = Join-Path $run "$Slot\AdaptiveDPI-Setup.exe"
        if ((Get-FileHash -LiteralPath $exe).Hash -ne $Sha256) { throw 'ADPI_GUEST_HASH_MISMATCH' }
        Invoke-GuestProcess $exe @('--no-pause') | Out-Null
    }
    'Ready' {
        $service = Get-CimInstance Win32_Service -Filter "Name='AdaptiveDPI'"
        $startup = Get-ItemProperty -LiteralPath $scmKey -ErrorAction SilentlyContinue
        $startupMode = Assert-LifecycleStartup $service ($startup.DelayedAutoStart -eq 1) $ExpectedStartup -BeforeStart:($Slot -eq 'AfterReboot')
        if ($Slot -eq 'AfterReboot' -and $service.StartMode -eq 'Manual') {
            Start-Service -Name 'AdaptiveDPI'
        }
        $deadline = [datetime]::UtcNow.AddSeconds($TimeoutSeconds)
        do {
            Start-Sleep -Seconds 2
            $service = Get-CimInstance Win32_Service -Filter "Name='AdaptiveDPI'"
        } while ($service.State -ne 'Running' -and [datetime]::UtcNow -lt $deadline)
        if ($service.State -ne 'Running') { throw 'ADPI_SCM_NOT_RUNNING' }
        $expectedExe = Join-Path $bin 'adpi-service.exe'
        $image = Get-CimInstance Win32_Process -Filter "Name='adpi-service.exe'"
        if (@($image).Count -ne 1 -or $image.ProcessId -ne $service.ProcessId -or
            $image.ExecutablePath -ne $expectedExe) { throw 'ADPI_UNEXPECTED_SERVICE_IMAGE' }
        foreach ($file in @($setupCopy, $cli, $expectedExe, (Join-Path $bin 'WinDivert.dll'), (Join-Path $bin 'WinDivert64.sys'),
            (Join-Path $data 'install.json'), (Join-Path $data 'windivert.json'), (Join-Path $data 'owner.sid'))) {
            if (!(Test-Path -LiteralPath $file -PathType Leaf)) { throw 'ADPI_MISSING_INSTALLED_FILE' }
        }
        if ((Get-ItemProperty -LiteralPath $uninstallKey).DisplayVersion -cne $Version) { throw 'ADPI_DISPLAY_VERSION' }
        if ((Get-FileHash -LiteralPath $setupCopy).Hash -ne $Sha256) { throw 'ADPI_INSTALLED_HASH' }
        $status = Invoke-GuestProcess $cli @('status', '--json') | ConvertFrom-Json
        $startup = Get-ItemProperty -LiteralPath $scmKey
        Assert-LifecycleStartup $service ($startup.DelayedAutoStart -eq 1) $startupMode | Out-Null
        [pscustomobject]@{
            state = $status.state; pipeline = $status.pipeline; fatal = $status.fatal; version = $status.version
            windivert = $status.windivert; metrics = @{ driver_composition = $status.metrics.driver_composition }; applied = $status.applied
            processId = $service.ProcessId; startMode = $service.StartMode
            delayedAutoStart = $startup.DelayedAutoStart -eq 1
            startupMode = $startupMode
            bootUtc = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
        }
    }
    'Customize' {
        $configDir = Join-Path $run 'test-config'
        New-Item -ItemType Directory -Path $configDir -Force | Out-Null
        foreach ($file in $configFiles) { Copy-Item -LiteralPath (Join-Path $data $file) -Destination $configDir }
        $serviceToml = Join-Path $configDir 'service.toml'
        $toml = Get-Content -LiteralPath $serviceToml -Raw -Encoding UTF8
        $pattern = '(?m)^([ \t]*batch_size[ \t]*=[ \t]*)64([ \t]*\r?)$'
        if ([regex]::Matches($toml, $pattern).Count -ne 1) { throw 'ADPI_FIXTURE_SCHEMA_CHANGED' }
        [IO.File]::WriteAllText($serviceToml, ($toml -replace $pattern, '${1}37$2'))
        Invoke-GuestProcess $cli @('config', 'apply', ('"' + $configDir + '"'), '--json') | Out-Null
        $saved = Get-Content -LiteralPath (Join-Path $data 'active.toml') -Raw -Encoding UTF8
        if ($saved -notmatch '(?m)^\s*batch_size\s*=\s*37\s*$') { throw 'ADPI_FIXTURE_NOT_SAVED' }
        Get-ConfigHashes
    }
    'CheckConfig' { Get-ConfigHashes }
    'Remove' { Invoke-GuestProcess $setupCopy @('--uninstall', '--no-pause') | Out-Null }
    'Reboot' {
        Invoke-GuestProcess (Join-Path $env:SystemRoot 'System32\shutdown.exe') @('/r', '/t', '5', '/d', 'p:0:0') | Out-Null
        (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
    }
    'Boot' { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o') }
}
