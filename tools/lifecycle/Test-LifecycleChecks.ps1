[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Lifecycle.Checks.ps1')

function Assert-Rejected([scriptblock]$Operation, [string]$ExpectedCode) {
    try { & $Operation } catch {
        if ($_.Exception.Message -ceq $ExpectedCode) { return }
        throw
    }
    throw "Mutation escaped detection: $ExpectedCode"
}

$statusJson = '{"state":"running","version":"1.1.3","pipeline":"attached","windivert":"loaded","fatal":false,"applied":true,"metrics":{"driver_composition":true}}'
Assert-LifecycleReady (ConvertFrom-Json $statusJson) '1.1.3'
foreach ($change in @(
    @('"attached"', '"not_attached"'),
    @('"loaded"', '"not_loaded"'),
    @('"fatal":false', '"fatal":true'),
    @('"fatal":false', '"fatal":"false"'),
    @('"1.1.3"', '"1.1.2"'),
    @('"applied":true', '"applied":false'),
    @('"driver_composition":true', '"driver_composition":false')
)) {
    $changed = $statusJson.Replace($change[0], $change[1]) | ConvertFrom-Json
    Assert-Rejected { Assert-LifecycleReady $changed '1.1.3' } 'ADPI_NOT_READY'
}

$config = [pscustomobject]@{ 'service.toml' = 'A'; 'domains.toml' = 'B'; 'strategies.toml' = 'C' }
Assert-LifecycleConfig $config $config
$changedConfig = [pscustomobject]@{ 'service.toml' = 'D'; 'domains.toml' = 'B'; 'strategies.toml' = 'C' }
Assert-Rejected { Assert-LifecycleConfig $config $changedConfig } 'ADPI_CONFIG_CHANGED'
$before = '2026-01-03T02:10:01.0000000Z'
Assert-LifecycleBoot $before '2026-01-03T03:12:01.0000000Z'
Assert-Rejected { Assert-LifecycleBoot $before $before } 'ADPI_BOOT_UNCHANGED'
Assert-Rejected { Assert-LifecycleBoot $before '2026-01-03T01:10:01.0000000Z' } 'ADPI_BOOT_UNCHANGED'

$baseline = [pscustomobject]@{ owned = @(); shared = @('hosts:original'); pending = @() }
$present = [pscustomobject]@{ owned = @('present:service'); shared = @('hosts:original'); pending = @() }
if ((Compare-LifecycleSnapshot $baseline $present Final).classification -cnotcontains 'UNEXPECTED') {
    throw 'Mutation escaped detection: service residue'
}
if ((Compare-LifecycleSnapshot $baseline $baseline Final $present).classification -cnotcontains 'RESTORED') {
    throw 'Restored resource not classified'
}
$missing = [pscustomobject]@{ owned = @(); pending = @() }
if ((Compare-LifecycleSnapshot $baseline $missing Final).classification -cnotcontains 'UNKNOWN') {
    throw 'Mutation escaped detection: unavailable snapshot category'
}
Assert-Rejected { Select-LifecycleSnapshot $missing } 'ADPI_SNAPSHOT_UNKNOWN'
$nullCategory = [pscustomobject]@{ owned = @(); shared = $null; pending = @() }
Assert-Rejected { Select-LifecycleSnapshot $nullCategory } 'ADPI_SNAPSHOT_UNKNOWN'
$shared = @('hosts', 'dns', 'proxy', 'routes', 'firewall' | ForEach-Object { "$_$(':' + ('A' * 64))" })
$installed = [pscustomobject]@{
    owned = @('present:install', 'present:data', 'present:uninstall', 'present:eventSource',
        'present:service', 'present:startMenu', 'present:desktop', 'file:startMenu:AdaptiveDPI.lnk',
        'shortcut:desktop', 'shortcut:launch', 'shortcut:uninstall', 'file:data:install.json',
        'file:data:owner.sid', 'file:data:windivert.json')
    shared = $shared
    pending = @()
}
Assert-LifecycleInstalled (Select-LifecycleSnapshot $installed)
foreach ($resource in @('present:eventSource', 'shortcut:desktop', 'shortcut:launch', 'shortcut:uninstall', 'present:service')) {
    $changed = $installed | Select-Object owned, shared, pending
    $changed.owned = @($changed.owned | Where-Object { $_ -ne $resource })
    Assert-Rejected { Assert-LifecycleInstalled (Select-LifecycleSnapshot $changed) } 'ADPI_INSTALLED_RESOURCE_MISSING'
}
$shortcutFile = [pscustomobject]@{ PSIsContainer = $false; Attributes = [IO.FileAttributes]::Archive }
Assert-LifecycleShortcutLeaf $shortcutFile
$shortcutFile.Attributes = [IO.FileAttributes]::ReparsePoint
Assert-Rejected { Assert-LifecycleShortcutLeaf $shortcutFile } 'ADPI_SHORTCUT_NOT_LEAF'
$shortcutFile.Attributes = [IO.FileAttributes]::Directory
$shortcutFile.PSIsContainer = $true
Assert-Rejected { Assert-LifecycleShortcutLeaf $shortcutFile } 'ADPI_SHORTCUT_NOT_LEAF'
$setupPath = 'C:\Program Files\AdaptiveDPI\adpi-setup.exe'
$link = [pscustomobject]@{ TargetPath = $setupPath.ToUpperInvariant(); Arguments = '' }
Assert-LifecycleShortcutTarget $link $setupPath ''
Assert-Rejected { Assert-LifecycleShortcutTarget $link $setupPath '--uninstall' } 'ADPI_SHORTCUT_TARGET_MISMATCH'
$link.Arguments = '--uninstall'
Assert-LifecycleShortcutTarget $link $setupPath '--uninstall'
$link.TargetPath = 'C:\Elsewhere\adpi-setup.exe'
Assert-Rejected { Assert-LifecycleShortcutTarget $link $setupPath '--uninstall' } 'ADPI_SHORTCUT_TARGET_MISMATCH'
$changed = $installed | Select-Object owned, shared, pending
$changed.shared = @($changed.shared | Where-Object { $_ -notlike 'routes:*' })
Assert-Rejected { Select-LifecycleSnapshot $changed } 'ADPI_SNAPSHOT_UNKNOWN'
$changed.shared = @($changed.shared + ('routes:' + ('B' * 64)))
if ((Compare-LifecycleSnapshot $installed (Select-LifecycleSnapshot $changed) Final).classification -cnotcontains 'UNEXPECTED') {
    throw 'Mutation escaped detection: persistent routes changed'
}
foreach ($stage in @('Installed', 'Upgraded', 'Rebooted', 'SameVersion', 'Reinstalled')) {
    Assert-LifecycleSnapshotStage $stage $installed $installed
    Assert-Rejected { Assert-LifecycleSnapshotStage $stage $installed $changed } 'ADPI_SHARED_RESOURCE_CHANGED'
}

$rule = [pscustomobject]@{ Name = 'fixture'; Enabled = 'True'; Profile = 'Any'; Direction = 'Inbound'; Action = 'Block' }
$address = [pscustomobject]@{ LocalAddress = 'Any'; RemoteAddress = '127.0.0.1' }
$port = [pscustomobject]@{ Protocol = 'TCP'; LocalPort = '443'; RemotePort = 'Any' }
$application = [pscustomobject]@{ Program = 'C:\Fixture\application.exe'; Package = 'Any' }
$beforeRuleHash = Get-SharedHash firewall @(ConvertTo-LifecycleFirewallRule $rule @($address) @($port) @($application))
$mutatedRules = @(
    ConvertTo-LifecycleFirewallRule $rule @([pscustomobject]@{ LocalAddress = 'Any'; RemoteAddress = 'Any' }) @($port) @($application)
    ConvertTo-LifecycleFirewallRule $rule @($address) @([pscustomobject]@{ Protocol = 'TCP'; LocalPort = 'Any'; RemotePort = 'Any' }) @($application)
    ConvertTo-LifecycleFirewallRule $rule @($address) @($port) @([pscustomobject]@{ Program = 'Any'; Package = 'Any' })
)
foreach ($changedRule in $mutatedRules) {
    $changedFirewall = $installed | Select-Object owned, shared, pending
    $changedFirewall.shared = @($installed.shared | Where-Object { $_ -notlike 'firewall:*' }) + (Get-SharedHash firewall @($changedRule))
    $originalFirewall = $installed | Select-Object owned, shared, pending
    $originalFirewall.shared = @($installed.shared | Where-Object { $_ -notlike 'firewall:*' }) + $beforeRuleHash
    Assert-Rejected { Assert-LifecycleSnapshotStage Upgraded $originalFirewall $changedFirewall } 'ADPI_SHARED_RESOURCE_CHANGED'
}
Assert-Rejected { ConvertTo-LifecycleFirewallRule $rule @() @($port) @($application) } 'ADPI_FIREWALL_FILTER_UNKNOWN'
Assert-Rejected { ConvertTo-LifecycleFirewallRule $rule @($address) @($port, $port) @($application) } 'ADPI_FIREWALL_FILTER_UNKNOWN'

$deferred = [pscustomobject]@{
    owned = @('deferred:setup-AdaptiveDPI\adpi-setup.exe')
    shared = @('hosts:original')
    pending = @('pending:setup-AdaptiveDPI\adpi-setup.exe')
}
if ((Compare-LifecycleSnapshot $baseline $deferred Removed).classification -ccontains 'UNEXPECTED' -or
    (Compare-LifecycleSnapshot $baseline $deferred Final).classification -cnotcontains 'UNEXPECTED') {
    throw 'Deferred cleanup was classified incorrectly'
}

$service = [pscustomobject]@{ StartName = 'LocalSystem'; StartMode = 'Manual'; State = 'Stopped'; ProcessId = 0 }
if ((Assert-LifecycleStartup $service $false 'Manual:False' -BeforeStart) -cne 'Manual:False') { throw 'Demand mode missing' }
$service.State = 'Running'
$service.ProcessId = 123
Assert-Rejected { Assert-LifecycleStartup $service $false 'Manual:False' -BeforeStart } 'ADPI_DEMAND_UNEXPECTED_AUTOSTART'
Assert-Rejected { Assert-LifecycleStartup $null $false '' } 'ADPI_SERVICE_REGISTRATION'
$service.StartMode = 'Auto'
Assert-LifecycleStartup $service $true 'Auto:True' -BeforeStart | Out-Null
Assert-Rejected { Assert-LifecycleStartup $service $false 'Auto:True' } 'ADPI_STARTUP_MODE_CHANGED'

$directory = (New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) "AdaptiveDPI-Lifecycle-Checks-$([guid]::NewGuid())")).FullName
try {
    $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    Assert-Rejected { Invoke-LifecycleProcess $ps @('-NoProfile', '-Command', 'exit 9') $directory 'install' 5000 } 'ADPI_PROCESS_EXIT_9'
    Assert-Rejected { Invoke-LifecycleProcess $ps @('-NoProfile', '-Command', 'exit 11') $directory 'remove' 5000 } 'ADPI_PROCESS_EXIT_11'
    Assert-Rejected { Invoke-LifecycleProcess $ps @('-NoProfile', '-Command', 'Start-Sleep 30') $directory 'timeout' 1000 } 'ADPI_PROCESS_TIMEOUT'

    $scriptPath = Join-Path $directory 'worker.ps1'
    @'
$xml = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadLine()))
$request = [System.Management.Automation.PSSerializer]::Deserialize($xml)
if ($request.pause) { Start-Sleep -Seconds 30 }
$answer = @{ ok = $true; data = @{
    text = $request.text
    arguments = $request.arguments
    authenticated = ($request.credential.GetNetworkCredential().Password -ceq 'placeholder-only')
} }
$xml = [System.Management.Automation.PSSerializer]::Serialize($answer, 8)
[Console]::Out.WriteLine([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($xml)))
'@ | Set-Content -LiteralPath $scriptPath -Encoding Ascii
    $payload = "line with spaces $([char]0x0442)`r`nsecond line"
    $workerExecutable = $ps
    if ($PSVersionTable.PSEdition -eq 'Core') { $workerExecutable = Join-Path $PSHOME 'pwsh.exe' }
    $secret = ConvertTo-SecureString 'placeholder-only' -AsPlainText -Force
    $request = @{ text = $payload; credential = [pscredential]::new('local-fixture', $secret); arguments = @('first', '', $null, 'last') }
    $reply = Invoke-LifecycleWorker $scriptPath $request 5000 $workerExecutable
    if ($reply.text -cne $payload -or !$reply.authenticated -or $reply.arguments.Count -ne 4 -or
        $reply.arguments[1] -cne '' -or $null -ne $reply.arguments[2] -or $reply.arguments[3] -cne 'last') {
        throw 'Transport round-trip corrupted request or response'
    }
    $request.pause = $true
    Assert-Rejected { Invoke-LifecycleWorker $scriptPath $request 1000 $workerExecutable } 'ADPI_GUEST_TRANSPORT_TIMEOUT'
} finally {
    foreach ($file in Get-ChildItem -LiteralPath $directory -File) { Remove-Item -LiteralPath $file.FullName }
    Remove-Item -LiteralPath $directory
}

'Lifecycle assertion and mutation checks passed'
