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
$deferred = [pscustomobject]@{
    owned = @('deferred:setup-AdaptiveDPI\adpi-setup.exe')
    shared = @('hosts:original')
    pending = @('pending:setup-AdaptiveDPI\adpi-setup.exe')
}
if ((Compare-LifecycleSnapshot $baseline $deferred Removed).classification -ccontains 'UNEXPECTED' -or
    (Compare-LifecycleSnapshot $baseline $deferred Final).classification -cnotcontains 'UNEXPECTED') {
    throw 'Deferred cleanup was classified incorrectly'
}

'Lifecycle assertion and mutation checks passed'
