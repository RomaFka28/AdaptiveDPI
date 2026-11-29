#Requires -Version 5.1
<#
.SYNOPSIS
Validates an AdaptiveDPI release.json against the manifest schema consumed by
the updater (ReleaseMetadata with deny_unknown_fields).

.DESCRIPTION
The updater in crates/adpi-service/src/update.rs deserializes exactly these
top-level fields: version, channel, assets, checksums, attestation.
Every asset name must be a flat AdaptiveDPI artifact name, every asset URL must
point at the pinned GitHub release download path of this repository, every
digest must be lowercase SHA-256, and the attestation must cover exactly the
same assets with the same digests.

Publication stays disabled: a manifest that still carries the unsigned
placeholder signature passes the shape check with a warning, and fails when
-RequireSigned is set. No signature is produced by this script.

.PARAMETER Path
Path to release.json.

.PARAMETER AssetDirectory
Optional directory with the packaged assets. When set, file presence, size and
SHA-256 are verified in addition to the manifest shape.

.PARAMETER RequireSigned
Reject the unsigned placeholder signature. Release publication must use this.

.PARAMETER SelfTest
Runs the built-in schema-shape test: builds a valid sample manifest and checks
that each documented violation is rejected. No release file is needed.

.EXAMPLE
powershell -NoProfile -File scripts/validate-release-manifest.ps1 -SelfTest

.EXAMPLE
powershell -NoProfile -File scripts/validate-release-manifest.ps1 `
    -Path dist/1.2.3/release.json -AssetDirectory dist/1.2.3
#>
[CmdletBinding(DefaultParameterSetName = 'Path')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Path', Position = 0)]
    [string]$Path,

    [Parameter(ParameterSetName = 'Path')]
    [string]$AssetDirectory,

    [Parameter(ParameterSetName = 'Path')]
    [switch]$RequireSigned,

    [Parameter(Mandatory = $true, ParameterSetName = 'SelfTest')]
    [switch]$SelfTest
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repository = 'RomaFka28/AdaptiveDPI'
$ReleaseDownloadBase = "https://github.com/$Repository/releases/download"
$StableChannel = 'stable'
$UnsignedSignature = 'UNSIGNED-DO-NOT-PUBLISH'
$AttestationType = "https://github.com/$Repository/release-attestation/v1"
$AllowedAssetNames = @(
    'adpi-cli.exe',
    'adpi-service.exe',
    'service.toml',
    'domains.toml',
    'strategies.toml'
)
$ManifestKeys = @('version', 'channel', 'assets', 'checksums', 'attestation')
$AssetKeys = @('name', 'url', 'size')
$AttestationKeys = @('predicate_type', 'subjects', 'signature')
$SubjectKeys = @('name', 'sha256')

function Fail([string]$Message) {
    throw "release manifest: $Message"
}

function Get-Keys($Object) {
    if ($null -eq $Object) {
        return @()
    }
    if ($Object -is [System.Collections.IDictionary]) {
        return @($Object.Keys)
    }
    return @($Object.PSObject.Properties | ForEach-Object { $_.Name })
}

function Assert-ExactKeys($Object, [string[]]$Expected, [string]$Context) {
    $actual = @(Get-Keys $Object | Sort-Object)
    $wanted = @($Expected | Sort-Object)
    if (($actual -join ',') -ne ($wanted -join ',')) {
        Fail "$Context must have exactly the fields [$($wanted -join ', ')]; found [$($actual -join ', ')]"
    }
}

function Assert-Object($Value, [string]$Context) {
    if ($null -eq $Value -or $Value -is [string] -or $Value -is [System.Array] -or
        $Value -is [System.ValueType]) {
        Fail "$Context must be a JSON object"
    }
}

function Assert-String([string]$Context, $Value) {
    if (-not ($Value -is [string]) -or $Value.Length -eq 0) {
        Fail "$Context must be a non-empty string"
    }
}

function Assert-Array($Value, [string]$Context) {
    if (-not ($Value -is [System.Array])) {
        Fail "$Context must be a JSON array"
    }
}

function Get-ByteSize($Value, [string]$Context) {
    if ($null -eq $Value -or $Value -is [string] -or $Value -is [bool]) {
        Fail "$Context must be a non-negative integer"
    }
    try {
        $size = [long]$Value
    } catch {
        Fail "$Context must be a non-negative integer"
    }
    if ($size -lt 0) {
        Fail "$Context must be a non-negative integer"
    }
    return $size
}

function Assert-ReleaseManifest($Manifest, [string]$Directory, [bool]$SignedOnly) {
    Assert-Object $Manifest 'document'
    Assert-ExactKeys $Manifest $ManifestKeys 'document'

    $version = $Manifest.version
    if (-not ($version -is [string]) -or $version -notmatch '^\d+\.\d+\.\d+$') {
        Fail "version must be major.minor.patch, found '$version'"
    }
    if ($Manifest.channel -ne $StableChannel) {
        Fail "channel must be '$StableChannel'"
    }

    Assert-Array $Manifest.assets 'assets'
    Assert-Object $Manifest.checksums 'checksums'
    Assert-Object $Manifest.attestation 'attestation'
    Assert-ExactKeys $Manifest.attestation $AttestationKeys 'attestation'
    Assert-Array $Manifest.attestation.subjects 'attestation.subjects'

    if ($Manifest.assets.Count -eq 0) {
        Fail 'assets must not be empty'
    }

    $assetNames = New-Object 'System.Collections.Generic.List[string]'
    $declaredSizes = @{}
    foreach ($asset in $Manifest.assets) {
        Assert-Object $asset 'asset'
        Assert-ExactKeys $asset $AssetKeys 'asset'
        Assert-String 'asset.name' $asset.name
        Assert-String 'asset.url' $asset.url
        $name = $asset.name
        if ($name.Contains('/') -or $name.Contains('\\') -or $name -eq '.' -or $name -eq '..') {
            Fail "asset name '$name' must be flat (no path components)"
        }
        if ($AllowedAssetNames -notcontains $name) {
            Fail "asset name '$name' is not an installable AdaptiveDPI artifact"
        }
        if ($assetNames.Contains($name)) {
            Fail "asset '$name' is listed twice"
        }
        $assetNames.Add($name)
        $declaredSizes[$name] = Get-ByteSize $asset.size "asset '$name' size"
        $expectedUrl = "$ReleaseDownloadBase/v$version/$name"
        if ($asset.url -ne $expectedUrl) {
            Fail "asset '$name' url must be '$expectedUrl', found '$($asset.url)'"
        }
    }
    $assetNames.Sort()

    $checksumNames = @(Get-Keys $Manifest.checksums | Sort-Object)
    if (($checksumNames -join ',') -ne ($assetNames -join ',')) {
        Fail "checksums must cover exactly the assets [$($assetNames -join ', ')]; found [$($checksumNames -join ', ')]"
    }
    foreach ($name in $assetNames) {
        $digest = $Manifest.checksums.$name
        if (-not ($digest -is [string]) -or $digest -notmatch '^[0-9a-f]{64}$') {
            Fail "checksum of '$name' must be a lowercase 64-character SHA-256 digest"
        }
    }

    Assert-String 'attestation.predicate_type' $Manifest.attestation.predicate_type
    if ($Manifest.attestation.predicate_type -ne $AttestationType) {
        Fail "attestation.predicate_type must be '$AttestationType'"
    }
    Assert-String 'attestation.signature' $Manifest.attestation.signature
    if ($Manifest.attestation.signature -eq $UnsignedSignature) {
        if ($SignedOnly) {
            Fail 'release is unsigned: the attestation signature is still the placeholder; publication is blocked'
        }
        Write-Warning 'release.json is unsigned (placeholder signature); publication must stay disabled.'
    }

    $subjectNames = New-Object 'System.Collections.Generic.List[string]'
    foreach ($subject in $Manifest.attestation.subjects) {
        Assert-Object $subject 'attestation.subject'
        Assert-ExactKeys $subject $SubjectKeys 'attestation.subject'
        Assert-String 'attestation.subject.name' $subject.name
        Assert-String 'attestation.subject.sha256' $subject.sha256
        $name = $subject.name
        if ($AllowedAssetNames -notcontains $name) {
            Fail "attestation subject '$name' is not an installable AdaptiveDPI artifact"
        }
        if ($subjectNames.Contains($name)) {
            Fail "attestation lists '$name' twice"
        }
        $subjectNames.Add($name)
        $expected = $Manifest.checksums.$name
        if ($null -eq $expected) {
            Fail "attestation covers unknown asset '$name'"
        }
        if ($subject.sha256 -ne $expected) {
            Fail "attestation digest of '$name' does not match the release checksum"
        }
    }
    $subjectNames.Sort()
    if (($subjectNames -join ',') -ne ($assetNames -join ',')) {
        Fail "attestation must cover exactly the assets [$($assetNames -join ', ')]; found [$($subjectNames -join ', ')]"
    }

    if (-not [string]::IsNullOrEmpty($Directory)) {
        foreach ($name in $assetNames) {
            $file = Join-Path $Directory $name
            if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
                Fail "packaged asset '$name' is missing from $Directory"
            }
            $length = (Get-Item -LiteralPath $file -Force).Length
            if ($length -ne $declaredSizes[$name]) {
                Fail "packaged asset '$name' has size $length, manifest declares $($declaredSizes[$name])"
            }
            $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($hash -ne $Manifest.checksums.$name) {
                Fail "packaged asset '$name' has SHA-256 $hash, manifest declares $($Manifest.checksums.$name)"
            }
        }
    }

    return $assetNames
}

function Read-Manifest([string]$ManifestPath) {
    if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) {
        Fail "file not found: $ManifestPath"
    }
    $text = [System.IO.File]::ReadAllText($ManifestPath)
    if ([string]::IsNullOrWhiteSpace($text)) {
        Fail "file is empty: $ManifestPath"
    }
    try {
        return ($text | ConvertFrom-Json)
    } catch {
        Fail "not valid JSON: $($_.Exception.Message)"
    }
}

function New-SampleManifest {
    $version = '1.2.3'
    $names = @('adpi-cli.exe', 'domains.toml', 'service.toml', 'strategies.toml')
    $checksums = [ordered]@{}
    $assets = @()
    $subjects = @()
    $index = 0
    foreach ($name in $names) {
        $digest = ('{0:x2}' -f $index) * 32
        $checksums[$name] = $digest
        $assets += [ordered]@{
            name = $name
            url = "$ReleaseDownloadBase/v$version/$name"
            size = 1024
        }
        $subjects += [ordered]@{ name = $name; sha256 = $digest }
        $index++
    }
    return [ordered]@{
        version = $version
        channel = $StableChannel
        assets = @($assets)
        checksums = $checksums
        attestation = [ordered]@{
            predicate_type = $AttestationType
            subjects = @($subjects)
            signature = $UnsignedSignature
        }
    }
}

function Copy-Parsed($Manifest) {
    return ((ConvertTo-Json -InputObject $Manifest -Depth 8) | ConvertFrom-Json)
}

function Invoke-SelfTest {
    $valid = Copy-Parsed (New-SampleManifest)
    Assert-ReleaseManifest $valid $null $false | Out-Null

    $rejected = @(
        @{
            Name = 'unknown top-level field'
            Mutate = { param($m) $m | Add-Member -NotePropertyName signature -NotePropertyValue 'duplicate' }
        },
        @{
            Name = 'config path in asset name'
            Mutate = { param($m) $m.assets[0].name = 'config/service.toml' }
        },
        @{
            Name = 'asset url on another repository'
            Mutate = { param($m) $m.assets[0].url = "https://github.com/other/repo/releases/download/v1.2.3/adpi-cli.exe" }
        },
        @{
            Name = 'asset url without tag'
            Mutate = { param($m) $m.assets[0].url = "$ReleaseDownloadBase/adpi-cli.exe" }
        },
        @{
            Name = 'uppercase checksum'
            Mutate = { param($m) $m.checksums.'adpi-cli.exe' = ('A' * 64) }
        },
        @{
            Name = 'missing attestation subject'
            Mutate = { param($m) $m.attestation.subjects = @($m.attestation.subjects | Select-Object -First 3) }
        },
        @{
            Name = 'checksum missing for asset'
            Mutate = { param($m) $m.checksums.PSObject.Properties.Remove('domains.toml') }
        },
        @{
            Name = 'duplicate asset name'
            Mutate = { param($m) $m.assets[1].name = 'adpi-cli.exe' }
        },
        @{
            Name = 'unknown manifest field in attestation'
            Mutate = { param($m) $m.attestation | Add-Member -NotePropertyName signature_key -NotePropertyValue 'none' }
        },
        @{
            Name = 'empty signature'
            Mutate = { param($m) $m.attestation.signature = '' }
        }
    )

    foreach ($case in $rejected) {
        $candidate = Copy-Parsed (New-SampleManifest)
        & $case.Mutate $candidate
        $failed = $false
        try {
            Assert-ReleaseManifest $candidate $null $false | Out-Null
        } catch {
            $failed = $true
        }
        if (-not $failed) {
            throw "self-test case '$($case.Name)' was accepted but must be rejected"
        }
    }

    $signedOnlyFailed = $false
    try {
        Assert-ReleaseManifest (Copy-Parsed (New-SampleManifest)) $null $true | Out-Null
    } catch {
        $signedOnlyFailed = $true
    }
    if (-not $signedOnlyFailed) {
        throw 'self-test case ''-RequireSigned rejects the placeholder'' was accepted but must be rejected'
    }

    Write-Output "release manifest self-test passed ($($rejected.Count + 2) shape checks)"
}

if ($PSCmdlet.ParameterSetName -eq 'SelfTest') {
    Invoke-SelfTest
    return
}

$manifest = Read-Manifest $Path
$names = Assert-ReleaseManifest $manifest $AssetDirectory $RequireSigned.IsPresent
Write-Output "release manifest is valid: version $($manifest.version), assets $($names -join ', ')"
if ($RequireSigned.IsPresent) {
    Write-Output 'Signed manifest accepted; publication still requires the remaining release gates.'
}
