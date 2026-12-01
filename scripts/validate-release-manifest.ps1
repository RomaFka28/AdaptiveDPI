#Requires -Version 5.1
<#
.SYNOPSIS
Validates an AdaptiveDPI release.json against the manifest schema consumed by
the updater (ReleaseMetadata with deny_unknown_fields).

.DESCRIPTION
The updater in crates/adpi-service/src/update.rs deserializes exactly these
top-level fields: version, channel, assets, checksums, attestation. Field names,
channel, asset names and digests are matched case-sensitively, exactly as serde
does; asset size must be a JSON unsigned integer.

Publication stays disabled. This script performs no cryptography: it can prove
that a manifest has the right shape, never that it was signed. A manifest that
still carries the unsigned placeholder passes the shape check with a warning,
and -RequireSigned fails closed for every manifest until a pinned release key
and a real verifier exist.

.PARAMETER Path
Path to release.json.

.PARAMETER AssetDirectory
Optional directory with the packaged assets. When set, file presence, size and
SHA-256 are verified in addition to the manifest shape.

.PARAMETER RequireSigned
Release-gate wording only: cryptographic signature verification is not
implemented, so this switch rejects every manifest, placeholder or not. It
exists so the checklist cannot silently claim a signed release.

.PARAMETER SelfTest
Runs the built-in schema-shape test: builds a valid sample manifest and checks
that each documented violation is rejected. No release file is needed.

.EXAMPLE
powershell -NoProfile -File scripts/validate-release-manifest.ps1 -SelfTest

.EXAMPLE
powershell -NoProfile -File scripts/validate-release-manifest.ps1 -Path dist/1.2.3/release.json -AssetDirectory dist/1.2.3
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
    'strategies.toml',
    'verify-windivert-package.ps1'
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

function Sort-Ordinal($Values) {
    $list = New-Object 'System.Collections.Generic.List[string]'
    foreach ($value in @($Values)) {
        $list.Add([string]$value)
    }
    $list.Sort([System.StringComparer]::Ordinal)
    return $list
}

function Assert-ExactKeys($Object, [string[]]$Expected, [string]$Context) {
    $actual = @(Get-Keys $Object)
    foreach ($name in $Expected) {
        $hits = @($actual | Where-Object { $_ -ceq $name })
        if ($hits.Count -ne 1) {
            Fail "$Context must have exactly the case-sensitive field '$name'; found [$($actual -join ', ')]"
        }
    }
    if ($actual.Count -ne $Expected.Count) {
        Fail "$Context must have exactly the fields [$($Expected -join ', ')]; found [$($actual -join ', ')]"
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

# serde deserializes ReleaseAsset.size as u64: only a JSON integer literal is
# accepted. A quoted number, a fraction, an exponent, a boolean or a negative
# value is rejected by the updater, so the validator must reject it too.
function Get-ByteSize($Value, [string]$Context) {
    if ($null -eq $Value -or $Value -is [bool] -or $Value -is [string]) {
        Fail "$Context must be an unsigned JSON integer"
    }
    $integerTypes = @(
        [int], [long], [uint16], [uint32], [uint64], [int16], [byte], [sbyte]
    )
    $type = $Value.GetType()
    if (-not ($integerTypes -ccontains $type)) {
        Fail "$Context must be an unsigned JSON integer, found $($type.Name)"
    }
    if ([decimal]$Value -lt 0) {
        Fail "$Context must be an unsigned JSON integer, found $Value"
    }
    return [uint64]$Value
}

function Assert-ReleaseManifest($Manifest, [string]$Directory, [bool]$SignedOnly) {
    Assert-Object $Manifest 'document'
    Assert-ExactKeys $Manifest $ManifestKeys 'document'

    $version = $Manifest.version
    if (-not ($version -is [string]) -or $version -notmatch '^\d+\.\d+\.\d+$') {
        Fail "version must be a major.minor.patch string, found '$version'"
    }
    Assert-String 'channel' $Manifest.channel
    if ($Manifest.channel -cne $StableChannel) {
        Fail "channel must be exactly '$StableChannel' (case-sensitive)"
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
        if ($name.Contains('/') -or $name.Contains('\') -or $name -ceq '.' -or $name -ceq '..') {
            Fail "asset name '$name' must be flat (no path components)"
        }
        if ($AllowedAssetNames -cnotcontains $name) {
            Fail "asset name '$name' is not an installable AdaptiveDPI artifact (names are case-sensitive)"
        }
        if ($assetNames.Contains($name)) {
            Fail "asset '$name' is listed twice"
        }
        $assetNames.Add($name)
        $declaredSizes[$name] = Get-ByteSize $asset.size "asset '$name' size"
        $expectedUrl = "$ReleaseDownloadBase/v$version/$name"
        if ($asset.url -cne $expectedUrl) {
            Fail "asset '$name' url must be '$expectedUrl', found '$($asset.url)'"
        }
    }
    $assetNames = Sort-Ordinal $assetNames

    $checksumNames = Sort-Ordinal @(Get-Keys $Manifest.checksums)
    if (($checksumNames -join ',') -cne ($assetNames -join ',')) {
        Fail "checksums must cover exactly the assets [$($assetNames -join ', ')]; found [$($checksumNames -join ', ')]"
    }
    foreach ($name in $assetNames) {
        $digest = $Manifest.checksums.$name
        if (-not ($digest -is [string]) -or $digest -cnotmatch '^[0-9a-f]{64}$') {
            Fail "checksum of '$name' must be a lowercase 64-character SHA-256 digest"
        }
    }

    Assert-String 'attestation.predicate_type' $Manifest.attestation.predicate_type
    if ($Manifest.attestation.predicate_type -cne $AttestationType) {
        Fail "attestation.predicate_type must be '$AttestationType'"
    }
    Assert-String 'attestation.signature' $Manifest.attestation.signature
    if ($SignedOnly) {
        Fail ('cryptographic signature verification is not implemented: no attestation signature, ' +
            'placeholder or otherwise, can be accepted by this script; publication stays blocked')
    }
    if ($Manifest.attestation.signature -ceq $UnsignedSignature) {
        Write-Warning 'release.json is unsigned (placeholder signature); publication must stay disabled.'
    }
    else {
        Write-Warning ('attestation.signature is unverified text: this script does not verify signatures, ' +
            'so it is not evidence of a signed release; publication must stay disabled.')
    }

    $subjectNames = New-Object 'System.Collections.Generic.List[string]'
    foreach ($subject in $Manifest.attestation.subjects) {
        Assert-Object $subject 'attestation.subject'
        Assert-ExactKeys $subject $SubjectKeys 'attestation.subject'
        Assert-String 'attestation.subject.name' $subject.name
        Assert-String 'attestation.subject.sha256' $subject.sha256
        $name = $subject.name
        if ($AllowedAssetNames -cnotcontains $name) {
            Fail "attestation subject '$name' is not an installable AdaptiveDPI artifact (names are case-sensitive)"
        }
        if ($subjectNames.Contains($name)) {
            Fail "attestation lists '$name' twice"
        }
        $subjectNames.Add($name)
        $expected = $Manifest.checksums.$name
        if ($null -eq $expected) {
            Fail "attestation covers unknown asset '$name'"
        }
        if ($subject.sha256 -cne $expected) {
            Fail "attestation digest of '$name' does not match the release checksum"
        }
    }
    $subjectNames = Sort-Ordinal $subjectNames
    if (($subjectNames -join ',') -cne ($assetNames -join ',')) {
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
            if ($hash -cne $Manifest.checksums.$name) {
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
    $sampleVersion = '1.2.3'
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
            url = "$ReleaseDownloadBase/v$sampleVersion/$name"
            size = 1024
        }
        $subjects += [ordered]@{ name = $name; sha256 = $digest }
        $index++
    }
    return [ordered]@{
        version = $sampleVersion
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

function Test-Rejected($Manifest, [bool]$Signed) {
    try {
        Assert-ReleaseManifest $Manifest $null $Signed | Out-Null
        return $false
    } catch {
        return $true
    }
}

function Invoke-SelfTest {
    $WarningPreference = 'SilentlyContinue'

    Assert-ReleaseManifest (Copy-Parsed (New-SampleManifest)) $null $false | Out-Null

    # Task 15 does not require any particular order: the assets array, the
    # checksums map and the attestation subjects may arrive in different orders
    # and must still describe the same set of artifacts.
    $unordered = New-SampleManifest
    $unordered.assets = @(
        $unordered.assets[3], $unordered.assets[1], $unordered.assets[0], $unordered.assets[2]
    )
    $unordered.attestation.subjects = @(
        $unordered.attestation.subjects[2], $unordered.attestation.subjects[3],
        $unordered.attestation.subjects[0], $unordered.attestation.subjects[1]
    )
    $reorderedChecksums = [ordered]@{}
    foreach ($name in @('strategies.toml', 'adpi-cli.exe', 'domains.toml', 'service.toml')) {
        $reorderedChecksums[$name] = $unordered.checksums[$name]
    }
    $unordered.checksums = $reorderedChecksums
    Assert-ReleaseManifest (Copy-Parsed $unordered) $null $false | Out-Null

    $rejected = @(
        @{
            Name = 'unknown top-level field'
            Mutate = { param($m) $m | Add-Member -NotePropertyName signature -NotePropertyValue 'duplicate' }
        },
        @{
            Name = 'top-level field with wrong case'
            Mutate = {
                param($m)
                # A PSCustomObject cannot hold 'Version' next to 'version', so
                # rename the key in the JSON text and re-parse it.
                $json = (ConvertTo-Json -InputObject $m -Depth 8) -creplace '"version":', '"Version":'
                return ($json | ConvertFrom-Json)
            }
        },
        @{
            Name = 'channel with wrong case'
            Mutate = { param($m) $m.channel = 'Stable' }
        },
        @{
            Name = 'config path in asset name'
            Mutate = { param($m) $m.assets[0].name = 'config/service.toml' }
        },
        @{
            Name = 'asset name with a backslash'
            Mutate = { param($m) $m.assets[0].name = 'config\service.toml' }
        },
        @{
            Name = 'asset name with wrong case'
            Mutate = { param($m) $m.assets[0].name = 'ADPI-CLI.EXE' }
        },
        @{
            Name = 'fractional asset size'
            Mutate = { param($m) $m.assets[0].size = 1024.5 }
        },
        @{
            Name = 'quoted asset size'
            Mutate = { param($m) $m.assets[0].size = '1024' }
        },
        @{
            Name = 'negative asset size'
            Mutate = { param($m) $m.assets[0].size = -1 }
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
            Name = 'checksum key with wrong case'
            Mutate = {
                param($m)
                $json = (ConvertTo-Json -InputObject $m -Depth 8) -creplace '"adpi-cli.exe":', '"ADPI-CLI.EXE":'
                return ($json | ConvertFrom-Json)
            }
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
        },
        @{
            Name = 'predicate type on another host'
            Mutate = { param($m) $m.attestation.predicate_type = 'https://github.com/other/repo/release-attestation/v1' }
        }
    )

    foreach ($case in $rejected) {
        $candidate = Copy-Parsed (New-SampleManifest)
        $replacement = & $case.Mutate $candidate
        if ($null -ne $replacement) {
            $candidate = $replacement
        }
        if (-not (Test-Rejected $candidate $false)) {
            throw "self-test case '$($case.Name)' was accepted but must be rejected"
        }
    }

    # -RequireSigned is a fail-closed gate, not a signature check: neither the
    # placeholder nor arbitrary text may be treated as a signed release.
    if (-not (Test-Rejected (Copy-Parsed (New-SampleManifest)) $true)) {
        throw 'self-test case ''-RequireSigned rejects the placeholder'' was accepted but must be rejected'
    }
    $arbitrary = Copy-Parsed (New-SampleManifest)
    $arbitrary.attestation.signature = 'deadbeef-not-a-real-signature'
    if (-not (Test-Rejected $arbitrary $true)) {
        throw 'self-test case ''-RequireSigned rejects arbitrary signature text'' was accepted but must be rejected'
    }
    if (Test-Rejected (Copy-Parsed $arbitrary) $false) {
        throw 'self-test case ''unsigned shape check accepts arbitrary text with a warning'' was rejected'
    }

    Write-Output "release manifest self-test passed ($($rejected.Count + 4) shape checks)"
}

if ($PSCmdlet.ParameterSetName -eq 'SelfTest') {
    Invoke-SelfTest
    return
}

$manifest = Read-Manifest $Path
$names = Assert-ReleaseManifest $manifest $AssetDirectory $RequireSigned.IsPresent
Write-Output "release manifest is valid: version $($manifest.version), assets $($names -join ', ')"
Write-Output 'Shape validation only: no signature was verified and publication remains disabled.'
