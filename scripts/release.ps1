param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string]$Version,
    [switch]$Publish
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($Publish) {
    throw 'Publication is disabled until the owner approves the tag, signing policy, installer gates and the remaining release checklist items.'
}

$root = Split-Path -Parent $PSScriptRoot
$target = 'x86_64-pc-windows-gnu'
$repository = 'RomaFka28/AdaptiveDPI'
$channel = 'stable'
$downloadBase = "https://github.com/$repository/releases/download"
$attestationType = "https://github.com/$repository/release-attestation/v1"
$unsignedSignature = 'UNSIGNED-DO-NOT-PUBLISH'
$dist = Join-Path $root "dist/$Version"

function Get-WorkspaceVersion([string]$ManifestPath) {
    $section = ''
    foreach ($line in Get-Content -LiteralPath $ManifestPath) {
        $trimmed = $line.Trim()
        if ($trimmed -match '^\[(?<name>[^\]]+)\]$') {
            $section = $Matches['name'].Trim()
            continue
        }
        if ($section -eq 'workspace.package' -and
            $trimmed -match '^version\s*=\s*"(?<version>[^"]+)"$') {
            return $Matches['version']
        }
    }
    throw "workspace.package version not found in $ManifestPath"
}

$workspaceVersion = Get-WorkspaceVersion (Join-Path $root 'Cargo.toml')
if ($workspaceVersion -ne $Version) {
    throw "Release version $Version does not match workspace Cargo.toml version $workspaceVersion"
}

# Provenance preflight.
#
# A local branch name is a convenience check, not proof of remote protection:
# anybody can create a local main. Remote protection and the actual release
# provenance are enforced by CI building a tagged commit of the protected main
# branch, not by this script. A detached HEAD is therefore accepted when it is
# the exact tagged commit and the tree is clean, which is how CI checks out a
# release.
$branch = (& git -C $root rev-parse --abbrev-ref HEAD 2>$null)
if ($LASTEXITCODE -ne 0) {
    throw "Cannot read the current git branch in $root"
}
$branch = ($branch -join '').Trim()
$detached = $branch -eq 'HEAD'
if (-not $detached -and $branch -ne 'main') {
    throw "Release assets must be built from main or from a detached CI checkout of the tagged commit; current branch: $branch"
}

$headCommit = (& git -C $root rev-parse HEAD 2>$null)
if ($LASTEXITCODE -ne 0) {
    throw "Cannot resolve HEAD in $root"
}
$headCommit = ($headCommit -join '').Trim()

# Resolve the expected tag ref directly instead of git describe: describe may
# pick any of several tags on the same commit, which would hide a wrong tag.
$tagCommit = (& git -C $root rev-parse --quiet --verify "refs/tags/v$Version^{commit}" 2>$null)
if ($LASTEXITCODE -ne 0 -or ($tagCommit -join '').Trim() -ne $headCommit) {
    throw "HEAD must be tagged exactly v$Version to prepare release assets"
}

$dirty = (& git -C $root status --porcelain --untracked-files=normal 2>$null)
if ($LASTEXITCODE -ne 0 -or $dirty) {
    throw 'Release tree must be clean, including untracked files'
}

if ($detached) {
    Write-Output 'Detached HEAD accepted for CI: exact tag and clean tree verified; branch protection is a remote/CI property.'
}
else {
    Write-Output 'Local main branch name verified; this does not prove remote branch protection.'
}

if (Test-Path -LiteralPath $dist) {
    throw "Dist directory already exists: $dist"
}

Push-Location $root
try {
    & cargo build --release --workspace --locked --target $target
    if ($LASTEXITCODE -ne 0) {
        throw 'cargo build failed'
    }
}
finally {
    Pop-Location
}

$releaseDir = Join-Path $root "target/$target/release"
$cliPath = Join-Path $releaseDir 'adpi-cli.exe'
if (-not (Test-Path -LiteralPath $cliPath -PathType Leaf)) {
    throw "Release build did not produce $cliPath"
}

$configSource = Join-Path $root 'config'
$configNames = @('service.toml', 'domains.toml', 'strategies.toml')
foreach ($name in $configNames) {
    if (-not (Test-Path -LiteralPath (Join-Path $configSource $name) -PathType Leaf)) {
        throw "Missing release config: $name"
    }
}

# Validate the configs with the release binary before anything is packaged.
& $cliPath config validate $configSource
if ($LASTEXITCODE -ne 0) {
    throw "Configuration validation failed for $configSource"
}

$allowedBinaries = @('adpi-cli.exe', 'adpi-service.exe')
$binaries = @(Get-ChildItem -LiteralPath $releaseDir -Filter '*.exe' -File |
    Where-Object { $_.Name -notmatch '^build' })
$unexpected = @($binaries | Where-Object { $allowedBinaries -notcontains $_.Name })
if ($unexpected.Count -gt 0) {
    throw "Unexpected release binaries: $($unexpected.Name -join ', ')"
}
if (-not ($binaries | Where-Object { $_.Name -eq 'adpi-cli.exe' })) {
    throw 'Release binary set must contain adpi-cli.exe'
}

$distCreated = $false
try {
    New-Item -ItemType Directory -Force -Path $dist | Out-Null
    $distCreated = $true

    foreach ($binary in $binaries) {
        Copy-Item -LiteralPath $binary.FullName -Destination (Join-Path $dist $binary.Name)
    }
    foreach ($name in $configNames) {
        Copy-Item -LiteralPath (Join-Path $configSource $name) -Destination (Join-Path $dist $name)
    }

    $binaryNames = @($binaries | ForEach-Object { $_.Name })
    $assetNames = @((@($binaryNames) + @($configNames)) | Sort-Object -Unique)

    $records = @()
    $checksums = [ordered]@{}
    foreach ($name in $assetNames) {
        $file = Get-Item -LiteralPath (Join-Path $dist $name)
        if (-not ($file -is [System.IO.FileInfo])) {
            throw "Release asset is not a file: $name"
        }
        $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $checksums[$name] = $hash
        $records += [ordered]@{
            name = $name
            url = "$downloadBase/v$Version/$name"
            size = $file.Length
        }
    }

    $subjects = @($assetNames | ForEach-Object {
        [ordered]@{
            name = $_
            sha256 = $checksums[$_]
        }
    })

    # Schema consumed by the updater: ReleaseMetadata { version, channel,
    # assets, checksums, attestation } with deny_unknown_fields. Asset names are
    # flat, so configs travel as service.toml/domains.toml/strategies.toml.
    # release.json does not list itself; the updater downloads it by name.
    $manifest = [ordered]@{
        version = $Version
        channel = $channel
        assets = @($records)
        checksums = $checksums
        attestation = [ordered]@{
            predicate_type = $attestationType
            subjects = @($subjects)
            signature = $unsignedSignature
        }
    }
    $manifestJson = ConvertTo-Json -InputObject $manifest -Depth 6
    [System.IO.File]::WriteAllText(
        (Join-Path $dist 'release.json'),
        $manifestJson,
        [System.Text.UTF8Encoding]::new($false))

    $assetNames | ForEach-Object { "$($checksums[$_])  $_" } |
        Set-Content -LiteralPath (Join-Path $dist 'checksums.txt') -Encoding ASCII

    $blockedLines = @(
        "AdaptiveDPI $Version release candidate. Publication is disabled.",
        'UNSIGNED: release.json carries the placeholder attestation signature; no release key exists.',
        'BLOCKED: installer is not implemented.',
        'BLOCKED: WinDivert publisher and package hash trust anchor is not pinned.',
        'BLOCKED: LGPL notice and source offer for WinDivert are not shipped.',
        'BLOCKED: HTTPS release transport and production attestation trust are FailClosedTrust stubs.',
        'BLOCKED: real WinDivert/service/pipe/runtime gates have not run.',
        'See docs/security-review.md and docs/release-checklist.md.'
    )
    [System.IO.File]::WriteAllText(
        (Join-Path $dist 'release-blocked.txt'),
        (($blockedLines -join [Environment]::NewLine) + [Environment]::NewLine),
        [System.Text.UTF8Encoding]::new($false))

    & (Join-Path $PSScriptRoot 'validate-release-manifest.ps1') `
        -Path (Join-Path $dist 'release.json') -AssetDirectory $dist
}
catch {
    if ($distCreated -and (Test-Path -LiteralPath $dist)) {
        Remove-Item -LiteralPath $dist -Recurse -Force
        Write-Output "Removed partial dist directory after failure: $dist"
    }
    throw
}

Write-Output "Prepared unsigned release assets in $dist"
Write-Output 'Publication remains disabled until the signature, installer, WinDivert trust anchor, licence notices and runtime gates are approved.'
