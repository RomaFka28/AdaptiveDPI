[CmdletBinding(DefaultParameterSetName = 'Release')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Release')]
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string]$Version,
    [Parameter(ParameterSetName = 'Release')]
    [switch]$Publish,
    [Parameter(ParameterSetName = 'Release')]
    [switch]$CheckOnly,
    [Parameter(Mandatory = $true, ParameterSetName = 'PayloadOnly')]
    [switch]$PayloadOnly,
    [string]$WinDivertPackage = $env:ADPI_WINDIVERT_PACKAGE,
    [string]$OutDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$isPayloadOnly = ($PSCmdlet.ParameterSetName -eq 'PayloadOnly')

if (-not $isPayloadOnly -and $Publish) {
    throw 'Publication is disabled until the owner approves the tag, signing policy, installer/downloader and the remaining release checklist items.'
}

$root = Split-Path -Parent $PSScriptRoot
$target = 'x86_64-pc-windows-gnu'
$repository = 'RomaFka28/AdaptiveDPI'
$channel = 'stable'
$downloadBase = "https://github.com/$repository/releases/download"
$attestationType = "https://github.com/$repository/release-attestation/v1"
$unsignedSignature = 'UNSIGNED-DO-NOT-PUBLISH'
$dist = $null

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

function Invoke-Git([string[]]$Arguments) {
    # A failing git command writes to stderr, which becomes a terminating
    # NativeCommandError under ErrorActionPreference = Stop and would replace
    # the intended fail-closed message. Capture only stdout and the exit code.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $lines = @()
    $exitCode = 1
    try {
        $lines = @(& git -C $root @Arguments 2>$null)
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previous
    }
    $text = (@($lines) | ForEach-Object { "$_" }) -join [Environment]::NewLine
    return [pscustomobject]@{ ExitCode = $exitCode; Text = $text.Trim() }
}

function Get-GitValue([string[]]$Arguments, [string]$What) {
    $result = Invoke-Git $Arguments
    if ($result.ExitCode -ne 0) {
        throw "Cannot read $What in $root"
    }
    return $result.Text
}

function Invoke-Cli([string[]]$Arguments) {
    # Same protection as Invoke-Git: the release binary writes diagnostics to
    # stderr, and under ErrorActionPreference = Stop that would become a
    # NativeCommandError that replaces the intended fail-closed message. The
    # stderr text is kept because it is the useful part of a validation error.
    $cli = Join-Path $releaseDir 'adpi-cli.exe'
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $lines = @()
    $exitCode = 1
    try {
        $lines = @(& $cli @Arguments 2>&1 | ForEach-Object { "$_" })
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previous
    }
    $text = (@($lines) | ForEach-Object { "$_" }) -join [Environment]::NewLine
    return [pscustomobject]@{ ExitCode = $exitCode; Text = $text.Trim() }
}

$workspaceVersion = Get-WorkspaceVersion (Join-Path $root 'Cargo.toml')
if (-not [string]::IsNullOrWhiteSpace($OutDirectory)) {
    $dist = if ([System.IO.Path]::IsPathRooted($OutDirectory)) { $OutDirectory } else { Join-Path $root $OutDirectory }
}
else {
    $dist = Join-Path $root "dist/$workspaceVersion"
}

if (-not $isPayloadOnly) {
if ($workspaceVersion -ne $Version) {
    throw "Release version $Version does not match workspace Cargo.toml version $workspaceVersion"
}

# Provenance preflight.
#
# The only trusted source is the protected main branch of the canonical
# GitHub repository. This script therefore requires a configured origin that
# points at RomaFka28/AdaptiveDPI and a fetched origin/main ref, and then either
#   * the local main branch equal to origin/main, or
#   * a detached HEAD whose commit is an ancestor of origin/main.
# A missing, shallow or foreign remote fails closed. Freshness of origin/main
# cannot be proven offline: comparing the local ref with the real remote needs
# network access, so the caller must fetch first. A stale origin/main cannot
# silently widen what is accepted: a detached commit must be reachable from it,
# and a local main must equal it exactly.
$branch = Get-GitValue @('rev-parse', '--abbrev-ref', 'HEAD') 'the current git branch'
$headCommit = Get-GitValue @('rev-parse', 'HEAD') 'HEAD'
$onMain = $branch -ceq 'main'
if (-not $onMain -and $branch -cne 'HEAD') {
    throw "Release assets must be built from main or from a detached CI checkout; current branch: $branch"
}

$originResult = Invoke-Git @('remote', 'get-url', 'origin')
if ($originResult.ExitCode -ne 0) {
    throw "git origin remote is not configured in $root; release assets are prepared only from $repository"
}
$originUrl = $originResult.Text.TrimEnd('/')
$trustedOrigin = $false
foreach ($pattern in @(
        '^https://github\.com/romafka28/adaptivedpi(\.git)?$',
        '^git@github\.com:romafka28/adaptivedpi(\.git)?$',
        '^ssh://git@github\.com/romafka28/adaptivedpi(\.git)?$')) {
    if ($originUrl -imatch $pattern) {
        $trustedOrigin = $true
        break
    }
}
if (-not $trustedOrigin) {
    throw "origin must point at github.com/$repository; found '$originUrl'"
}

$shallow = Get-GitValue @('rev-parse', '--is-shallow-repository') 'the repository depth'
if ($shallow -ine 'false') {
    throw 'Repository is shallow: ancestry of origin/main cannot be proven; run git fetch --unshallow before preparing release assets'
}

$originMainResult = Invoke-Git @('rev-parse', '--quiet', '--verify', 'refs/remotes/origin/main^{commit}')
if ($originMainResult.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($originMainResult.Text)) {
    throw "origin/main is unavailable or stale: refs/remotes/origin/main is missing; run 'git fetch origin main' before preparing release assets"
}
$originMain = $originMainResult.Text

if ($onMain) {
    $localMain = Get-GitValue @('rev-parse', '--quiet', '--verify', 'refs/heads/main^{commit}') 'the local main branch'
    if ($localMain -cne $originMain) {
        throw "Local main $localMain does not match origin/main $originMain; push or fetch before preparing release assets"
    }
    if ($headCommit -cne $localMain) {
        throw "HEAD $headCommit is not the local main tip $localMain"
    }
}
else {
    $ancestor = Invoke-Git @('merge-base', '--is-ancestor', $headCommit, $originMain)
    if ($ancestor.ExitCode -ne 0) {
        throw "Detached HEAD $headCommit is not an ancestor of origin/main $originMain; a release must be built from a tagged commit of protected main"
    }
}

# Resolve the expected tag ref directly instead of git describe: describe may
# pick any of several tags on the same commit, which would hide a wrong tag.
$tagResult = Invoke-Git @('rev-parse', '--quiet', '--verify', "refs/tags/v$Version^{commit}")
if ($tagResult.ExitCode -ne 0 -or $tagResult.Text -cne $headCommit) {
    throw "HEAD must be tagged exactly v$Version to prepare release assets"
}

$dirty = Invoke-Git @('status', '--porcelain', '--untracked-files=normal')
if ($dirty.ExitCode -ne 0 -or -not [string]::IsNullOrEmpty($dirty.Text)) {
    throw 'Release tree must be clean, including untracked files'
}

if ($onMain) {
    Write-Output "Provenance verified: local main equals origin/main $originMain; tag v$Version points at HEAD."
}
else {
    Write-Output "Provenance verified: detached HEAD $headCommit is tagged v$Version and is an ancestor of origin/main $originMain."
}
Write-Output 'Remote branch protection is still a CI/remote property; this script only proves the local checkout matches the fetched origin/main.'

if ($CheckOnly) {
    Write-Output "Preflight passed for v$Version at $headCommit (-CheckOnly: nothing was built or packaged)."
    return
}
}

# Resolve the official WinDivert ZIP in the body, after the Publish throw
# and (Release set) after the CheckOnly return: an explicit non-empty
# -WinDivertPackage wins, otherwise the env default already bound applies.
if ([string]::IsNullOrWhiteSpace($WinDivertPackage)) {
    throw 'WinDivert package ZIP is required: pass -WinDivertPackage <path to WinDivert-2.2.2-A.zip> or set the ADPI_WINDIVERT_PACKAGE environment variable.'
}
if (-not (Test-Path -LiteralPath $WinDivertPackage -PathType Leaf)) {
    throw "WinDivert package ZIP not found: $WinDivertPackage"
}
$winDivertTrustPath = Join-Path $root 'installer/windivert-trust.json'
$winDivertTrust = Get-Content -LiteralPath $winDivertTrustPath -Raw | ConvertFrom-Json
$winDivertItem = Get-Item -LiteralPath $WinDivertPackage
if ($winDivertItem.Length -ne [long]$winDivertTrust.package_size) {
    throw "WinDivert package ZIP size $($winDivertItem.Length) does not match installer/windivert-trust.json package_size $($winDivertTrust.package_size): $WinDivertPackage"
}
$winDivertHash = (Get-FileHash -LiteralPath $WinDivertPackage -Algorithm SHA256).Hash.ToLowerInvariant()
if ($winDivertHash -cne ([string]$winDivertTrust.package_sha256).ToLowerInvariant()) {
    throw "WinDivert package ZIP SHA-256 $winDivertHash does not match installer/windivert-trust.json: $WinDivertPackage"
}

if (Test-Path -LiteralPath $dist) {
    throw "Dist directory already exists: $dist"
}

# Build with machine-readable messages so packaging uses exactly the artifacts
# this build produced (fresh or rebuilt), never a leftover executable of an
# older source tree such as a stale adpi-service.exe.
# Start-Process keeps cargo's stderr out of the PowerShell error stream:
# with ErrorActionPreference = Stop a native command writing progress to stderr
# would terminate the script before the build even finishes.
$buildStdout = Join-Path ([System.IO.Path]::GetTempPath()) "adpi-release-build-$PID.out"
$buildStderr = Join-Path ([System.IO.Path]::GetTempPath()) "adpi-release-build-$PID.err"
$cargo = (Get-Command cargo -ErrorAction Stop).Source
# Build only the two packaged crates by name. A later workspace member
# (for example the adpi-window test orchestrator) must not silently join the
# release artifact set just because it was added to the workspace manifest.
$cargoArguments = @(
    'build', '--release', '-p', 'adpi-cli', '-p', 'adpi-service', '--locked',
    '--target', $target, '--message-format=json'
)
try {
    $build = Start-Process -FilePath $cargo -ArgumentList $cargoArguments -WorkingDirectory $root -NoNewWindow -Wait -PassThru -RedirectStandardOutput $buildStdout -RedirectStandardError $buildStderr
    $buildExit = $build.ExitCode
    if ($buildExit -ne 0) {
        $tail = @(Get-Content -LiteralPath $buildStderr -Tail 40 -ErrorAction SilentlyContinue)
        $detail = if ($tail.Count -gt 0) { ($tail -join [Environment]::NewLine) } else { 'no compiler output captured' }
        throw ("cargo build failed (exit $buildExit)" + [Environment]::NewLine + $detail)
    }
    $buildMessages = @(Get-Content -LiteralPath $buildStdout -ErrorAction SilentlyContinue)
}
finally {
    Remove-Item -LiteralPath $buildStdout -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $buildStderr -Force -ErrorAction SilentlyContinue
}

$releaseDir = Join-Path $root "target/$target/release"
$builtExecutables = New-Object 'System.Collections.Generic.List[string]'
foreach ($line in @($buildMessages)) {
    if ($line -isnot [string]) {
        continue
    }
    $trimmed = $line.Trim()
    if (-not $trimmed.StartsWith('{')) {
        continue
    }
    try {
        $message = $trimmed | ConvertFrom-Json
    }
    catch {
        continue
    }
    if ($message.reason -cne 'compiler-artifact' -or $null -eq $message.executable) {
        continue
    }
    $executable = [string]$message.executable
    if ((Split-Path -Parent $executable) -cne $releaseDir) {
        continue
    }
    $builtExecutables.Add((Split-Path -Leaf $executable))
}

$allowedBinaries = @('adpi-cli.exe', 'adpi-service.exe')
$expectedBinaries = @($builtExecutables | Where-Object { $allowedBinaries -ccontains $_ } | Sort-Object -Unique)
if (-not ($expectedBinaries -ccontains 'adpi-cli.exe')) {
    throw 'cargo build did not report adpi-cli.exe as an artifact; refusing to package an unknown binary set'
}
foreach ($name in $expectedBinaries) {
    if (-not (Test-Path -LiteralPath (Join-Path $releaseDir $name) -PathType Leaf)) {
        throw "cargo reported $name but $(Join-Path $releaseDir $name) is missing"
    }
}

# Cargo's own bookkeeping executables (build scripts) live in subdirectories;
# a copy in the release root is not a release artifact.
$onDisk = @(Get-ChildItem -LiteralPath $releaseDir -Filter '*.exe' -File | Where-Object { $_.Name -notmatch '^build' })
$stale = @($onDisk | Where-Object { $allowedBinaries -ccontains $_.Name -and -not ($expectedBinaries -ccontains $_.Name) })
if ($stale.Count -gt 0) {
    throw ("Stale build output $(($stale.Name) -join ', ') exists in $releaseDir but was not produced by this build; " +
        'remove it (cargo clean) and rebuild instead of packaging an old executable')
}
# Anything outside the two packaged names (for example adpi-window.exe left
# by a prior release-profile workspace build) is ignored with a warning: the
# packaged set comes only from $expectedBinaries, and stale copies of the
# packaged names themselves still fail hard above.
$unexpected = @($onDisk | Where-Object { $allowedBinaries -cnotcontains $_.Name })
foreach ($name in @($unexpected | ForEach-Object { $_.Name } | Sort-Object -Unique)) {
    Write-Warning "Ignoring non-packaged executable in release dir: $name (only $($allowedBinaries -join ', ') are packaged; remove it or run cargo clean)"
}
$binaries = @($expectedBinaries | ForEach-Object { Get-Item -LiteralPath (Join-Path $releaseDir $_) })

$configSource = Join-Path $root 'config'
$configNames = @('service.toml', 'domains.toml', 'strategies.toml')
foreach ($name in $configNames) {
    if (-not (Test-Path -LiteralPath (Join-Path $configSource $name) -PathType Leaf)) {
        throw "Missing release config: $name"
    }
}

# The prebuilt CLI install and adpi-window preflight both require the Task 8
# verifier script beside the CLI. Ship it as a manifest asset so a packaged
# directory is self-contained: an operator must not have to hand-copy it into
# a protected location.
$verifierSource = Join-Path $root 'scripts/verify-windivert-package.ps1'
if (-not (Test-Path -LiteralPath $verifierSource -PathType Leaf)) {
    throw "Missing WinDivert verifier script: $verifierSource"
}
$verifierName = 'verify-windivert-package.ps1'

# Validate the configs with the release binary before anything is packaged.
$configCheck = Invoke-Cli @('config', 'validate', $configSource)
if ($configCheck.ExitCode -ne 0) {
    $detail = if ([string]::IsNullOrWhiteSpace($configCheck.Text)) {
        'no diagnostic output captured'
    }
    else {
        $configCheck.Text
    }
    throw ("Configuration validation failed for $configSource (exit $($configCheck.ExitCode))" +
        [Environment]::NewLine + $detail)
}

# Dist ownership: create it without -Force, so the script only ever deletes a
# directory it created itself in this run. A directory that appears
# concurrently makes New-Item fail and leaves the flag false.
$distCreated = $false
try {
    New-Item -ItemType Directory -Path $dist | Out-Null
    $distCreated = $true

    foreach ($binary in $binaries) {
        Copy-Item -LiteralPath $binary.FullName -Destination (Join-Path $dist $binary.Name)
    }
    foreach ($name in $configNames) {
        Copy-Item -LiteralPath (Join-Path $configSource $name) -Destination (Join-Path $dist $name)
    }
    Copy-Item -LiteralPath $verifierSource -Destination (Join-Path $dist $verifierName)

    $binaryNames = @($binaries | ForEach-Object { $_.Name })
    $assetNames = @((@($binaryNames) + @($configNames) + @($verifierName)) | Sort-Object -Unique)

    if (-not $isPayloadOnly) {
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
    # verify-windivert-package.ps1 is an installable support script, not a
    # driver: the updater classifies that exact name as a verifier asset.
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
        'UNSIGNED: release.json carries the placeholder attestation signature; run scripts/release-sign.ps1 with the owner key before publishing.',
        'BLOCKED: publication stays disabled; signing is a manual owner step (scripts/release-sign.ps1) with the pinned P-256 key.',
        'Assets: the release build is limited to -p adpi-cli -p adpi-service; executable names are limited to adpi-cli.exe (required) and adpi-service.exe, and the set is whatever the current cargo build reports, plus service.toml, domains.toml, strategies.toml and verify-windivert-package.ps1.',
        'BLOCKED: clean-machine admin install/uninstall and live driver gates have not run on a real service.',
        'BLOCKED: loopback self-test, queue overflow and runtime/soak gates (soak at final HEAD) have not run.',
        'BLOCKED: publication is manual; the HTTPS transport and the pinned P-256 trust are implemented in the client.',
        'See docs/security-review.md and docs/release-checklist.md.'
    )
    [System.IO.File]::WriteAllText(
        (Join-Path $dist 'release-blocked.txt'),
        (($blockedLines -join [Environment]::NewLine) + [Environment]::NewLine),
        [System.Text.UTF8Encoding]::new($false))

    $validatorPath = Join-Path $PSScriptRoot 'validate-release-manifest.ps1'
    & $validatorPath -Path (Join-Path $dist 'release.json') -AssetDirectory $dist
    }

    # Stage the embedded payload, build adpi-setup with it and copy the
    # result into the dist directory as AdaptiveDPI-Setup.exe. The setup
    # binary is never a release.json subject; in Release mode its hash only
    # gains a line in checksums.txt.
    $setupName = 'AdaptiveDPI-Setup.exe'
    $payloadStageRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("adpi-payload-" + $PID + "-" + [System.Guid]::NewGuid().ToString('N'))
    $payloadStageDir = Join-Path $payloadStageRoot 'payload'
    $payloadZip = Join-Path $payloadStageRoot 'payload.zip'
    try {
        New-Item -ItemType Directory -Path $payloadStageDir | Out-Null
        foreach ($name in $assetNames) {
            Copy-Item -LiteralPath (Join-Path $dist $name) -Destination (Join-Path $payloadStageDir $name)
        }
        # Build the native desktop GUI specifically for the setup payload (not a
        # release.json updater asset).
        $guiBuildStdout = Join-Path ([System.IO.Path]::GetTempPath()) "adpi-gui-build-$PID.out"
        $guiBuildStderr = Join-Path ([System.IO.Path]::GetTempPath()) "adpi-gui-build-$PID.err"
        try {
            $guiBuild = Start-Process -FilePath $cargo -ArgumentList @('build', '--release', '-p', 'adpi-gui', '--locked', '--target', $target) -WorkingDirectory $root -NoNewWindow -Wait -PassThru -RedirectStandardOutput $guiBuildStdout -RedirectStandardError $guiBuildStderr
            if ($guiBuild.ExitCode -ne 0) {
                $tail = @(Get-Content -LiteralPath $guiBuildStderr -Tail 40 -ErrorAction SilentlyContinue)
                $detail = if ($tail.Count -gt 0) { ($tail -join [Environment]::NewLine) } else { 'no compiler output captured' }
                throw ("adpi-gui build failed (exit $($guiBuild.ExitCode))" + [Environment]::NewLine + $detail)
            }
        }
        finally {
            Remove-Item -LiteralPath $guiBuildStdout -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $guiBuildStderr -Force -ErrorAction SilentlyContinue
        }
        $guiSource = Join-Path $releaseDir 'adpi-gui.exe'
        if (-not (Test-Path -LiteralPath $guiSource -PathType Leaf)) {
            throw "adpi-gui build did not produce $guiSource"
        }
        $extraPayload = [ordered]@{
            'adpi-gui.exe' = $guiSource
            'WinDivert-2.2.2-A.zip' = $WinDivertPackage
            'WinDivert-NOTICE.txt' = Join-Path $root 'installer/WinDivert-NOTICE.txt'
            'WinDivert-SOURCE-OFFER.txt' = Join-Path $root 'installer/WinDivert-SOURCE-OFFER.txt'
            'LICENSE' = Join-Path $root 'LICENSE'
            'README.setup.txt' = Join-Path $root 'installer/README.setup.txt'
        }
        foreach ($entry in $extraPayload.GetEnumerator()) {
            if (-not (Test-Path -LiteralPath $entry.Value -PathType Leaf)) {
                throw "Missing payload file: $($entry.Value)"
            }
            Copy-Item -LiteralPath $entry.Value -Destination (Join-Path $payloadStageDir $entry.Key)
        }
        $payloadNames = @(@($assetNames) + @($extraPayload.Keys) | Sort-Object -Unique)
        $payloadSums = foreach ($name in $payloadNames) {
            $hash = (Get-FileHash -LiteralPath (Join-Path $payloadStageDir $name) -Algorithm SHA256).Hash.ToLowerInvariant()
            "$hash  $name"
        }
        [System.IO.File]::WriteAllText((Join-Path $payloadStageDir 'SHA256SUMS.txt'), (($payloadSums -join [Environment]::NewLine) + [Environment]::NewLine), [System.Text.UTF8Encoding]::new($false))
        Compress-Archive -Path (Join-Path $payloadStageDir '*') -DestinationPath $payloadZip -CompressionLevel Optimal
        $previousPayloadZip = [System.Environment]::GetEnvironmentVariable('ADPI_PAYLOAD_ZIP')
        [System.Environment]::SetEnvironmentVariable('ADPI_PAYLOAD_ZIP', $payloadZip)
        try {
            $setupBuildStdout = Join-Path ([System.IO.Path]::GetTempPath()) "adpi-setup-build-$PID.out"
            $setupBuildStderr = Join-Path ([System.IO.Path]::GetTempPath()) "adpi-setup-build-$PID.err"
            try {
                $setupBuild = Start-Process -FilePath $cargo -ArgumentList @('build', '--release', '-p', 'adpi-setup', '--locked', '--target', $target) -WorkingDirectory $root -NoNewWindow -Wait -PassThru -RedirectStandardOutput $setupBuildStdout -RedirectStandardError $setupBuildStderr
                if ($setupBuild.ExitCode -ne 0) {
                    $tail = @(Get-Content -LiteralPath $setupBuildStderr -Tail 40 -ErrorAction SilentlyContinue)
                    $detail = if ($tail.Count -gt 0) { ($tail -join [Environment]::NewLine) } else { 'no compiler output captured' }
                    throw ("adpi-setup build failed (exit $($setupBuild.ExitCode))" + [Environment]::NewLine + $detail)
                }
            }
            finally {
                Remove-Item -LiteralPath $setupBuildStdout -Force -ErrorAction SilentlyContinue
                Remove-Item -LiteralPath $setupBuildStderr -Force -ErrorAction SilentlyContinue
            }
        }
        finally {
            [System.Environment]::SetEnvironmentVariable('ADPI_PAYLOAD_ZIP', $previousPayloadZip)
        }
        $setupSource = Join-Path $root "target/$target/release/adpi-setup.exe"
        if (-not (Test-Path -LiteralPath $setupSource -PathType Leaf)) {
            throw "adpi-setup build did not produce $setupSource"
        }
        Copy-Item -LiteralPath $setupSource -Destination (Join-Path $dist $setupName)
        if (-not $isPayloadOnly) {
            $setupFile = Get-Item -LiteralPath (Join-Path $dist $setupName)
            if (-not ($setupFile -is [System.IO.FileInfo])) {
                throw "Release asset is not a file: $setupName"
            }
            $setupHash = (Get-FileHash -LiteralPath $setupFile.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            Add-Content -LiteralPath (Join-Path $dist 'checksums.txt') -Value "$setupHash  $setupName" -Encoding ASCII

            # Separate signed manifest for full-app setup updates so legacy
            # clients reading release.json remain 100% compatible.
            $setupManifest = [ordered]@{
                version = $Version
                channel = $channel
                assets = @(
                    [ordered]@{
                        name = $setupName
                        url = "$downloadBase/v$Version/$setupName"
                        size = $setupFile.Length
                    }
                )
                checksums = [ordered]@{
                    $setupName = $setupHash
                }
                attestation = [ordered]@{
                    predicate_type = $attestationType
                    subjects = @(
                        [ordered]@{
                            name = $setupName
                            sha256 = $setupHash
                        }
                    )
                    signature = $unsignedSignature
                }
            }
            $setupManifestJson = ConvertTo-Json -InputObject $setupManifest -Depth 6
            [System.IO.File]::WriteAllText(
                (Join-Path $dist 'setup-release.json'),
                $setupManifestJson,
                [System.Text.UTF8Encoding]::new($false))
        }
    }
    finally {
        if (Test-Path -LiteralPath $payloadStageRoot) {
            Remove-Item -LiteralPath $payloadStageRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
catch {
    $failure = $_
    # Never mask the packaging error with a cleanup error, and never touch a
    # dist directory this run did not create.
    if ($distCreated -and (Test-Path -LiteralPath $dist)) {
        try {
            Remove-Item -LiteralPath $dist -Recurse -Force -ErrorAction Stop
            Write-Output "Removed partial dist directory after failure: $dist"
        }
        catch {
            Write-Warning "Could not remove partial dist directory $dist : $($_.Exception.Message)"
        }
    }
    throw $failure
}

if ($isPayloadOnly) {
    Write-Output "Prepared payload setup in $dist"
    Write-Output 'Publication remains disabled until signing and the remaining checklist items are approved.'
}
else {
    Write-Output "Prepared unsigned release assets in $dist"
    Write-Output 'Publication remains disabled until signing, admin/live/loopback/runtime gates and the remaining checklist items are approved.'
}
