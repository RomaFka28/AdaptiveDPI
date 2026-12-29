#Requires -Version 5.1
<#
.SYNOPSIS
Checks upstream zapret releases metadata and verifies SHA-256 asset digests.

.DESCRIPTION
Reads GitHub release metadata (or an offline JSON fixture via -FixturePath),
strictly validates asset.digest in the form sha256:<64 hex>, optionally checks
a local file's SHA-256 hash without executing it, and extracts notable strategy
flags and domain mentions from release notes for manual review.

Never downloads or executes third-party binaries or archives.
Compatible with Windows PowerShell 5.1 and PowerShell 7+.

.PARAMETER Repositories
GitHub repositories in owner/repo form. Defaults to
Flowseal/zapret-discord-youtube and bol-van/zapret.

.PARAMETER FixturePath
Optional path to a local JSON file containing release metadata. Disables all
network access.

.PARAMETER LocalFile
Optional path to a local file to compare against an asset's sha256 digest.
The file is hashed read-only and never executed.

.PARAMETER AssetName
Optional asset filename used to select which asset -LocalFile is compared
against. If omitted, matches the basename of -LocalFile (or the sole asset).

.PARAMETER OutputJson
Optional path to write the structured JSON report (UTF-8 without BOM).

.PARAMETER OutputMarkdown
Optional path to write the Markdown summary report (UTF-8 without BOM).

.PARAMETER MaxReleases
Maximum number of releases to inspect per repository (default 5).

.PARAMETER ApiBaseUrl
GitHub API base URL (default https://api.github.com).

.PARAMETER Strict
Exit with code 1 when any error or unverified/invalid/mismatched finding is
recorded.
#>
[CmdletBinding()]
param(
    [string[]]$Repositories = @('Flowseal/zapret-discord-youtube', 'bol-van/zapret'),
    [string]$FixturePath,
    [string]$LocalFile,
    [string]$AssetName,
    [string]$OutputJson,
    [string]$OutputMarkdown,
    [int]$MaxReleases = 5,
    [string]$ApiBaseUrl = 'https://api.github.com',
    [switch]$Strict
)

$ErrorActionPreference = 'Stop'

# Explicit regex constant kept standalone for strict validation and testability.
# Use \A...\z so .NET regex does not accept a trailing newline before $.
$script:Sha256DigestRegex = '\Asha256:[0-9a-fA-F]{64}\z'

function Test-Sha256DigestFormat {
    param([AllowNull()][string]$Digest)
    if ($null -eq $Digest -or $Digest.Length -eq 0) {
        return $false
    }
    return [System.Text.RegularExpressions.Regex]::IsMatch(
        $Digest,
        $script:Sha256DigestRegex,
        [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
    )
}

function Compare-Sha256Digest {
    param(
        [Parameter(Mandatory = $true)][string]$ExpectedDigest,
        [Parameter(Mandatory = $true)][string]$ActualHex
    )
    if (-not (Test-Sha256DigestFormat -Digest $ExpectedDigest)) {
        return $false
    }
    $expectedHex = $ExpectedDigest.Substring(7).ToLowerInvariant()
    $normalizedActual = $ActualHex.Trim().ToLowerInvariant()
    if ($normalizedActual.Length -ne 64) {
        return $false
    }
    return [string]::Equals($expectedHex, $normalizedActual, [System.StringComparison]::Ordinal)
}

function Escape-MarkdownText {
    param([AllowNull()][string]$Text)
    if ($null -eq $Text) {
        return ''
    }
    $clean = $Text -replace "`r`n", ' ' -replace "`r", ' ' -replace "`n", ' '
    $clean = $clean.Replace('\', '\\')
    $clean = $clean.Replace('`', '\`')
    $clean = $clean.Replace('|', '\|')
    $clean = $clean.Replace('<', '&lt;').Replace('>', '&gt;')
    $clean = $clean.Replace('[', '\[').Replace(']', '\]')
    return $clean.Trim()
}

function Escape-MarkdownTableCell {
    param([AllowNull()][string]$Text)
    $escaped = Escape-MarkdownText -Text $Text
    if ($escaped.Length -gt 120) {
        return $escaped.Substring(0, 117) + '...'
    }
    return $escaped
}

function Write-Utf8NoBom {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Content
    )
    $parent = Split-Path -Parent $Path
    if (-not [string]::IsNullOrEmpty($parent) -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function Get-ObjectPropertyValue {
    param(
        [AllowNull()]$Object,
        [Parameter(Mandatory = $true)][string]$Name
    )
    if ($null -eq $Object) {
        return $null
    }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -eq $prop) {
        return $null
    }
    return $prop.Value
}

function Get-NotableMentions {
    param([AllowNull()][string]$Body)

    $strategySet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $domainSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    if ([string]::IsNullOrWhiteSpace($Body)) {
        return [pscustomobject]@{
            strategies = @()
            domains    = @()
        }
    }

    # Strategy CLI flags and known zapret strategy keywords.
    $strategyPatterns = @(
        '--dpi-desync(?:-[a-z0-9-]+)?',
        '--hostlist(?:-[a-z0-9-]+)?',
        '--ipset(?:-[a-z0-9-]+)?',
        '\b(?:multisplit|multidisorder|fakedsplit|fakeddisorder|syndata|badseq|badsum|md5sig|datanoack)\b',
        '\bgeneral\s*\(ALT[0-9A-Za-z._-]*\)',
        '\b(?:winws|nfqws|tpws)\b'
    )

    foreach ($pattern in $strategyPatterns) {
        $matches = [System.Text.RegularExpressions.Regex]::Matches(
            $Body,
            $pattern,
            [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
        )
        foreach ($m in $matches) {
            $val = ($m.Value -replace '\s+', ' ').Trim()
            if ($val.Length -gt 0) {
                [void]$strategySet.Add($val.ToLowerInvariant())
            }
        }
    }

    # Domain mentions (conservative TLD filter to skip filenames like .zip/.bat/.exe/.md).
    $ignoredSuffixes = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($ext in @('zip', 'rar', '7z', 'gz', 'tar', 'xz', 'bat', 'cmd', 'exe', 'dll', 'sys', 'txt', 'md', 'json', 'ps1', 'sh', 'yml', 'yaml', 'log', 'ini', 'cfg', 'conf', 'list', 'bin', 'sha256', 'pem', 'crt', 'py', 'rs', 'js', 'ts', 'toml', 'lock')) {
        [void]$ignoredSuffixes.Add($ext)
    }

    $domainRegex = '\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|gg|app|tv|ru|su|by|kz|me|dev|xyz|info|biz|co|cc|cloud|online|site|stream|video|media|cdn|tech|pro|top|club|live|watch|news|ai|uk|de|fr|nl|pl|se|fi|us|eu)\b'
    $domainMatches = [System.Text.RegularExpressions.Regex]::Matches(
        $Body,
        $domainRegex,
        [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
    )
    foreach ($m in $domainMatches) {
        $candidate = $m.Value.ToLowerInvariant()
        $parts = $candidate.Split('.')
        $tld = $parts[$parts.Length - 1]
        if ($ignoredSuffixes.Contains($tld)) {
            continue
        }
        [void]$domainSet.Add($candidate)
    }

    $strategies = @($strategySet | Sort-Object)
    $domains = @($domainSet | Sort-Object)
    return [pscustomobject]@{
        strategies = $strategies
        domains    = $domains
    }
}

function ConvertTo-Array {
    param([AllowNull()]$Value)
    if ($null -eq $Value) {
        return @()
    }
    if ($Value -is [System.Array]) {
        return @($Value)
    }
    return @($Value)
}

function Parse-JsonSafely {
    param([AllowNull()][string]$RawText)
    if ([string]::IsNullOrWhiteSpace($RawText)) {
        return [pscustomobject]@{
            status = 'empty_response'
            data   = $null
            error  = 'Empty or whitespace-only response'
        }
    }
    try {
        if ($PSVersionTable.PSVersion.Major -ge 7) {
            # PS 7+ unrolls '[]' to $null without -NoEnumerate.
            $parsed = $RawText | ConvertFrom-Json -NoEnumerate
        }
        else {
            $parsed = $RawText | ConvertFrom-Json
        }
        if ($null -eq $parsed) {
            return [pscustomobject]@{
                status = 'empty_response'
                data   = $null
                error  = 'JSON payload evaluated to null'
            }
        }
        return [pscustomobject]@{
            status = 'ok'
            data   = $parsed
            error  = $null
        }
    }
    catch {
        return [pscustomobject]@{
            status = 'invalid_json'
            data   = $null
            error  = $_.Exception.Message
        }
    }
}

function Fetch-RepositoryReleases {
    param(
        [Parameter(Mandatory = $true)][string]$Repository,
        [Parameter(Mandatory = $true)][string]$BaseUrl,
        [Parameter(Mandatory = $true)][int]$Limit
    )
    $trimmedBase = $BaseUrl.TrimEnd('/')
    $uri = '{0}/repos/{1}/releases?per_page={2}' -f $trimmedBase, $Repository, $Limit
    $headers = @{
        'User-Agent' = 'AdaptiveDPI-upstream-watch/1.0'
        'Accept'     = 'application/vnd.github+json'
    }
    if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_TOKEN)) {
        $headers['Authorization'] = 'Bearer ' + $env:GITHUB_TOKEN
    }
    try {
        $response = Invoke-WebRequest -Uri $uri -Headers $headers -Method Get -UseBasicParsing -ErrorAction Stop
        $content = [string]$response.Content
        return (Parse-JsonSafely -RawText $content)
    }
    catch {
        return [pscustomobject]@{
            status = 'fetch_error'
            data   = $null
            error  = $_.Exception.Message
        }
    }
}

function Test-StatusIsFinding {
    param([Parameter(Mandatory = $true)][string]$Status)
    switch ($Status) {
        'verified' { return $false }
        'digest_present_unverified' { return $false }
        default { return $true }
    }
}

# Deduplicate repository list preserving order (case-insensitive).
$repoSeen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$uniqueRepos = New-Object 'System.Collections.Generic.List[string]'
foreach ($r in $Repositories) {
    if ([string]::IsNullOrWhiteSpace($r)) { continue }
    $trimmed = $r.Trim()
    if ($repoSeen.Add($trimmed)) {
        [void]$uniqueRepos.Add($trimmed)
    }
}

# Optional local file hashing (never executed).
$localFileProvided = -not [string]::IsNullOrWhiteSpace($LocalFile)
$localFileExists = $false
$localFileSha256 = $null
$targetAssetName = $null
$localFileMatched = $false

if ($localFileProvided) {
    if (Test-Path -LiteralPath $LocalFile -PathType Leaf) {
        $localFileExists = $true
        $localFileSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $LocalFile).Hash.ToLowerInvariant()
        if (-not [string]::IsNullOrWhiteSpace($AssetName)) {
            $targetAssetName = $AssetName.Trim()
        }
        else {
            $targetAssetName = [System.IO.Path]::GetFileName($LocalFile)
        }
    }
}

# Load fixture once if provided (offline mode).
$fixtureParsed = $null
$fixtureMap = @{}
$fixtureIsMap = $false

if (-not [string]::IsNullOrWhiteSpace($FixturePath)) {
    if (-not (Test-Path -LiteralPath $FixturePath -PathType Leaf)) {
        $fixtureParsed = [pscustomobject]@{
            status = 'fixture_missing'
            data   = $null
            error  = "Fixture file not found: $FixturePath"
        }
    }
    else {
        $rawFixture = [System.IO.File]::ReadAllText($FixturePath, [System.Text.Encoding]::UTF8)
        $fixtureParsed = Parse-JsonSafely -RawText $rawFixture
        if ($fixtureParsed.status -eq 'ok') {
            $data = $fixtureParsed.data
            if ($data -isnot [System.Array]) {
                $hasTagName = ($null -ne $data.PSObject.Properties['tag_name'])
                $hasAssets = ($null -ne $data.PSObject.Properties['assets'])
                if (-not $hasTagName -and -not $hasAssets) {
                    $props = @($data.PSObject.Properties)
                    $looksLikeRepoMap = $props.Count -gt 0
                    foreach ($p in $props) {
                        if ($p.Name -notmatch '^[^/\s]+/[^/\s]+$') {
                            $looksLikeRepoMap = $false
                            break
                        }
                    }
                    if ($looksLikeRepoMap) {
                        $fixtureIsMap = $true
                        foreach ($p in $props) {
                            $fixtureMap[$p.Name.ToLowerInvariant()] = $p.Value
                        }
                    }
                }
            }
        }
    }
}

$repoResults = New-Object 'System.Collections.Generic.List[object]'
$seenReleases = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$seenAssets = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$allStrategies = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$allDomains = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$findings = New-Object 'System.Collections.Generic.List[object]'
$seenFindings = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

function Add-Finding {
    param(
        [string]$Repository,
        [string]$Tag,
        [string]$Asset,
        [string]$Status,
        [string]$Message
    )
    $key = ('{0}|{1}|{2}|{3}|{4}' -f $Repository, $Tag, $Asset, $Status, $Message)
    if ($seenFindings.Add($key)) {
        [void]$findings.Add([pscustomobject]@{
            repository = $Repository
            tag_name   = $Tag
            asset_name = $Asset
            status     = $Status
            message    = $Message
        })
    }
}

if ($localFileProvided -and -not $localFileExists) {
    Add-Finding -Repository '' -Tag '' -Asset $LocalFile -Status 'local_file_missing' -Message 'Specified -LocalFile does not exist.'
}

$totalReleases = 0
$totalAssets = 0
$verifiedCount = 0
$digestValidUnverifiedCount = 0
$missingDigestCount = 0
$invalidDigestCount = 0
$mismatchCount = 0

foreach ($repo in $uniqueRepos) {
    $releasePayload = $null
    if (-not [string]::IsNullOrWhiteSpace($FixturePath)) {
        if ($fixtureParsed.status -ne 'ok') {
            $releasePayload = $fixtureParsed
        }
        elseif ($fixtureIsMap) {
            $repoKey = $repo.ToLowerInvariant()
            if ($fixtureMap.ContainsKey($repoKey)) {
                $val = $fixtureMap[$repoKey]
                if ($null -eq $val) {
                    $releasePayload = [pscustomobject]@{ status = 'empty_response'; data = $null; error = 'Repository entry is null' }
                }
                else {
                    $releasePayload = [pscustomobject]@{ status = 'ok'; data = $val; error = $null }
                }
            }
            else {
                $releasePayload = [pscustomobject]@{ status = 'no_releases'; data = @(); error = 'Repository not present in fixture' }
            }
        }
        else {
            $releasePayload = $fixtureParsed
        }
    }
    else {
        $releasePayload = Fetch-RepositoryReleases -Repository $repo -BaseUrl $ApiBaseUrl -Limit $MaxReleases
    }

    if ($releasePayload.status -ne 'ok') {
        $st = $releasePayload.status
        $err = [string]$releasePayload.error
        Add-Finding -Repository $repo -Tag '' -Asset '' -Status $st -Message $err
        [void]$repoResults.Add([pscustomobject]@{
            repository = $repo
            status     = $st
            error      = $err
            releases   = @()
        })
        continue
    }

    $rawReleases = ConvertTo-Array -Value $releasePayload.data
    if ($rawReleases.Count -eq 0) {
        Add-Finding -Repository $repo -Tag '' -Asset '' -Status 'no_releases' -Message 'Release list is empty.'
        [void]$repoResults.Add([pscustomobject]@{
            repository = $repo
            status     = 'no_releases'
            error      = $null
            releases   = @()
        })
        continue
    }

    $processedReleases = New-Object 'System.Collections.Generic.List[object]'
    $repoHasFinding = $false
    $limit = if ($MaxReleases -gt 0) { $MaxReleases } else { $rawReleases.Count }
    $countForRepo = 0

    foreach ($rel in $rawReleases) {
        if ($countForRepo -ge $limit) { break }
        if ($null -eq $rel) { continue }

        $tag = [string](Get-ObjectPropertyValue -Object $rel -Name 'tag_name')
        if ([string]::IsNullOrWhiteSpace($tag)) {
            $tag = '<untagged>'
        }
        $relKey = ('{0}|{1}' -f $repo, $tag)
        if (-not $seenReleases.Add($relKey)) {
            continue
        }
        $countForRepo++
        $totalReleases++

        $publishedAt = [string](Get-ObjectPropertyValue -Object $rel -Name 'published_at')
        $htmlUrl = [string](Get-ObjectPropertyValue -Object $rel -Name 'html_url')
        $body = [string](Get-ObjectPropertyValue -Object $rel -Name 'body')

        $mentions = Get-NotableMentions -Body $body
        foreach ($s in $mentions.strategies) { [void]$allStrategies.Add($s) }
        foreach ($d in $mentions.domains) { [void]$allDomains.Add($d) }

        $rawAssets = ConvertTo-Array -Value (Get-ObjectPropertyValue -Object $rel -Name 'assets')
        $processedAssets = New-Object 'System.Collections.Generic.List[object]'

        if ($rawAssets.Count -eq 0) {
            $repoHasFinding = $true
            Add-Finding -Repository $repo -Tag $tag -Asset '' -Status 'no_assets' -Message 'Release has no assets.'
            [void]$processedReleases.Add([pscustomobject]@{
                tag_name           = $tag
                published_at       = $publishedAt
                html_url           = $htmlUrl
                status             = 'no_assets'
                assets             = @()
                notable_strategies = @($mentions.strategies)
                notable_domains    = @($mentions.domains)
            })
            continue
        }

        $relHasFinding = $false
        $assetCount = $rawAssets.Count
        foreach ($asset in $rawAssets) {
            if ($null -eq $asset) { continue }
            $aName = [string](Get-ObjectPropertyValue -Object $asset -Name 'name')
            if ([string]::IsNullOrWhiteSpace($aName)) {
                $aName = '<unnamed>'
            }
            $assetKey = ('{0}|{1}|{2}' -f $repo, $tag, $aName)
            if (-not $seenAssets.Add($assetKey)) {
                continue
            }
            $totalAssets++

            $rawDigestProp = $asset.PSObject.Properties['digest']
            $rawDigest = if ($null -ne $rawDigestProp -and $null -ne $rawDigestProp.Value) {
                [string]$rawDigestProp.Value
            }
            else {
                $null
            }

            $assetStatus = ''
            $localHashOut = $null
            $note = ''

            $shouldCompareLocal = $false
            if ($localFileExists) {
                if ([string]::Equals($aName, $targetAssetName, [System.StringComparison]::OrdinalIgnoreCase)) {
                    $shouldCompareLocal = $true
                    $localFileMatched = $true
                }
                elseif ([string]::IsNullOrWhiteSpace($AssetName) -and $assetCount -eq 1 -and $uniqueRepos.Count -eq 1 -and $rawReleases.Count -eq 1) {
                    $shouldCompareLocal = $true
                    $localFileMatched = $true
                }
            }

            if ([string]::IsNullOrEmpty($rawDigest)) {
                $assetStatus = 'missing_digest'
                $missingDigestCount++
                $relHasFinding = $true
                $note = 'asset.digest is missing or empty'
                Add-Finding -Repository $repo -Tag $tag -Asset $aName -Status $assetStatus -Message $note
            }
            elseif (-not (Test-Sha256DigestFormat -Digest $rawDigest)) {
                $assetStatus = 'invalid_digest'
                $invalidDigestCount++
                $relHasFinding = $true
                $note = 'asset.digest does not match strict sha256:<64 hex> format'
                Add-Finding -Repository $repo -Tag $tag -Asset $aName -Status $assetStatus -Message $note
            }
            else {
                if ($shouldCompareLocal) {
                    $localHashOut = $localFileSha256
                    if (Compare-Sha256Digest -ExpectedDigest $rawDigest -ActualHex $localFileSha256) {
                        $assetStatus = 'verified'
                        $verifiedCount++
                        $note = 'local file SHA-256 matches asset.digest'
                    }
                    else {
                        $assetStatus = 'hash_mismatch'
                        $mismatchCount++
                        $relHasFinding = $true
                        $note = 'local file SHA-256 does not match asset.digest'
                        Add-Finding -Repository $repo -Tag $tag -Asset $aName -Status $assetStatus -Message $note
                    }
                }
                else {
                    $assetStatus = 'digest_present_unverified'
                    $digestValidUnverifiedCount++
                    $note = 'digest format valid (no local file compared)'
                }
            }

            [void]$processedAssets.Add([pscustomobject]@{
                name         = $aName
                digest       = $rawDigest
                local_sha256 = $localHashOut
                status       = $assetStatus
                note         = $note
            })
        }

        $relStatus = if ($relHasFinding) { 'findings' } else { 'ok' }
        if ($relHasFinding) { $repoHasFinding = $true }
        [void]$processedReleases.Add([pscustomobject]@{
            tag_name           = $tag
            published_at       = $publishedAt
            html_url           = $htmlUrl
            status             = $relStatus
            assets             = @($processedAssets.ToArray())
            notable_strategies = @($mentions.strategies)
            notable_domains    = @($mentions.domains)
        })
    }

    $repoStatus = if ($repoHasFinding) { 'findings' } else { 'ok' }
    [void]$repoResults.Add([pscustomobject]@{
        repository = $repo
        status     = $repoStatus
        error      = $null
        releases   = @($processedReleases.ToArray())
    })
}

if ($localFileProvided -and $localFileExists -and -not $localFileMatched) {
    Add-Finding -Repository '' -Tag '' -Asset $targetAssetName -Status 'local_file_unmatched' -Message 'Specified -LocalFile did not match any inspected release asset.'
}

$sortedStrategies = @($allStrategies | Sort-Object)
$sortedDomains = @($allDomains | Sort-Object)
$generatedAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
$overallStatus = if ($findings.Count -gt 0) { 'findings' } else { 'ok' }

$report = [pscustomobject]@{
    schema_version = 1
    generated_at   = $generatedAt
    mode           = if ([string]::IsNullOrWhiteSpace($FixturePath)) { 'network' } else { 'fixture' }
    overall_status = $overallStatus
    summary        = [pscustomobject]@{
        repositories_checked      = $uniqueRepos.Count
        releases_checked          = $totalReleases
        assets_checked            = $totalAssets
        verified_count            = $verifiedCount
        digest_valid_unverified   = $digestValidUnverifiedCount
        missing_digest_count      = $missingDigestCount
        invalid_digest_count      = $invalidDigestCount
        hash_mismatch_count       = $mismatchCount
        findings_count            = $findings.Count
        notable_strategies        = $sortedStrategies
        notable_domains           = $sortedDomains
    }
    findings     = @($findings.ToArray())
    repositories = @($repoResults.ToArray())
}

# Build Markdown summary safely.
$md = New-Object System.Text.StringBuilder
[void]$md.AppendLine('## Upstream Watch Report')
[void]$md.AppendLine('')
[void]$md.AppendLine(('- Generated: `{0}`' -f $generatedAt))
[void]$md.AppendLine(('- Mode: `{0}`' -f $report.mode))
[void]$md.AppendLine(('- Overall status: `{0}`' -f $overallStatus))
[void]$md.AppendLine(('- Repositories: {0} | Releases: {1} | Assets: {2} | Findings: {3}' -f $uniqueRepos.Count, $totalReleases, $totalAssets, $findings.Count))
[void]$md.AppendLine(('- Digest counts: verified={0}, valid_unverified={1}, missing={2}, invalid={3}, mismatch={4}' -f $verifiedCount, $digestValidUnverifiedCount, $missingDigestCount, $invalidDigestCount, $mismatchCount))
[void]$md.AppendLine('')
[void]$md.AppendLine('> Read-only metadata check. No upstream binaries or archives are downloaded or executed.')
[void]$md.AppendLine('')

if ($findings.Count -gt 0) {
    [void]$md.AppendLine('### Findings')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| Repository | Tag | Asset | Status | Details |')
    [void]$md.AppendLine('| --- | --- | --- | --- | --- |')
    foreach ($f in $findings) {
        [void]$md.AppendLine(('| {0} | {1} | {2} | `{3}` | {4} |' -f
            (Escape-MarkdownTableCell -Text $f.repository),
            (Escape-MarkdownTableCell -Text $f.tag_name),
            (Escape-MarkdownTableCell -Text $f.asset_name),
            (Escape-MarkdownTableCell -Text $f.status),
            (Escape-MarkdownTableCell -Text $f.message)
        ))
    }
    [void]$md.AppendLine('')
}

[void]$md.AppendLine('### Releases')
[void]$md.AppendLine('')
[void]$md.AppendLine('| Repository | Tag | Asset | Status | Digest |')
[void]$md.AppendLine('| --- | --- | --- | --- | --- |')
foreach ($repoItem in $repoResults) {
    if ($repoItem.releases.Count -eq 0) {
        [void]$md.AppendLine(('| {0} | - | - | `{1}` | {2} |' -f
            (Escape-MarkdownTableCell -Text $repoItem.repository),
            (Escape-MarkdownTableCell -Text $repoItem.status),
            (Escape-MarkdownTableCell -Text $repoItem.error)
        ))
        continue
    }
    foreach ($relItem in $repoItem.releases) {
        if ($relItem.assets.Count -eq 0) {
            [void]$md.AppendLine(('| {0} | {1} | - | `{2}` | - |' -f
                (Escape-MarkdownTableCell -Text $repoItem.repository),
                (Escape-MarkdownTableCell -Text $relItem.tag_name),
                (Escape-MarkdownTableCell -Text $relItem.status)
            ))
            continue
        }
        foreach ($assetItem in $relItem.assets) {
            $digestText = if ([string]::IsNullOrEmpty($assetItem.digest)) { '-' } else { Escape-MarkdownTableCell -Text $assetItem.digest }
            [void]$md.AppendLine(('| {0} | {1} | {2} | `{3}` | `{4}` |' -f
                (Escape-MarkdownTableCell -Text $repoItem.repository),
                (Escape-MarkdownTableCell -Text $relItem.tag_name),
                (Escape-MarkdownTableCell -Text $assetItem.name),
                (Escape-MarkdownTableCell -Text $assetItem.status),
                $digestText
            ))
        }
    }
}
[void]$md.AppendLine('')

if ($sortedStrategies.Count -gt 0 -or $sortedDomains.Count -gt 0) {
    [void]$md.AppendLine('### Notable mentions (manual triage)')
    [void]$md.AppendLine('')
    if ($sortedStrategies.Count -gt 0) {
        $escapedStrategies = @($sortedStrategies | ForEach-Object { '`' + (Escape-MarkdownText -Text $_) + '`' })
        [void]$md.AppendLine('- Strategies/flags: ' + ($escapedStrategies -join ', '))
    }
    if ($sortedDomains.Count -gt 0) {
        $escapedDomains = @($sortedDomains | ForEach-Object { '`' + (Escape-MarkdownText -Text $_) + '`' })
        [void]$md.AppendLine('- Domains: ' + ($escapedDomains -join ', '))
    }
    [void]$md.AppendLine('')
}

$markdownText = $md.ToString()
$jsonText = $report | ConvertTo-Json -Depth 10

if (-not [string]::IsNullOrWhiteSpace($OutputJson)) {
    Write-Utf8NoBom -Path $OutputJson -Content $jsonText
}
if (-not [string]::IsNullOrWhiteSpace($OutputMarkdown)) {
    Write-Utf8NoBom -Path $OutputMarkdown -Content $markdownText
}

if ([string]::IsNullOrWhiteSpace($OutputJson) -and [string]::IsNullOrWhiteSpace($OutputMarkdown)) {
    Write-Output $markdownText
}

if ($Strict -and $findings.Count -gt 0) {
    exit 1
}
exit 0
