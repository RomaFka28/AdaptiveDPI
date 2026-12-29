#Requires -Version 5.1
<#
.SYNOPSIS
Autonomous offline tests and mutation checks for scripts/check-upstream.ps1.

.DESCRIPTION
Creates synthetic JSON release fixtures and dummy local files in a temporary
directory, runs scripts/check-upstream.ps1 in offline -FixturePath mode,
verifies digest validation, error handling, deduplication, Markdown escaping,
and runs targeted mutation checks to ensure weakening sha256: validation or
hash comparison causes the tests to fail. Cleans up temp files on exit.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$scriptRoot = Split-Path -Parent $PSScriptRoot
$targetScript = Join-Path $scriptRoot 'check-upstream.ps1'

if (-not (Test-Path -LiteralPath $targetScript -PathType Leaf)) {
    throw "Target script not found: $targetScript"
}

$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('check-upstream-tests-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null

$script:passed = 0
$script:failed = 0
$script:mutationsKilled = 0
$script:mutationsSurvived = 0

$psExe = if ($PSVersionTable.PSEdition -eq 'Core') {
    (Get-Process -Id $PID).Path
}
else {
    Join-Path $PSHOME 'powershell.exe'
}

function Write-Utf8File {
    param([string]$Path, [string]$Content)
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $enc)
}

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) {
        throw "ASSERTION FAILED: $Message"
    }
}

function Invoke-CheckScript {
    param(
        [string]$ScriptPath,
        [string]$FixturePath,
        [string[]]$Repositories = @('Flowseal/zapret-discord-youtube'),
        [string]$LocalFile,
        [string]$AssetName,
        [switch]$Strict,
        [string]$Prefix
    )
    $jsonOut = Join-Path $tempRoot ($Prefix + '.out.json')
    $mdOut = Join-Path $tempRoot ($Prefix + '.out.md')

    $argList = @(
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-File', $ScriptPath,
        '-FixturePath', $FixturePath,
        '-Repositories', ($Repositories -join ','),
        '-OutputJson', $jsonOut,
        '-OutputMarkdown', $mdOut
    )
    if (-not [string]::IsNullOrWhiteSpace($LocalFile)) {
        $argList += @('-LocalFile', $LocalFile)
    }
    if (-not [string]::IsNullOrWhiteSpace($AssetName)) {
        $argList += @('-AssetName', $AssetName)
    }
    if ($Strict) {
        $argList += '-Strict'
    }

    # Build a small wrapper so string[] binds reliably in PowerShell 5.1.
    $wrapperPath = Join-Path $tempRoot ($Prefix + '.wrapper.ps1')
    $repoLiteral = ($Repositories | ForEach-Object { "'" + $_.Replace("'", "''") + "'" }) -join ', '
    $lines = @(
        "`$ErrorActionPreference = 'Stop'",
        "& '$($ScriptPath.Replace("'", "''"))' ``",
        "  -Repositories @($repoLiteral) ``",
        "  -FixturePath '$($FixturePath.Replace("'", "''"))' ``",
        "  -OutputJson '$($jsonOut.Replace("'", "''"))' ``",
        "  -OutputMarkdown '$($mdOut.Replace("'", "''"))' ``"
    )
    if (-not [string]::IsNullOrWhiteSpace($LocalFile)) {
        $lines += "  -LocalFile '$($LocalFile.Replace("'", "''"))' ``"
    }
    if (-not [string]::IsNullOrWhiteSpace($AssetName)) {
        $lines += "  -AssetName '$($AssetName.Replace("'", "''"))' ``"
    }
    if ($Strict) {
        $lines += "  -Strict ``"
    }
    # Remove trailing backtick from last parameter line.
    $lines[$lines.Count - 1] = $lines[$lines.Count - 1].TrimEnd('`', ' ')
    $lines += 'exit $LASTEXITCODE'
    Write-Utf8File -Path $wrapperPath -Content ($lines -join "`n")

    $output = & $psExe -NoProfile -ExecutionPolicy Bypass -File $wrapperPath 2>&1
    $exitCode = $LASTEXITCODE

    $jsonObj = $null
    if (Test-Path -LiteralPath $jsonOut) {
        $jsonObj = [System.IO.File]::ReadAllText($jsonOut, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
    }
    $mdText = $null
    if (Test-Path -LiteralPath $mdOut) {
        $mdText = [System.IO.File]::ReadAllText($mdOut, [System.Text.Encoding]::UTF8)
    }

    return [pscustomobject]@{
        exit_code = $exitCode
        json      = $jsonObj
        markdown  = $mdText
        output    = ($output -join "`n")
    }
}

function Run-TestCase {
    param([string]$Name, [scriptblock]$Body)
    try {
        & $Body
        $script:passed++
        Write-Host "[PASS] $Name"
    }
    catch {
        $script:failed++
        Write-Host "[FAIL] $Name :: $($_.Exception.Message)"
    }
}

function Run-InvalidDigestCheck {
    param([string]$ScriptPath, [string]$BadDigest, [string]$Prefix)
    $fixture = Join-Path $tempRoot ($Prefix + '.json')
    $payload = [ordered]@{
        tag_name = 'v1.0.0'
        assets   = @(
            [ordered]@{
                name   = 'zapret.zip'
                digest = $BadDigest
            }
        )
    }
    Write-Utf8File -Path $fixture -Content ($payload | ConvertTo-Json -Depth 5)
    $res = Invoke-CheckScript -ScriptPath $ScriptPath -FixturePath $fixture -Strict -Prefix $Prefix
    Assert-True ($res.json.repositories[0].releases[0].assets[0].status -eq 'invalid_digest') "Expected invalid_digest for '$BadDigest', got '$($res.json.repositories[0].releases[0].assets[0].status)'"
    Assert-True ($res.json.summary.invalid_digest_count -eq 1) "Expected invalid_digest_count=1 for '$BadDigest'"
    Assert-True ($res.json.overall_status -eq 'findings') "Expected overall_status=findings for '$BadDigest'"
    Assert-True ($res.exit_code -ne 0) "Expected non-zero exit code in -Strict mode for '$BadDigest'"
}

function Run-MismatchCheck {
    param([string]$ScriptPath, [string]$Prefix)
    $localFile = Join-Path $tempRoot ($Prefix + '.bin')
    Write-Utf8File -Path $localFile -Content 'actual local file bytes'
    $wrongDigest = 'sha256:' + ('a' * 64)
    $fixture = Join-Path $tempRoot ($Prefix + '.json')
    $payload = [ordered]@{
        tag_name = 'v1.0.0'
        assets   = @(
            [ordered]@{
                name   = [System.IO.Path]::GetFileName($localFile)
                digest = $wrongDigest
            }
        )
    }
    Write-Utf8File -Path $fixture -Content ($payload | ConvertTo-Json -Depth 5)
    $res = Invoke-CheckScript -ScriptPath $ScriptPath -FixturePath $fixture -LocalFile $localFile -Strict -Prefix $Prefix
    Assert-True ($res.json.repositories[0].releases[0].assets[0].status -eq 'hash_mismatch') "Expected hash_mismatch, got '$($res.json.repositories[0].releases[0].assets[0].status)'"
    Assert-True ($res.json.summary.hash_mismatch_count -eq 1) 'Expected hash_mismatch_count=1'
    Assert-True ($res.exit_code -ne 0) 'Expected non-zero exit code in -Strict mode on hash mismatch'
}

try {
    $validLower = 'sha256:' + ('0123456789abcdef' * 4)
    $validUpper = 'sha256:' + ('0123456789ABCDEF' * 4)

    # 1. Valid lowercase digest
    Run-TestCase 'valid_sha256_lowercase' {
        $fixture = Join-Path $tempRoot 'valid_lower.json'
        Write-Utf8File -Path $fixture -Content (@(@{
            tag_name = 'v1.9.0'
            assets   = @(@{ name = 'zapret.zip'; digest = $validLower })
        }) | ConvertTo-Json -Depth 5)
        $res = Invoke-CheckScript -ScriptPath $targetScript -FixturePath $fixture -Strict -Prefix 'valid_lower'
        Assert-True ($res.exit_code -eq 0) "Expected exit 0, got $($res.exit_code)"
        Assert-True ($res.json.overall_status -eq 'ok') 'Expected overall_status=ok'
        Assert-True ($res.json.repositories[0].releases[0].assets[0].status -eq 'digest_present_unverified') 'Expected digest_present_unverified'
        Assert-True ($res.json.summary.digest_valid_unverified -eq 1) 'Expected digest_valid_unverified=1'
    }

    # 2. Valid uppercase hex digest (case-insensitive hex)
    Run-TestCase 'valid_sha256_uppercase' {
        $fixture = Join-Path $tempRoot 'valid_upper.json'
        Write-Utf8File -Path $fixture -Content (@(@{
            tag_name = 'v1.9.1'
            assets   = @(@{ name = 'zapret.zip'; digest = $validUpper })
        }) | ConvertTo-Json -Depth 5)
        $res = Invoke-CheckScript -ScriptPath $targetScript -FixturePath $fixture -Strict -Prefix 'valid_upper'
        Assert-True ($res.exit_code -eq 0) "Expected exit 0, got $($res.exit_code)"
        Assert-True ($res.json.repositories[0].releases[0].assets[0].status -eq 'digest_present_unverified') 'Expected digest_present_unverified'
    }

    # 3. Invalid digest formats
    Run-TestCase 'invalid_digest_short' {
        Run-InvalidDigestCheck -ScriptPath $targetScript -BadDigest 'sha256:deadbeef' -Prefix 'inv_short'
    }
    Run-TestCase 'invalid_digest_wrong_algo' {
        Run-InvalidDigestCheck -ScriptPath $targetScript -BadDigest ('md5:' + ('a' * 32)) -Prefix 'inv_algo'
    }
    Run-TestCase 'invalid_digest_missing_prefix' {
        Run-InvalidDigestCheck -ScriptPath $targetScript -BadDigest ('a' * 64) -Prefix 'inv_noprefix'
    }
    Run-TestCase 'invalid_digest_non_hex' {
        Run-InvalidDigestCheck -ScriptPath $targetScript -BadDigest ('sha256:' + ('g' * 64)) -Prefix 'inv_nonhex'
    }
    Run-TestCase 'invalid_digest_too_long' {
        Run-InvalidDigestCheck -ScriptPath $targetScript -BadDigest ('sha256:' + ('a' * 65)) -Prefix 'inv_long'
    }
    Run-TestCase 'invalid_digest_trailing_space' {
        Run-InvalidDigestCheck -ScriptPath $targetScript -BadDigest ($validLower + ' ') -Prefix 'inv_space'
    }
    Run-TestCase 'invalid_digest_trailing_newline' {
        Run-InvalidDigestCheck -ScriptPath $targetScript -BadDigest ($validLower + "`n") -Prefix 'inv_newline'
    }

    # 4. Missing digest (omitted, null, empty)
    Run-TestCase 'missing_digest_cases' {
        $fixture = Join-Path $tempRoot 'missing_digest.json'
        $payload = @{
            tag_name = 'v1.9.2'
            assets   = @(
                @{ name = 'no_prop.zip' },
                @{ name = 'null_prop.zip'; digest = $null },
                @{ name = 'empty_prop.zip'; digest = '' }
            )
        }
        Write-Utf8File -Path $fixture -Content ($payload | ConvertTo-Json -Depth 5)
        $res = Invoke-CheckScript -ScriptPath $targetScript -FixturePath $fixture -Strict -Prefix 'missing_digest'
        Assert-True ($res.exit_code -ne 0) 'Expected non-zero exit code in -Strict mode'
        Assert-True ($res.json.summary.missing_digest_count -eq 3) "Expected missing_digest_count=3, got $($res.json.summary.missing_digest_count)"
    }

    # 5. Local file SHA-256 match
    Run-TestCase 'local_file_hash_match' {
        $localFile = Join-Path $tempRoot 'match_asset.bin'
        Write-Utf8File -Path $localFile -Content 'verified synthetic archive payload'
        $actualHex = (Get-FileHash -Algorithm SHA256 -LiteralPath $localFile).Hash.ToUpperInvariant()
        $fixture = Join-Path $tempRoot 'local_match.json'
        $payload = @{
            tag_name = 'v1.9.3'
            assets   = @(@{ name = 'match_asset.bin'; digest = ('sha256:' + $actualHex) })
        }
        Write-Utf8File -Path $fixture -Content ($payload | ConvertTo-Json -Depth 5)
        $res = Invoke-CheckScript -ScriptPath $targetScript -FixturePath $fixture -LocalFile $localFile -Strict -Prefix 'local_match'
        Assert-True ($res.exit_code -eq 0) "Expected exit 0, got $($res.exit_code)"
        Assert-True ($res.json.repositories[0].releases[0].assets[0].status -eq 'verified') 'Expected verified status'
        Assert-True ($res.json.summary.verified_count -eq 1) 'Expected verified_count=1'
    }

    # 6. Local file SHA-256 mismatch
    Run-TestCase 'local_file_hash_mismatch' {
        Run-MismatchCheck -ScriptPath $targetScript -Prefix 'local_mismatch'
    }

    # 7. Empty releases list
    Run-TestCase 'empty_releases_list' {
        $fixture = Join-Path $tempRoot 'empty_releases.json'
        Write-Utf8File -Path $fixture -Content '[]'
        $res = Invoke-CheckScript -ScriptPath $targetScript -FixturePath $fixture -Strict -Prefix 'empty_releases'
        Assert-True ($res.exit_code -ne 0) 'Expected non-zero exit code in -Strict mode'
        Assert-True ($res.json.repositories[0].status -eq 'no_releases') "Expected no_releases, got $($res.json.repositories[0].status)"
        Assert-True ($res.json.overall_status -eq 'findings') 'Expected overall_status=findings'
    }

    # 8. Empty assets list
    Run-TestCase 'empty_assets_list' {
        $fixture = Join-Path $tempRoot 'empty_assets.json'
        Write-Utf8File -Path $fixture -Content (@(@{ tag_name = 'v1.9.4'; assets = @() }) | ConvertTo-Json -Depth 5)
        $res = Invoke-CheckScript -ScriptPath $targetScript -FixturePath $fixture -Strict -Prefix 'empty_assets'
        Assert-True ($res.exit_code -ne 0) 'Expected non-zero exit code in -Strict mode'
        Assert-True ($res.json.repositories[0].releases[0].status -eq 'no_assets') 'Expected no_assets'
    }

    # 9. Empty fixture file
    Run-TestCase 'empty_response_file' {
        $fixture = Join-Path $tempRoot 'empty_file.json'
        Write-Utf8File -Path $fixture -Content '   '
        $res = Invoke-CheckScript -ScriptPath $targetScript -FixturePath $fixture -Strict -Prefix 'empty_file'
        Assert-True ($res.exit_code -ne 0) 'Expected non-zero exit code in -Strict mode'
        Assert-True ($res.json.repositories[0].status -eq 'empty_response') "Expected empty_response, got $($res.json.repositories[0].status)"
        Assert-True ($res.json.overall_status -eq 'findings') 'Expected overall_status=findings'
    }

    # 10. Corrupted JSON
    Run-TestCase 'corrupted_json_file' {
        $fixture = Join-Path $tempRoot 'corrupt.json'
        Write-Utf8File -Path $fixture -Content '{ "tag_name": "v1.0", broken }'
        $res = Invoke-CheckScript -ScriptPath $targetScript -FixturePath $fixture -Strict -Prefix 'corrupt'
        Assert-True ($res.exit_code -ne 0) 'Expected non-zero exit code in -Strict mode'
        Assert-True ($res.json.repositories[0].status -eq 'invalid_json') "Expected invalid_json, got $($res.json.repositories[0].status)"
        Assert-True ($res.json.overall_status -eq 'findings') 'Expected overall_status=findings'
    }

    # 11. Deduplication & notable strategy/domain extraction
    Run-TestCase 'dedup_and_notable_mentions' {
        $fixture = Join-Path $tempRoot 'dedup.json'
        $releases = @(
            @{
                tag_name = 'v2.0.0'
                body     = 'Added --dpi-desync=multisplit for discord.com and youtube.com; updated zapret.zip and general.bat.'
                assets   = @(
                    @{ name = 'zapret.zip'; digest = $validLower },
                    @{ name = 'zapret.zip'; digest = $validLower }
                )
            },
            @{
                tag_name = 'v2.0.0'
                body     = 'Duplicate release entry with --dpi-desync=multisplit and discord.com'
                assets   = @(@{ name = 'zapret.zip'; digest = $validLower })
            },
            @{
                tag_name = 'v2.0.1'
                body     = 'Tuned --dpi-desync-fooling=badseq for DISCORD.COM and googlevideo.com'
                assets   = @(@{ name = 'zapret-2.zip'; digest = $validUpper })
            }
        )
        Write-Utf8File -Path $fixture -Content ($releases | ConvertTo-Json -Depth 5)
        $res = Invoke-CheckScript -ScriptPath $targetScript -FixturePath $fixture -Prefix 'dedup'
        Assert-True ($res.json.summary.releases_checked -eq 2) "Expected 2 deduplicated releases, got $($res.json.summary.releases_checked)"
        Assert-True ($res.json.summary.assets_checked -eq 2) "Expected 2 deduplicated assets, got $($res.json.summary.assets_checked)"
        $strats = @($res.json.summary.notable_strategies)
        $doms = @($res.json.summary.notable_domains)
        Assert-True ($strats -contains '--dpi-desync') 'Expected --dpi-desync in strategies'
        Assert-True ($strats -contains '--dpi-desync-fooling') 'Expected --dpi-desync-fooling in strategies'
        Assert-True ($strats -contains 'multisplit') 'Expected multisplit in strategies'
        Assert-True (($doms | Where-Object { $_ -eq 'discord.com' }).Count -eq 1) 'Expected discord.com exactly once'
        Assert-True ($doms -contains 'youtube.com') 'Expected youtube.com in domains'
        Assert-True ($doms -contains 'googlevideo.com') 'Expected googlevideo.com in domains'
        Assert-True (-not ($doms -contains 'zapret.zip')) 'Should ignore zapret.zip'
        Assert-True (-not ($doms -contains 'general.bat')) 'Should ignore general.bat'
    }

    # 12. Markdown escaping and format
    Run-TestCase 'markdown_escaping_and_format' {
        $fixture = Join-Path $tempRoot 'md_escape.json'
        $payload = @{
            tag_name = 'v1.0|beta<script>'
            body     = 'Check [link](https://evil.example) and <img src=x> with discord.com'
            assets   = @(@{ name = "pkg|name`n[x].zip"; digest = $validLower })
        }
        Write-Utf8File -Path $fixture -Content ($payload | ConvertTo-Json -Depth 5)
        $res = Invoke-CheckScript -ScriptPath $targetScript -FixturePath $fixture -Prefix 'md_escape'
        $md = $res.markdown
        Assert-True ($md -match '## Upstream Watch Report') 'Missing report heading'
        Assert-True (-not ($md.Contains('<script>'))) 'Raw <script> tag must be escaped'
        Assert-True ($md.Contains('&lt;script&gt;')) 'Expected escaped &lt;script&gt;'
        Assert-True ($md.Contains('pkg\|name')) 'Expected escaped pipe in asset name'
        Assert-True ($md.Contains('\[x\]')) 'Expected escaped brackets in asset name'
    }

    # 13. Multi-repository fixture map
    Run-TestCase 'multi_repo_fixture_map' {
        $fixture = Join-Path $tempRoot 'multi_repo.json'
        $payload = [ordered]@{
            'Flowseal/zapret-discord-youtube' = @(@{ tag_name = 'v1.8.0'; assets = @(@{ name = 'a.zip'; digest = $validLower }) })
            'bol-van/zapret'                  = @(@{ tag_name = 'v70'; assets = @(@{ name = 'b.tar.gz'; digest = $validUpper }) })
        }
        Write-Utf8File -Path $fixture -Content ($payload | ConvertTo-Json -Depth 6)
        $res = Invoke-CheckScript -ScriptPath $targetScript -FixturePath $fixture -Repositories @('Flowseal/zapret-discord-youtube', 'bol-van/zapret') -Strict -Prefix 'multi_repo'
        Assert-True ($res.exit_code -eq 0) "Expected exit 0, got $($res.exit_code)"
        Assert-True ($res.json.summary.repositories_checked -eq 2) 'Expected 2 repositories'
        Assert-True ($res.json.summary.releases_checked -eq 2) 'Expected 2 releases'
        Assert-True ($res.json.summary.assets_checked -eq 2) 'Expected 2 assets'
    }

    # --- Mutation checks ---
    $originalSource = [System.IO.File]::ReadAllText($targetScript, [System.Text.Encoding]::UTF8)

    function Run-MutationCheck {
        param(
            [string]$Name,
            [string]$Target,
            [string]$Replacement,
            [scriptblock]$TestBlock
        )
        Assert-True ($originalSource.Contains($Target)) "Mutation target not found in source for $Name"
        $mutatedPath = Join-Path $tempRoot ($Name + '.mutated.ps1')
        Write-Utf8File -Path $mutatedPath -Content ($originalSource.Replace($Target, $Replacement))
        $caught = $false
        try {
            & $TestBlock $mutatedPath
        }
        catch {
            $caught = $true
        }
        if ($caught) {
            $script:mutationsKilled++
            Write-Host "[MUTATION KILLED] $Name"
        }
        else {
            $script:mutationsSurvived++
            Write-Host "[MUTATION SURVIVED] $Name"
        }
    }

    Run-MutationCheck -Name 'mutate_weaken_hex_length' `
        -Target "\Asha256:[0-9a-fA-F]{64}\z" `
        -Replacement "\Asha256:[0-9a-fA-F]+\z" `
        -TestBlock { param($p) Run-InvalidDigestCheck -ScriptPath $p -BadDigest 'sha256:deadbeef' -Prefix 'mut_len' }

    Run-MutationCheck -Name 'mutate_optional_sha256_prefix' `
        -Target "\Asha256:[0-9a-fA-F]{64}\z" `
        -Replacement "\A(sha256:)?[0-9a-fA-F]{64}\z" `
        -TestBlock { param($p) Run-InvalidDigestCheck -ScriptPath $p -BadDigest ('a' * 64) -Prefix 'mut_prefix' }

    Run-MutationCheck -Name 'mutate_dollar_anchor_trailing_newline' `
        -Target "\Asha256:[0-9a-fA-F]{64}\z" `
        -Replacement "^sha256:[0-9a-fA-F]{64}$" `
        -TestBlock { param($p) Run-InvalidDigestCheck -ScriptPath $p -BadDigest ($validLower + "`n") -Prefix 'mut_newline' }

    Run-MutationCheck -Name 'mutate_always_match_hash' `
        -Target "[string]::Equals(`$expectedHex, `$normalizedActual, [System.StringComparison]::Ordinal)" `
        -Replacement "`$true" `
        -TestBlock { param($p) Run-MismatchCheck -ScriptPath $p -Prefix 'mut_match' }

    Write-Host ''
    Write-Host ("Summary: passed={0} failed={1} mutations_killed={2} mutations_survived={3}" -f $script:passed, $script:failed, $script:mutationsKilled, $script:mutationsSurvived)

    if ($script:failed -gt 0 -or $script:mutationsSurvived -gt 0) {
        exit 1
    }
    exit 0
}
finally {
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
