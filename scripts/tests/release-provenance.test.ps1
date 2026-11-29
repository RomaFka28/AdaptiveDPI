#Requires -Version 5.1
<#
.SYNOPSIS
Temp-repository test for the protected-main provenance preflight of
scripts/release.ps1.

.DESCRIPTION
Creates throw-away git repositories that mimic the release checkout and runs
release.ps1 -CheckOnly, which stops after version, provenance, tag and clean
tree checks and builds nothing. Cases:

  * local main == origin/main with the exact tag passes;
  * local main ahead of origin/main fails;
  * missing origin/main ref fails;
  * a detached tagged commit that is an ancestor of origin/main passes;
  * a detached tagged commit outside origin/main fails;
  * missing tag, foreign origin, dirty tree, shallow repository and a topic
    branch all fail closed.

No network access and no real release is used.
#>
$ErrorActionPreference = 'Stop'

$releaseScript = Join-Path (Split-Path -Parent $PSScriptRoot) 'release.ps1'
if (-not (Test-Path -LiteralPath $releaseScript -PathType Leaf)) {
    throw "release script not found: $releaseScript"
}

$script:passed = 0
$script:failed = 0
$script:repos = New-Object 'System.Collections.Generic.List[string]'

function Invoke-Git([string]$Dir, [string[]]$Arguments) {
    # Native stderr becomes a terminating NativeCommandError under
    # ErrorActionPreference = Stop; git warnings must not fail the test.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & git -C $Dir @Arguments 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previous
    }
    if ($code -ne 0) {
        throw "git $($Arguments -join ' ') failed in $Dir : $(($output -join ' '))"
    }
    return (($output -join [Environment]::NewLine).Trim())
}

function Set-RepoFile([string]$Dir, [string]$Name, [string]$Text) {
    [System.IO.File]::WriteAllText((Join-Path $Dir $Name), $Text, [System.Text.UTF8Encoding]::new($false))
}

function New-Repo {
    $dir = Join-Path $env:TEMP ("adpi-provenance-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path (Join-Path $dir 'scripts') -Force | Out-Null
    Copy-Item -LiteralPath $releaseScript -Destination (Join-Path $dir 'scripts/release.ps1')
    Set-RepoFile $dir 'Cargo.toml' ("[workspace]" + [Environment]::NewLine + "members = []" +
        [Environment]::NewLine + [Environment]::NewLine + "[workspace.package]" +
        [Environment]::NewLine + 'version = "0.1.0"' + [Environment]::NewLine)
    Set-RepoFile $dir 'README.md' 'provenance test repository'
    Invoke-Git $dir @('init', '-q', '-b', 'main') | Out-Null
    Invoke-Git $dir @('config', 'user.email', 'release-test@example.invalid') | Out-Null
    Invoke-Git $dir @('config', 'user.name', 'Release Test') | Out-Null
    Invoke-Git $dir @('config', 'commit.gpgsign', 'false') | Out-Null
    Invoke-Git $dir @('config', 'core.autocrlf', 'false') | Out-Null
    Invoke-Git $dir @('add', '-A') | Out-Null
    Invoke-Git $dir @('commit', '-q', '-m', 'release tree') | Out-Null
    Invoke-Git $dir @('remote', 'add', 'origin', 'https://github.com/RomaFka28/AdaptiveDPI.git') | Out-Null
    $head = Invoke-Git $dir @('rev-parse', 'HEAD')
    Invoke-Git $dir @('update-ref', 'refs/remotes/origin/main', $head) | Out-Null
    Invoke-Git $dir @('tag', 'v0.1.0') | Out-Null
    $script:repos.Add($dir)
    return $dir
}

function Invoke-Preflight([string]$Dir) {
    $log = Join-Path $env:TEMP ("adpi-provenance-log-" + [guid]::NewGuid().ToString('N') + '.txt')
    $argList = @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $Dir 'scripts/release.ps1'),
        '-Version', '0.1.0', '-CheckOnly'
    )
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & powershell @argList *> $log
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previous
    }
    $text = ''
    if (Test-Path -LiteralPath $log -PathType Leaf) {
        $text = Get-Content -LiteralPath $log -Raw
        Remove-Item -LiteralPath $log -Force
    }
    return [pscustomobject]@{ Exit = $code; Output = $text }
}

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

function Assert-Pass($Result) {
    Assert-True ($Result.Exit -eq 0) "preflight should pass, exit $($Result.Exit): $($Result.Output)"
    Assert-True ($Result.Output -match 'Preflight passed') "preflight must report success: $($Result.Output)"
}

function Assert-Fail($Result, [string]$Pattern) {
    Assert-True ($Result.Exit -ne 0) "preflight should fail: $($Result.Output)"
    Assert-True ($Result.Output -match $Pattern) "expected failure matching '$Pattern': $($Result.Output)"
}

function Assert-Case([string]$Name, [scriptblock]$Body) {
    try {
        & $Body
        $script:passed++
        Write-Output "ok   $Name"
    }
    catch {
        $script:failed++
        Write-Output "FAIL $Name : $($_.Exception.Message)"
    }
}

try {
    Assert-Case 'local main equal to origin/main passes' {
        $dir = New-Repo
        Assert-Pass (Invoke-Preflight $dir)
    }

    Assert-Case 'local main ahead of origin/main fails' {
        $dir = New-Repo
        Set-RepoFile $dir 'CHANGELOG.md' 'ahead'
        Invoke-Git $dir @('add', '-A') | Out-Null
        Invoke-Git $dir @('commit', '-q', '-m', 'ahead of origin') | Out-Null
        Invoke-Git $dir @('tag', '-f', 'v0.1.0') | Out-Null
        Assert-Fail (Invoke-Preflight $dir) 'does not match origin/main'
    }

    Assert-Case 'missing origin/main fails' {
        $dir = New-Repo
        Invoke-Git $dir @('update-ref', '-d', 'refs/remotes/origin/main') | Out-Null
        Assert-Fail (Invoke-Preflight $dir) 'origin/main is unavailable'
    }

    Assert-Case 'detached tagged ancestor of origin/main passes' {
        $dir = New-Repo
        $first = Invoke-Git $dir @('rev-parse', 'HEAD')
        Set-RepoFile $dir 'CHANGELOG.md' 'second commit'
        Invoke-Git $dir @('add', '-A') | Out-Null
        Invoke-Git $dir @('commit', '-q', '-m', 'second') | Out-Null
        $second = Invoke-Git $dir @('rev-parse', 'HEAD')
        Invoke-Git $dir @('update-ref', 'refs/remotes/origin/main', $second) | Out-Null
        Invoke-Git $dir @('checkout', '-q', '--detach', $first) | Out-Null
        $result = Invoke-Preflight $dir
        Assert-Pass $result
        Assert-True ($result.Output -match 'detached HEAD') "the detached path must be reported: $($result.Output)"
    }

    Assert-Case 'detached tagged commit outside origin/main fails' {
        $dir = New-Repo
        $first = Invoke-Git $dir @('rev-parse', 'HEAD')
        Set-RepoFile $dir 'CHANGELOG.md' 'second commit'
        Invoke-Git $dir @('add', '-A') | Out-Null
        Invoke-Git $dir @('commit', '-q', '-m', 'second') | Out-Null
        $second = Invoke-Git $dir @('rev-parse', 'HEAD')
        Invoke-Git $dir @('update-ref', 'refs/remotes/origin/main', $second) | Out-Null
        Invoke-Git $dir @('checkout', '-q', '-b', 'side', $first) | Out-Null
        Set-RepoFile $dir 'SIDE.md' 'not on main'
        Invoke-Git $dir @('add', '-A') | Out-Null
        Invoke-Git $dir @('commit', '-q', '-m', 'side commit') | Out-Null
        $side = Invoke-Git $dir @('rev-parse', 'HEAD')
        Invoke-Git $dir @('tag', '-f', 'v0.1.0', $side) | Out-Null
        Invoke-Git $dir @('checkout', '-q', '--detach', $side) | Out-Null
        Assert-Fail (Invoke-Preflight $dir) 'not an ancestor of origin/main'
    }

    Assert-Case 'missing exact tag fails' {
        $dir = New-Repo
        Invoke-Git $dir @('tag', '-d', 'v0.1.0') | Out-Null
        Assert-Fail (Invoke-Preflight $dir) 'must be tagged exactly'
    }

    Assert-Case 'foreign origin fails' {
        $dir = New-Repo
        Invoke-Git $dir @('remote', 'set-url', 'origin', 'https://github.com/other/AdaptiveDPI.git') | Out-Null
        Assert-Fail (Invoke-Preflight $dir) 'origin must point at'
    }

    Assert-Case 'dirty tree fails' {
        $dir = New-Repo
        Set-RepoFile $dir 'untracked.txt' 'dirty'
        Assert-Fail (Invoke-Preflight $dir) 'must be clean'
    }

    Assert-Case 'topic branch fails' {
        $dir = New-Repo
        Invoke-Git $dir @('checkout', '-q', '-b', 'feature') | Out-Null
        Assert-Fail (Invoke-Preflight $dir) 'must be built from main'
    }

    Assert-Case 'shallow repository fails' {
        $dir = New-Repo
        $head = Invoke-Git $dir @('rev-parse', 'HEAD')
        [System.IO.File]::WriteAllText((Join-Path $dir '.git/shallow'), $head + [Environment]::NewLine)
        Assert-Fail (Invoke-Preflight $dir) 'Repository is shallow'
    }

    Assert-Case 'detached descendant of a stale origin/main fails' {
        $dir = New-Repo
        $first = Invoke-Git $dir @('rev-parse', 'HEAD')
        Set-RepoFile $dir 'CHANGELOG.md' 'descendant of the stale ref'
        Invoke-Git $dir @('add', '-A') | Out-Null
        Invoke-Git $dir @('commit', '-q', '-m', 'descendant') | Out-Null
        $second = Invoke-Git $dir @('rev-parse', 'HEAD')
        Invoke-Git $dir @('tag', '-f', 'v0.1.0') | Out-Null
        # origin/main is deliberately left at $first, so a descendant can be
        # mistaken for "on main" while it is not reachable from the fetched ref.
        Assert-True ((Invoke-Git $dir @('rev-parse', 'refs/remotes/origin/main')) -ceq $first) 'origin/main must stay stale for this case'
        Invoke-Git $dir @('checkout', '-q', '--detach', $second) | Out-Null
        Assert-Fail (Invoke-Preflight $dir) 'not an ancestor of origin/main'
    }

    Assert-Case 'missing origin remote fails' {
        $dir = New-Repo
        Invoke-Git $dir @('remote', 'remove', 'origin') | Out-Null
        Assert-Fail (Invoke-Preflight $dir) 'origin remote is not configured'
    }

    Assert-Case 'canonical scp-style git URL passes' {
        $dir = New-Repo
        Invoke-Git $dir @('remote', 'set-url', 'origin', 'git@github.com:RomaFka28/AdaptiveDPI.git') | Out-Null
        Assert-Pass (Invoke-Preflight $dir)
    }

    Assert-Case 'canonical ssh URL passes' {
        $dir = New-Repo
        Invoke-Git $dir @('remote', 'set-url', 'origin', 'ssh://git@github.com/RomaFka28/AdaptiveDPI.git') | Out-Null
        Assert-Pass (Invoke-Preflight $dir)
    }

    Write-Output "release provenance tests: $($script:passed) passed, $($script:failed) failed"
    if ($script:failed -gt 0) {
        exit 1
    }
}
finally {
    foreach ($dir in $script:repos) {
        if (Test-Path -LiteralPath $dir) {
            Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
