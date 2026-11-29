param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string]$Version,
    [switch]$Publish
)

$ErrorActionPreference = 'Stop'

if ($Publish) {
    throw 'Publication is disabled until the owner approves the tag, signing policy and release gates.'
}

$root = Split-Path -Parent $PSScriptRoot
$target = 'x86_64-pc-windows-gnu'
$dist = Join-Path $root "dist/$Version"

$branch = (& git -C $root rev-parse --abbrev-ref HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $branch -ne 'main') {
    throw "Release assets must be built from protected main; current branch: $branch"
}

$tag = (& git -C $root describe --tags --exact-match HEAD 2>$null)
if ($LASTEXITCODE -ne 0 -or $tag -ne "v$Version") {
    throw "HEAD must be tagged exactly v$Version"
}

$dirty = (& git -C $root status --porcelain)
if ($LASTEXITCODE -ne 0 -or $dirty) {
    throw 'Release tree must be clean'
}

if (Test-Path $dist) {
    throw "Dist directory already exists: $dist"
}

New-Item -ItemType Directory -Force -Path $dist | Out-Null
Push-Location $root
try {
    & cargo build --release --workspace --locked --target $target
    if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }
} finally {
    Pop-Location
}

$releaseDir = Join-Path $root "target/$target/release"
$binaries = @(Get-ChildItem $releaseDir -Filter '*.exe' -File |
    Where-Object { $_.Name -notmatch '^build' })

$expectedBinaries = @('adpi-cli.exe')
$actualNames = @($binaries | ForEach-Object Name | Sort-Object)
if (($actualNames -join ',') -ne ($expectedBinaries -join ',')) {
    throw "Unexpected release binaries: $($actualNames -join ', ')"
}

foreach ($binary in $binaries) {
    Copy-Item -LiteralPath $binary.FullName -Destination $dist
}

$configSource = Join-Path $root 'config'
$configDest = Join-Path $dist 'config'
New-Item -ItemType Directory -Force -Path $configDest | Out-Null
foreach ($name in @('service.toml', 'domains.toml', 'strategies.toml')) {
    $source = Join-Path $configSource $name
    if (-not (Test-Path -LiteralPath $source)) { throw "Missing release config: $name" }
    Copy-Item -LiteralPath $source -Destination $configDest
}

$assets = foreach ($file in Get-ChildItem $dist -File -Recurse) {
    $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $relative = $file.FullName.Substring($dist.Length).TrimStart('\', '/') -replace '\\', '/'
    [PSCustomObject]@{
        name = $relative
        size = $file.Length
        sha256 = $hash
    }
}

$attestation = ConvertTo-Json -InputObject @($assets | Sort-Object name) -Depth 4
[System.IO.File]::WriteAllText(
    (Join-Path $dist 'attestation.unsigned.json'),
    $attestation,
    [System.Text.UTF8Encoding]::new($false)
)

$assets | Sort-Object name | ForEach-Object { "$($_.sha256)  $($_.name)" } |
    Set-Content -LiteralPath (Join-Path $dist 'checksums.txt') -Encoding ASCII

Write-Output "Prepared unsigned release assets in $dist"
Write-Output 'Publication remains disabled until release gates and signing policy are approved.'
