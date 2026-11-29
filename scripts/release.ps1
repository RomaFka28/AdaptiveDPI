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
$binaries = Get-ChildItem $releaseDir -Filter '*.exe' -File |
    Where-Object { $_.Name -notmatch '^build' }

if (-not $binaries) {
    throw 'No release binaries found'
}

foreach ($binary in $binaries) {
    Copy-Item -LiteralPath $binary.FullName -Destination $dist
}

$assets = foreach ($file in Get-ChildItem $dist -File) {
    $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    [PSCustomObject]@{
        name = $file.Name
        size = $file.Length
        sha256 = $hash
    }
}

$assets | Sort-Object name | ConvertTo-Json -Depth 4 |
    Set-Content -LiteralPath (Join-Path $dist 'attestation.unsigned.json') -Encoding UTF8

$assets | Sort-Object name | ForEach-Object { "$($_.sha256)  $($_.name)" } |
    Set-Content -LiteralPath (Join-Path $dist 'checksums.txt') -Encoding ASCII

Write-Output "Prepared unsigned release assets in $dist"
Write-Output 'Publication remains disabled until release gates and signing policy are approved.'
