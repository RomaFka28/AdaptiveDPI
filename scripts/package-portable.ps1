#Requires -Version 5.1
<#
.SYNOPSIS
Creates an unsigned development portable package for AdaptiveDPI.

.DESCRIPTION
Copies two executables, the three TOML configs, a README, the MIT licence and a
SHA-256 checksum file into <OutputDir>/AdaptiveDPI, then packs that directory
into <OutputDir>/AdaptiveDPI-portable.zip. The output is local only: this script
never installs a service, loads WinDivert, changes the network or publishes an
artefact.

Without -SkipBuild it builds adpi-cli.exe and adpi-service.exe in Release for
x86_64-pc-windows-gnu and packages those exact binaries. -SkipBuild exists for
fixture tests and requires -BinaryDir; -ConfigDir can then override the config
source. Only allowlisted file names are copied, so a driver DLL placed next to
the binaries cannot leak into the package.

The result is an UNSIGNED DEVELOPMENT BUILD with no installer attached.
#>
[CmdletBinding()]
param(
    [ValidateSet('Release')]
    [string]$Configuration = 'Release',

    [switch]$SkipBuild,
    [string]$BinaryDir,
    [string]$ConfigDir,
    [string]$OutputDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$target = 'x86_64-pc-windows-gnu'
$binaryNames = @('adpi-cli.exe', 'adpi-service.exe')
$configNames = @('service.toml', 'domains.toml', 'strategies.toml')
$packageName = 'AdaptiveDPI'
$zipName = 'AdaptiveDPI-portable.zip'
$readmeSource = Join-Path $root 'installer/README.portable.md'
$licenseSource = Join-Path $root 'LICENSE'
$expectedFiles = @($binaryNames + $configNames + @('README.md', 'LICENSE', 'checksums.txt'))

function Assert-InputFile([string]$Path, [string]$What) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Missing $What : $Path"
    }
}

if ($SkipBuild) {
    if ([string]::IsNullOrWhiteSpace($BinaryDir)) {
        throw '-BinaryDir is required with -SkipBuild'
    }
    if (-not (Test-Path -LiteralPath $BinaryDir -PathType Container)) {
        throw "BinaryDir is not a directory: $BinaryDir"
    }
    $binaryRoot = [System.IO.Path]::GetFullPath($BinaryDir)
    foreach ($name in $binaryNames) {
        Assert-InputFile (Join-Path $binaryRoot $name) "binary $name"
    }
    if ([string]::IsNullOrWhiteSpace($ConfigDir)) {
        $configRoot = Join-Path $root 'config'
    }
    else {
        if (-not (Test-Path -LiteralPath $ConfigDir -PathType Container)) {
            throw "ConfigDir is not a directory: $ConfigDir"
        }
        $configRoot = [System.IO.Path]::GetFullPath($ConfigDir)
    }
}
else {
    if (-not [string]::IsNullOrWhiteSpace($BinaryDir) -or
        -not [string]::IsNullOrWhiteSpace($ConfigDir)) {
        throw '-BinaryDir and -ConfigDir are only valid together with -SkipBuild'
    }

    $cargo = (Get-Command cargo -ErrorAction Stop).Source
    $buildStdout = Join-Path ([System.IO.Path]::GetTempPath()) "adpi-portable-build-$PID.out"
    $buildStderr = Join-Path ([System.IO.Path]::GetTempPath()) "adpi-portable-build-$PID.err"
    $cargoArguments = @('build', '--release', '--locked', '--target', $target, '-p', 'adpi-cli', '-p', 'adpi-service')
    try {
        # Start-Process keeps cargo's progress stream out of the PowerShell
        # error stream, where ErrorActionPreference = Stop would abort the run.
        $build = Start-Process -FilePath $cargo -ArgumentList $cargoArguments -WorkingDirectory $root -NoNewWindow -Wait -PassThru -RedirectStandardOutput $buildStdout -RedirectStandardError $buildStderr
        if ($build.ExitCode -ne 0) {
            $tail = @(Get-Content -LiteralPath $buildStderr -Tail 40 -ErrorAction SilentlyContinue)
            $detail = if ($tail.Count -gt 0) { $tail -join [Environment]::NewLine } else { 'no compiler output captured' }
            throw ("cargo build failed (exit $($build.ExitCode))" + [Environment]::NewLine + $detail)
        }
    }
    finally {
        Remove-Item -LiteralPath $buildStdout -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $buildStderr -Force -ErrorAction SilentlyContinue
    }

    # Cargo honours CARGO_TARGET_DIR, absolute or relative to the working
    # directory of the build (the repository root here). Resolve that same root
    # instead of assuming <repo>/target.
    $buildConfiguration = $Configuration.ToLowerInvariant()
    $configuredTarget = [System.Environment]::GetEnvironmentVariable('CARGO_TARGET_DIR')
    if ([string]::IsNullOrWhiteSpace($configuredTarget)) {
        $targetRoot = Join-Path $root 'target'
    }
    elseif ([System.IO.Path]::IsPathRooted($configuredTarget)) {
        $targetRoot = [System.IO.Path]::GetFullPath($configuredTarget)
    }
    else {
        $targetRoot = [System.IO.Path]::GetFullPath((Join-Path $root $configuredTarget))
    }
    $binaryRoot = Join-Path (Join-Path $targetRoot $target) $buildConfiguration
    foreach ($name in $binaryNames) {
        Assert-InputFile (Join-Path $binaryRoot $name) "built binary $name"
    }
    $configRoot = Join-Path $root 'config'
}

foreach ($name in $configNames) {
    Assert-InputFile (Join-Path $configRoot $name) "config $name"
}
Assert-InputFile $readmeSource 'portable README source'
Assert-InputFile $licenseSource 'LICENSE'

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $outputRoot = Join-Path $root 'dist/portable'
}
else {
    $outputRoot = [System.IO.Path]::GetFullPath($OutputDir)
}
if (Test-Path -LiteralPath $outputRoot -PathType Leaf) {
    throw "OutputDir is a file: $outputRoot"
}
if (-not (Test-Path -LiteralPath $outputRoot -PathType Container)) {
    New-Item -ItemType Directory -Path $outputRoot -Force | Out-Null
}

$packageDir = Join-Path $outputRoot $packageName
$zipPath = Join-Path $outputRoot $zipName

# Replace only a directory that contains nothing but our own flat files. A
# directory with any foreign or nested entry is left untouched.
if (Test-Path -LiteralPath $packageDir) {
    $existing = @(Get-ChildItem -LiteralPath $packageDir -Force -Recurse)
    $foreign = @($existing | Where-Object { $_.PSIsContainer -or $expectedFiles -cnotcontains $_.Name })
    if ($foreign.Count -gt 0) {
        throw "Refusing to replace $packageDir : it contains entries that are not portable package files"
    }
    Remove-Item -LiteralPath $packageDir -Recurse -Force
}
if (Test-Path -LiteralPath $zipPath -PathType Container) {
    throw "ZIP path is a directory: $zipPath"
}

$createdPackage = $false
$createdZip = $false
try {
    New-Item -ItemType Directory -Path $packageDir | Out-Null
    $createdPackage = $true

    foreach ($name in $binaryNames) {
        Copy-Item -LiteralPath (Join-Path $binaryRoot $name) -Destination (Join-Path $packageDir $name)
    }
    foreach ($name in $configNames) {
        Copy-Item -LiteralPath (Join-Path $configRoot $name) -Destination (Join-Path $packageDir $name)
    }
    Copy-Item -LiteralPath $readmeSource -Destination (Join-Path $packageDir 'README.md')
    Copy-Item -LiteralPath $licenseSource -Destination (Join-Path $packageDir 'LICENSE')

    $present = @(Get-ChildItem -LiteralPath $packageDir -File -Force -Recurse | ForEach-Object { $_.Name } | Sort-Object)
    $forbidden = @($present | Where-Object { $_ -ieq 'WinDivert.dll' -or $_ -ieq 'WinDivert.sys' -or
        $_.EndsWith('.dll', [System.StringComparison]::OrdinalIgnoreCase) -or
        $_.EndsWith('.sys', [System.StringComparison]::OrdinalIgnoreCase) })
    if ($forbidden.Count -gt 0) {
        throw "Refusing to package driver or DLL files: $(($forbidden | Sort-Object -Unique) -join ', ')"
    }
    $stagedExpected = @($expectedFiles | Where-Object { $_ -cne 'checksums.txt' } | Sort-Object)
    if (($present -join ',') -cne ($stagedExpected -join ',')) {
        throw "Unexpected staged files: $(($present -join ', '))"
    }

    $checksumLines = @()
    foreach ($name in @($expectedFiles | Where-Object { $_ -cne 'checksums.txt' } | Sort-Object)) {
        $hash = (Get-FileHash -LiteralPath (Join-Path $packageDir $name) -Algorithm SHA256).Hash.ToLowerInvariant()
        $checksumLines += "$hash  $name"
    }
    [System.IO.File]::WriteAllText(
        (Join-Path $packageDir 'checksums.txt'),
        (($checksumLines -join [Environment]::NewLine) + [Environment]::NewLine),
        [System.Text.Encoding]::ASCII)

    Compress-Archive -Path $packageDir -DestinationPath $zipPath -CompressionLevel Optimal -Force
    $createdZip = $true

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [System.IO.Compression.ZipFile]::OpenRead($zipPath)
    try {
        $entries = @($archive.Entries | ForEach-Object { $_.FullName.Replace([char]92, [char]47) } | Sort-Object)
        $expectedEntries = @($expectedFiles | ForEach-Object { "$packageName/$_" } | Sort-Object)
        if (($entries -join ',') -cne ($expectedEntries -join ',')) {
            throw "ZIP entries do not match the staged package: $(($entries -join ', '))"
        }
    }
    finally {
        $archive.Dispose()
    }
}
catch {
    if ($createdZip -and (Test-Path -LiteralPath $zipPath -PathType Leaf)) {
        Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
    }
    if ($createdPackage -and (Test-Path -LiteralPath $packageDir -PathType Container)) {
        Remove-Item -LiteralPath $packageDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    throw
}

Write-Output "Portable package: $packageDir"
Write-Output "ZIP: $zipPath"
Write-Output 'UNSIGNED DEVELOPMENT BUILD: no signature, no verifier, no publication.'
Write-Output 'No installer, SCM, driver or network action was performed.'
