#Requires -Version 5.1
<#
.SYNOPSIS
Fake-fixture test for scripts/package-portable.ps1.

.DESCRIPTION
Creates throw-away binary and config directories with fake content, calls the
packaging script with -SkipBuild and checks that the output is a complete,
self-consistent unsigned development package:

  * the AdaptiveDPI directory holds exactly the two binaries, three TOML
    files, README.md, LICENSE and checksums.txt;
  * fake binaries/configs are copied verbatim from the supplied fixture;
  * checksums.txt records a correct SHA-256 for every packaged file;
  * the ZIP mirrors the package directory;
  * no DLL/SYS or WinDivert-named file reaches the output, even when such
    files are present next to the fake binaries;
  * missing required inputs fail closed without producing a package.

No real build, installer, driver, service or network operation is performed.
#>
$ErrorActionPreference = 'Stop'

$scriptRoot = Split-Path -Parent $PSScriptRoot
$packageRoot = Split-Path -Parent $scriptRoot
$packageScript = Join-Path $scriptRoot 'package-portable.ps1'
if (-not (Test-Path -LiteralPath $packageScript -PathType Leaf)) {
    throw "packaging script not found: $packageScript"
}

$script:passed = 0
$script:failed = 0
$script:tempRoots = New-Object 'System.Collections.Generic.List[string]'
$script:originalPath = $env:PATH
$script:originalCargoTarget = [System.Environment]::GetEnvironmentVariable('CARGO_TARGET_DIR')

$expectedFiles = @(
    'adpi-cli.exe', 'adpi-service.exe',
    'service.toml', 'domains.toml', 'strategies.toml',
    'README.md', 'LICENSE', 'checksums.txt'
)

function Set-TextFile([string]$Directory, [string]$Name, [string]$Text) {
    [System.IO.File]::WriteAllText((Join-Path $Directory $Name), $Text, [System.Text.UTF8Encoding]::new($false))
}

function Get-TextFile([string]$Directory, [string]$Name) {
    return [System.IO.File]::ReadAllText((Join-Path $Directory $Name))
}

function New-TestRoot {
    $base = Join-Path (Join-Path $env:LOCALAPPDATA 'Temp') 'opencode'
    if (-not (Test-Path -LiteralPath $base -PathType Container)) {
        New-Item -ItemType Directory -Path $base -Force | Out-Null
    }
    $root = Join-Path $base ('adpi-package-test-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $root | Out-Null
    $script:tempRoots.Add($root)
    return $root
}

function New-BinaryFixture([string]$Root) {
    $bin = Join-Path $Root 'bin'
    New-Item -ItemType Directory -Path $bin | Out-Null
    Set-TextFile $bin 'adpi-cli.exe' 'fake adpi-cli.exe fixture'
    Set-TextFile $bin 'adpi-service.exe' 'fake adpi-service.exe fixture'
    # Decoys: packaging must copy only the two allowlisted executables.
    Set-TextFile $bin 'WinDivert.dll' 'foreign driver library'
    Set-TextFile $bin 'windivert.sys' 'foreign driver'
    Set-TextFile $bin 'helper.dll' 'foreign dll'
    return $bin
}

function New-ConfigFixture([string]$Root) {
    $config = Join-Path $Root 'config'
    New-Item -ItemType Directory -Path $config | Out-Null
    Set-TextFile $config 'service.toml' ('# fixture service config' + [Environment]::NewLine + 'version = 1')
    Set-TextFile $config 'domains.toml' ('# fixture domains config' + [Environment]::NewLine + 'version = 1')
    Set-TextFile $config 'strategies.toml' ('# fixture strategies config' + [Environment]::NewLine + 'version = 1')
    return $config
}

function Invoke-Package {
    param(
        [string]$OutputDir,
        [string]$BinaryDir,
        [string]$ConfigDir,
        [switch]$SkipBuild
    )
    $params = @{ Configuration = 'Release'; OutputDir = $OutputDir }
    if ($SkipBuild) {
        $params['SkipBuild'] = $true
        if (-not [string]::IsNullOrEmpty($BinaryDir)) { $params['BinaryDir'] = $BinaryDir }
    }
    if (-not [string]::IsNullOrEmpty($ConfigDir)) { $params['ConfigDir'] = $ConfigDir }
    try {
        $text = (& $packageScript @params *>&1 | Out-String)
        return [pscustomobject]@{ Exit = 0; Output = $text }
    }
    catch {
        return [pscustomobject]@{ Exit = 1; Output = $_.Exception.Message }
    }
}

function New-FakeCargoShim([string]$Root) {
    $shim = Join-Path $Root 'cargo-shim'
    New-Item -ItemType Directory -Path $shim | Out-Null
    $body = @'
@echo off
setlocal
set "TARGET_BASE=%CARGO_TARGET_DIR%"
for %%R in ("%TARGET_BASE%") do set "BASE=%%~fR"
set "OUT=%BASE%\x86_64-pc-windows-gnu\release"
if not exist "%OUT%" mkdir "%OUT%" >NUL 2>&1
> "%OUT%\adpi-cli.exe" echo fake cli via CARGO_TARGET_DIR
> "%OUT%\adpi-service.exe" echo fake service via CARGO_TARGET_DIR
exit /b 0
'@
    [System.IO.File]::WriteAllText((Join-Path $shim 'cargo.cmd'), $body, [System.Text.Encoding]::ASCII)
    return $shim
}

function Set-CargoEnvironment([string]$Shim, [string]$CargoTarget) {
    $env:PATH = $Shim + [System.IO.Path]::PathSeparator + $env:PATH
    [System.Environment]::SetEnvironmentVariable('CARGO_TARGET_DIR', $CargoTarget)
    # Refresh PowerShell's command cache so 'cargo' resolves to the shim.
    Get-Command cargo -ErrorAction SilentlyContinue | Out-Null
}

function Restore-CargoEnvironment {
    $env:PATH = $script:originalPath
    if ($null -eq $script:originalCargoTarget) {
        [System.Environment]::SetEnvironmentVariable('CARGO_TARGET_DIR', $null)
    }
    else {
        [System.Environment]::SetEnvironmentVariable('CARGO_TARGET_DIR', $script:originalCargoTarget)
    }
}

function Assert-Equal($Expected, $Actual, [string]$Message) {
    if ($Expected -cne $Actual) {
        throw "$Message (expected '$Expected', got '$Actual')"
    }
}

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

function Get-RelativeNames([string]$Root) {
    if (-not (Test-Path -LiteralPath $Root -PathType Container)) { return @() }
    return @(Get-ChildItem -LiteralPath $Root -File -Recurse -Force |
        ForEach-Object { $_.FullName.Substring($Root.Length).TrimStart([char]92, [char]47).Replace([char]92, [char]47) } |
        Sort-Object)
}

function Get-ZipNames([string]$ZipPath) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        return @($archive.Entries |
            ForEach-Object { $_.FullName.Replace([char]92, [char]47) } | Sort-Object)
    }
    finally {
        $archive.Dispose()
    }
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
    Assert-Case 'packages only allowlisted files from a fake fixture' {
        $root = New-TestRoot
        $bin = New-BinaryFixture $root
        $config = New-ConfigFixture $root
        $output = Join-Path $root 'out'
        $result = Invoke-Package -OutputDir $output -BinaryDir $bin -ConfigDir $config -SkipBuild
        Assert-Equal 0 $result.Exit "packaging should succeed: $($result.Output)"

        $package = Join-Path $output 'AdaptiveDPI'
        $names = Get-RelativeNames $package
        Assert-Equal (($expectedFiles | Sort-Object) -join ',') ($names -join ',') 'package contents must be exactly the expected flat file set'

        Assert-Equal 'fake adpi-cli.exe fixture' (Get-TextFile $package 'adpi-cli.exe') 'cli must come from -BinaryDir'
        Assert-Equal 'fake adpi-service.exe fixture' (Get-TextFile $package 'adpi-service.exe') 'service must come from -BinaryDir'
        Assert-Equal ('# fixture service config' + [Environment]::NewLine + 'version = 1') (Get-TextFile $package 'service.toml') 'service.toml must come from -ConfigDir'
        Assert-Equal ('# fixture domains config' + [Environment]::NewLine + 'version = 1') (Get-TextFile $package 'domains.toml') 'domains.toml must come from -ConfigDir'
        Assert-Equal ('# fixture strategies config' + [Environment]::NewLine + 'version = 1') (Get-TextFile $package 'strategies.toml') 'strategies.toml must come from -ConfigDir'

        $license = [System.IO.File]::ReadAllText((Join-Path (Split-Path -Parent $scriptRoot) 'LICENSE'))
        Assert-Equal $license (Get-TextFile $package 'LICENSE') 'LICENSE must be copied verbatim from the repository root'
        Assert-True ((Get-TextFile $package 'README.md') -match 'UNSIGNED DEVELOPMENT BUILD') 'README must mark the package as an unsigned development build'
    }

    Assert-Case 'checksums.txt records a correct SHA-256 for every packaged file' {
        $root = New-TestRoot
        $bin = New-BinaryFixture $root
        $config = New-ConfigFixture $root
        $output = Join-Path $root 'out'
        $result = Invoke-Package -OutputDir $output -BinaryDir $bin -ConfigDir $config -SkipBuild
        Assert-Equal 0 $result.Exit "packaging should succeed: $($result.Output)"
        $package = Join-Path $output 'AdaptiveDPI'

        $lines = @(Get-Content -LiteralPath (Join-Path $package 'checksums.txt'))
        Assert-Equal 7 $lines.Count 'checksums.txt must contain one record per packaged file except itself'
        $names = @()
        foreach ($line in $lines) {
            Assert-True ($line -match '^([0-9a-f]{64})  (\S+)$') "malformed checksum record: $line"
            $hash = $Matches[1]
            $name = $Matches[2]
            $names += $name
            $actual = (Get-FileHash -LiteralPath (Join-Path $package $name) -Algorithm SHA256).Hash.ToLowerInvariant()
            Assert-Equal $hash $actual "SHA-256 mismatch for $name"
        }
        Assert-Equal (($expectedFiles | Where-Object { $_ -cne 'checksums.txt' } | Sort-Object) -join ',') ($names -join ',') 'checksum records must cover all files except checksums.txt itself'
    }

    Assert-Case 'ZIP mirrors the package and contains no driver files' {
        $root = New-TestRoot
        $bin = New-BinaryFixture $root
        $config = New-ConfigFixture $root
        $output = Join-Path $root 'out'
        $result = Invoke-Package -OutputDir $output -BinaryDir $bin -ConfigDir $config -SkipBuild
        Assert-Equal 0 $result.Exit "packaging should succeed: $($result.Output)"

        $zip = Join-Path $output 'AdaptiveDPI-portable.zip'
        Assert-True (Test-Path -LiteralPath $zip -PathType Leaf) 'the portable ZIP must exist'
        $expectedZip = @($expectedFiles | ForEach-Object { "AdaptiveDPI/$_" } | Sort-Object)
        Assert-Equal ($expectedZip -join ',') ((Get-ZipNames $zip) -join ',') 'ZIP entries must mirror the AdaptiveDPI directory'

        $extract = Join-Path $root 'extract'
        Expand-Archive -LiteralPath $zip -DestinationPath $extract
        Assert-Equal ((Get-RelativeNames (Join-Path $output 'AdaptiveDPI')) -join ',') ((Get-RelativeNames (Join-Path $extract 'AdaptiveDPI')) -join ',') 'extracted ZIP must match the package'

        foreach ($base in @($output, $extract)) {
            $forbidden = @(Get-ChildItem -LiteralPath $base -File -Recurse -Force |
                Where-Object { $_.Extension -ieq '.dll' -or $_.Extension -ieq '.sys' -or $_.Name -imatch 'windivert' })
            Assert-Equal 0 $forbidden.Count "no DLL/SYS/WinDivert file may reach $base : $(($forbidden.Name) -join ', ')"
        }
    }

    Assert-Case 'missing required binary fails closed without output' {
        $root = New-TestRoot
        $bin = Join-Path $root 'bin'
        New-Item -ItemType Directory -Path $bin | Out-Null
        Set-TextFile $bin 'adpi-cli.exe' 'only cli'
        $config = New-ConfigFixture $root
        $output = Join-Path $root 'out'
        $result = Invoke-Package -OutputDir $output -BinaryDir $bin -ConfigDir $config -SkipBuild
        Assert-True ($result.Exit -ne 0) 'a missing adpi-service.exe must fail packaging'
        Assert-True ($result.Output -match 'adpi-service.exe') "expected a named error: $($result.Output)"
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $output 'AdaptiveDPI'))) 'no package directory may be created on failure'
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $output 'AdaptiveDPI-portable.zip'))) 'no ZIP may be created on failure'
    }

    Assert-Case '-SkipBuild requires -BinaryDir' {
        $root = New-TestRoot
        $output = Join-Path $root 'out'
        $result = Invoke-Package -OutputDir $output -SkipBuild
        Assert-True ($result.Exit -ne 0) '-SkipBuild without -BinaryDir must fail'
        Assert-True ($result.Output -match 'BinaryDir') "expected a -BinaryDir error: $($result.Output)"
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $output 'AdaptiveDPI'))) 'no package may be created'
    }

    Assert-Case 'build honors absolute CARGO_TARGET_DIR' {
        $root = New-TestRoot
        $targetRoot = Join-Path $root 'custom-target'
        New-Item -ItemType Directory -Path $targetRoot | Out-Null
        $shim = New-FakeCargoShim $root
        $output = Join-Path $root 'out'
        try {
            Set-CargoEnvironment $shim $targetRoot
            $result = Invoke-Package -OutputDir $output
            Assert-Equal 0 $result.Exit "packaging should succeed: $($result.Output)"
            $package = Join-Path $output 'AdaptiveDPI'
            Assert-True ((Get-TextFile $package 'adpi-cli.exe') -match 'fake cli via CARGO_TARGET_DIR') 'cli must come from the absolute CARGO_TARGET_DIR'
            Assert-True ((Get-TextFile $package 'adpi-service.exe') -match 'fake service via CARGO_TARGET_DIR') 'service must come from the absolute CARGO_TARGET_DIR'
        }
        finally { Restore-CargoEnvironment }
    }

    Assert-Case 'build resolves relative CARGO_TARGET_DIR against the repository root' {
        $root = New-TestRoot
        $targetRoot = Join-Path $root 'custom-target'
        New-Item -ItemType Directory -Path $targetRoot | Out-Null
        $shim = New-FakeCargoShim $root
        $output = Join-Path $root 'out'
        Push-Location $packageRoot
        try { $relativeTarget = (Resolve-Path -LiteralPath $targetRoot -Relative) }
        finally { Pop-Location }
        try {
            Set-CargoEnvironment $shim $relativeTarget
            $result = Invoke-Package -OutputDir $output
            Assert-Equal 0 $result.Exit "packaging should succeed: $($result.Output)"
            $package = Join-Path $output 'AdaptiveDPI'
            Assert-True ((Get-TextFile $package 'adpi-cli.exe') -match 'fake cli via CARGO_TARGET_DIR') 'cli must come from the relative CARGO_TARGET_DIR'
            Assert-True ((Get-TextFile $package 'adpi-service.exe') -match 'fake service via CARGO_TARGET_DIR') 'service must come from the relative CARGO_TARGET_DIR'
        }
        finally { Restore-CargoEnvironment }
    }

    Assert-Case 'compression failure keeps the old ZIP and removes staging' {
        $root = New-TestRoot
        $bin = New-BinaryFixture $root
        $config = New-ConfigFixture $root
        $output = Join-Path $root 'out'
        $first = Invoke-Package -OutputDir $output -BinaryDir $bin -ConfigDir $config -SkipBuild
        Assert-Equal 0 $first.Exit "initial packaging should succeed: $($first.Output)"
        $zip = Join-Path $output 'AdaptiveDPI-portable.zip'
        $oldHash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash

        function global:Compress-Archive {
            [CmdletBinding()]
            param([string]$Path, [string]$DestinationPath, [string]$CompressionLevel, [switch]$Force)
            throw 'simulated compression failure'
        }
        try {
            $result = Invoke-Package -OutputDir $output -BinaryDir $bin -ConfigDir $config -SkipBuild
        }
        finally {
            Remove-Item -LiteralPath 'Function:\Compress-Archive' -Force -ErrorAction SilentlyContinue
        }
        Assert-True ($result.Exit -ne 0) 'compression failure must fail packaging'
        Assert-True ($result.Output -match 'simulated compression failure') "expected the injected failure: $($result.Output)"
        Assert-Equal $oldHash (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash 'the previous valid ZIP must remain at the final path'
        $leftovers = @(Get-ChildItem -LiteralPath $output -Force -File |
            Where-Object { $_.Name -like '*staging*' -or $_.Name -like '*.old-*' -or $_.Name -like '*.tmp' })
        Assert-Equal 0 $leftovers.Count "no staging artefact may remain: $(($leftovers.Name) -join ', ')"
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $output 'AdaptiveDPI'))) 'a failed run must not leave a staged package directory'
    }

    Assert-Case 'publish failure restores the old ZIP and removes staging' {
        $root = New-TestRoot
        $bin = New-BinaryFixture $root
        $config = New-ConfigFixture $root
        $output = Join-Path $root 'out'
        $first = Invoke-Package -OutputDir $output -BinaryDir $bin -ConfigDir $config -SkipBuild
        Assert-Equal 0 $first.Exit "initial packaging should succeed: $($first.Output)"
        $zip = Join-Path $output 'AdaptiveDPI-portable.zip'
        $oldHash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash

        $global:publishFailureUsed = $false
        function global:Move-Item {
            [CmdletBinding()]
            param([string]$LiteralPath, [string]$Path, [string]$Destination, [switch]$Force)
            if ($Destination -like '*AdaptiveDPI-portable.zip' -and -not $global:publishFailureUsed) {
                $global:publishFailureUsed = $true
                throw 'simulated publish failure'
            }
            $source = if ($PSBoundParameters.ContainsKey('LiteralPath')) { $LiteralPath } else { $Path }
            if (Test-Path -LiteralPath $Destination -PathType Leaf) {
                Remove-Item -LiteralPath $Destination -Force
            }
            [System.IO.File]::Move($source, $Destination)
        }
        try {
            $result = Invoke-Package -OutputDir $output -BinaryDir $bin -ConfigDir $config -SkipBuild
        }
        finally {
            Remove-Item -LiteralPath 'Function:\Move-Item' -Force -ErrorAction SilentlyContinue
        }
        Assert-True ($result.Exit -ne 0) 'publish failure must fail packaging'
        Assert-True ($result.Output -match 'simulated publish failure') "expected the injected failure: $($result.Output)"
        Assert-True $global:publishFailureUsed 'the simulated publish failure must actually be reached'
        Assert-Equal $oldHash (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash 'the old ZIP must be restored after a failed publish'
        $leftovers = @(Get-ChildItem -LiteralPath $output -Force -File |
            Where-Object { $_.Name -like '*staging*' -or $_.Name -like '*.old-*' -or $_.Name -like '*.tmp' })
        Assert-Equal 0 $leftovers.Count "no staging or backup artefact may remain: $(($leftovers.Name) -join ', ')"
    }

    Write-Output "portable packaging tests: $($script:passed) passed, $($script:failed) failed"
    if ($script:failed -gt 0) { exit 1 }
}
finally {
    foreach ($root in $script:tempRoots) {
        if (Test-Path -LiteralPath $root) {
            Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
