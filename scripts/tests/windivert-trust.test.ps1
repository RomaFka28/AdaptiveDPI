#Requires -Version 5.1
<#
.SYNOPSIS
Fixture tests for scripts/verify-windivert-package.ps1.

.DESCRIPTION
Builds synthetic ZIP and directory fixtures in a temporary root and deletes
them afterwards. The only signed fixture is the local PowerShell executable,
read as data and copied into the fixture; it is never executed, installed or
committed. No network, admin rights, real WinDivert binary or driver is used.

The real installer/windivert-trust.json is parsed by the schema case only:
its pinned hashes are never used as a file fixture.

.PARAMETER AllowSkipFixture
By default a missing or unsigned local PowerShell fixture is a test failure.
This explicit opt-in converts that condition into a printed SKIP; CI and the
release checklist must not use it.
#>
[CmdletBinding()]
param(
    [switch]$AllowSkipFixture
)

$ErrorActionPreference = 'Stop'

$scriptRoot = Split-Path -Parent $PSScriptRoot
$verifier = Join-Path $scriptRoot 'verify-windivert-package.ps1'
$repositoryRoot = Split-Path -Parent $scriptRoot
$realAnchor = Join-Path $repositoryRoot 'installer/windivert-trust.json'

$script:passed = 0
$script:failed = 0
$script:skipped = 0
$script:tempRoots = New-Object 'System.Collections.Generic.List[string]'

function Skip-Case([string]$Reason) {
    throw ('__SKIP__' + $Reason)
}

function Assert-Case([string]$Name, [scriptblock]$Body) {
    try {
        & $Body
        $script:passed++
        Write-Output "ok   $Name"
    }
    catch {
        $message = $_.Exception.Message
        if ($message.StartsWith('__SKIP__')) {
            $script:skipped++
            Write-Output ("SKIP $Name : " + $message.Substring(8))
        }
        else {
            $script:failed++
            Write-Output "FAIL $Name : $message"
        }
    }
}

function Assert-Equal($Expected, $Actual, [string]$Message) {
    if ($Expected -cne $Actual) {
        throw "$Message (expected '$Expected', got '$Actual')"
    }
}

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

function New-TestRoot {
    $base = Join-Path (Join-Path $env:LOCALAPPDATA 'Temp') 'opencode'
    if (-not (Test-Path -LiteralPath $base -PathType Container)) {
        New-Item -ItemType Directory -Path $base -Force | Out-Null
    }
    $root = Join-Path $base ('adpi-windivert-trust-test-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $root | Out-Null
    $script:tempRoots.Add($root)
    return $root
}

function Get-Sha256Hex([byte[]]$Bytes) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return ([System.BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant()
    }
    finally { $sha.Dispose() }
}

function Get-SignedFixture {
    $source = Join-Path $PSHOME 'powershell.exe'
    $reason = $null
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
        $reason = "signed fixture not found: $source"
    }
    else {
        $signature = Get-AuthenticodeSignature -LiteralPath $source
        if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate) {
            $reason = "signed fixture is not Authenticode-Valid here ($($signature.Status))"
        }
        else {
            $versionInfo = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($source)
            if ($versionInfo.FileVersion -notmatch '^(\d+)\.(\d+)') {
                $reason = 'signed fixture has no parseable major.minor file version'
            }
        }
    }
    if ($null -ne $reason) {
        if ($AllowSkipFixture) { Skip-Case $reason }
        throw ("signed fixture unavailable (use -AllowSkipFixture only for local diagnosis): " + $reason)
    }
    return [pscustomobject]@{
        Source     = $source
        Bytes      = [System.IO.File]::ReadAllBytes($source)
        Signature  = $signature
        Major      = [int]$Matches[1]
        Minor      = [int]$Matches[2]
    }
}

function Get-SyntheticLicenseBytes {
    return [System.Text.Encoding]::UTF8.GetBytes(('GNU LESSER GENERAL PUBLIC LICENSE' + [Environment]::NewLine + 'Version 3' + [Environment]::NewLine + 'Synthetic LGPL notice.'))
}

function New-Anchor($Fixture, [byte[]]$DllBytes, [byte[]]$SysBytes, [byte[]]$PackageBytes) {
    $licenseBytes = Get-SyntheticLicenseBytes
    $majorMinor = "$($Fixture.Major).$($Fixture.Minor)"
    return [ordered]@{
        schema_version     = 1
        product            = 'WinDivert'
        version            = "$majorMinor.0"
        package_url        = 'https://example.invalid/WinDivert-synthetic.zip'
        package_size       = $PackageBytes.Length
        package_sha256     = Get-Sha256Hex $PackageBytes
        x64                = [ordered]@{
            dll_name                   = 'WinDivert.dll'
            dll_size                   = $DllBytes.Length
            dll_sha256                 = Get-Sha256Hex $DllBytes
            dll_authenticode           = 'NotSigned'
            sys_name                   = 'WinDivert64.sys'
            sys_size                   = $SysBytes.Length
            sys_sha256                 = Get-Sha256Hex $SysBytes
            sys_authenticode           = 'Valid'
            sys_file_version           = $majorMinor
            publisher_subject          = $Fixture.Signature.SignerCertificate.Subject
            publisher_thumbprint       = $Fixture.Signature.SignerCertificate.Thumbprint
            allowed_extra_binary_names = @()
        }
        license_file       = 'LICENSE'
        license_size       = $licenseBytes.Length
        license_sha256     = Get-Sha256Hex $licenseBytes
        source_offer_file  = 'SOURCE-OFFER.txt'
        notice_file        = 'NOTICE.txt'
        notes              = 'Synthetic fixture: no official WinDivert binary is used.'
    }
}

function Write-Anchor([string]$Directory, $Anchor) {
    $path = Join-Path $Directory 'trust.json'
    $json = ConvertTo-Json -InputObject $Anchor -Depth 8
    [System.IO.File]::WriteAllText($path, $json, (New-Object System.Text.UTF8Encoding($false)))
    return $path
}

function New-Entries([byte[]]$DllBytes, [byte[]]$SysBytes, [string[]]$Omit = @(), $Extra = @()) {
    $license = Get-SyntheticLicenseBytes
    $offer = [System.Text.Encoding]::UTF8.GetBytes('Synthetic written offer for source code.')
    $notice = [System.Text.Encoding]::UTF8.GetBytes('Synthetic WinDivert notice.')
    $entries = @()
    if ($Omit -notcontains 'dll') { $entries += @{ Name = 'WinDivert.dll'; Bytes = $DllBytes } }
    if ($Omit -notcontains 'sys') { $entries += @{ Name = 'WinDivert64.sys'; Bytes = $SysBytes } }
    if ($Omit -notcontains 'license') { $entries += @{ Name = 'LICENSE'; Bytes = $license } }
    if ($Omit -notcontains 'offer') { $entries += @{ Name = 'SOURCE-OFFER.txt'; Bytes = $offer } }
    if ($Omit -notcontains 'notice') { $entries += @{ Name = 'NOTICE.txt'; Bytes = $notice } }
    foreach ($entry in $Extra) { $entries += $entry }
    return $entries
}

function New-Zip([string]$Path, $Entries) {
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::CreateNew)
    try {
        $archive = New-Object System.IO.Compression.ZipArchive($stream, [System.IO.Compression.ZipArchiveMode]::Create, $false)
        try {
            foreach ($entry in $Entries) {
                $zipEntry = $archive.CreateEntry([string]$entry.Name, [System.IO.Compression.CompressionLevel]::Optimal)
                $target = $zipEntry.Open()
                try { $target.Write([byte[]]$entry.Bytes, 0, $entry.Bytes.Length) }
                finally { $target.Dispose() }
            }
        }
        finally { $archive.Dispose() }
    }
    finally { $stream.Dispose() }
}

function New-Directory([string]$Root, $Entries) {
    foreach ($entry in $Entries) {
        [System.IO.File]::WriteAllBytes((Join-Path $Root $entry.Name), [byte[]]$entry.Bytes)
    }
}

function Invoke-Verifier([string]$Package, [string]$AnchorPath, [string]$InstallRoot, [switch]$AllowUnverifiedDirectory) {
    if (-not (Test-Path -LiteralPath $verifier -PathType Leaf)) {
        throw "verifier script not found: $verifier"
    }
    $parameters = @{ PackagePath = $Package; TrustAnchorPath = $AnchorPath }
    if (-not [string]::IsNullOrEmpty($InstallRoot)) {
        $parameters['InstallRoot'] = $InstallRoot
    }
    if ($AllowUnverifiedDirectory) {
        $parameters['AllowUnverifiedDirectory'] = $true
    }
    $text = (& $verifier @parameters 2>&1 | Out-String)
    return [pscustomobject]@{ Output = $text }
}

function Assert-VerifierRejects([scriptblock]$Body, [string]$Pattern) {
    $accepted = $false
    $message = ''
    try { & $Body; $accepted = $true } catch { $message = $_.Exception.Message }
    if ($accepted) { throw 'verifier accepted the package but the case expects rejection' }
    if ($message -notmatch $Pattern) { throw "unexpected rejection reason: $message" }
}

try {
    Assert-Case 'real trust anchor parses and pins the required fields' {
        Assert-True (Test-Path -LiteralPath $realAnchor -PathType Leaf) 'trust anchor file is missing'
        $anchorBytes = [System.IO.File]::ReadAllBytes($realAnchor)
        Assert-True (-not ($anchorBytes.Length -ge 3 -and $anchorBytes[0] -eq 0xEF -and $anchorBytes[1] -eq 0xBB -and $anchorBytes[2] -eq 0xBF)) 'windivert-trust.json must be UTF-8 without BOM'
        $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)
        $anchorText = $strictUtf8.GetString($anchorBytes)
        $anchor = $anchorText | ConvertFrom-Json
        Assert-Equal 1 $anchor.schema_version 'schema_version'
        Assert-Equal 'WinDivert' $anchor.product 'product'
        Assert-Equal '2.2.2' $anchor.version 'version'
        Assert-True ($anchor.package_sha256 -match '^[0-9a-f]{64}$') 'package_sha256 shape'
        Assert-True ($anchor.package_url -like 'https://*') 'package_url must be https'
        Assert-Equal 'WinDivert.dll' $anchor.x64.dll_name 'dll_name'
        Assert-Equal 'WinDivert64.sys' $anchor.x64.sys_name 'sys_name'
        Assert-True ($anchor.x64.dll_sha256 -match '^[0-9a-f]{64}$') 'dll_sha256 shape'
        Assert-True ($anchor.x64.sys_sha256 -match '^[0-9a-f]{64}$') 'sys_sha256 shape'
        Assert-Equal 'NotSigned' $anchor.x64.dll_authenticode 'dll_authenticode'
        Assert-Equal 'Valid' $anchor.x64.sys_authenticode 'sys_authenticode'
        Assert-True ($anchor.x64.publisher_thumbprint -match '^[0-9A-Fa-f]{40}$') 'publisher_thumbprint shape'
        Assert-True ($anchor.x64.sys_file_version -match '^\d+\.\d+$') 'sys_file_version shape'
        Assert-True (-not [string]::IsNullOrWhiteSpace($anchor.license_file)) 'license_file'
        Assert-Equal 61349 $anchor.license_size 'license_size'
        Assert-Equal '14A0CB5214D536E4FDAE6AA3F5696F981EEDA106CD026E9794BBA489EE79D628' $anchor.license_sha256 'license_sha256'
        Assert-True (-not [string]::IsNullOrWhiteSpace($anchor.source_offer_file)) 'source_offer_file must be pinned'
        Assert-True (-not [string]::IsNullOrWhiteSpace($anchor.notice_file)) 'notice_file must be pinned'
        Assert-Equal '2.2' $anchor.x64.sys_file_version 'preserved owner value: sys_file_version'
        Assert-True ($anchor.x64.publisher_subject -notmatch '\?') 'publisher_subject must not contain literal question marks'
        Assert-True ($anchor.x64.publisher_subject -match '[\u4e00-\u9fff]{2,}') 'publisher_subject must contain the Unicode certificate subject'
    }

    Assert-Case 'synthetic ZIP package verifies and emits a small JSON result' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'WinDivert-synthetic.zip'
        $entries = New-Entries $fixture.Bytes $fixture.Bytes
        New-Zip $zip $entries
        $zipBytes = [System.IO.File]::ReadAllBytes($zip)
        $anchorPath = Write-Anchor $root (New-Anchor $fixture $fixture.Bytes $fixture.Bytes $zipBytes)

        $result = Invoke-Verifier $zip $anchorPath
        $json = $result.Output | ConvertFrom-Json
        Assert-Equal $true $json.ok 'result.ok'
        Assert-Equal (Get-Sha256Hex $zipBytes) $json.package_sha256 'result.package_sha256'
        Assert-Equal $true $json.package_sha256_verified 'result.package_sha256_verified'
        Assert-Equal 'zip' $json.package_type 'result.package_type'
        Assert-Equal 'https://example.invalid/WinDivert-synthetic.zip' $json.source_url 'result.source_url'
        Assert-Equal 2 $json.files.Count 'result.files count'
        Assert-Equal 'WinDivert.dll' $json.files[0].name 'first verified file'
        Assert-Equal 'WinDivert64.sys' $json.files[1].name 'second verified file'
        Assert-Equal (Get-Sha256Hex $fixture.Bytes) $json.files[0].sha256 'dll hash in result'
        Assert-Equal 'WinDivert.dll' $json.files[0].relative_path 'DLL relative path in result'
        Assert-Equal 'WinDivert64.sys' $json.files[1].relative_path 'SYS relative path in result'
        Assert-Equal 'Valid' $json.files[1].authenticode 'sys signature status in result'
        Assert-Equal $anchorPath $json.trust_anchor 'result.trust_anchor'
    }

    Assert-Case 'extracted directory input fails closed without the opt-in switch' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $package = Join-Path $root 'package'
        New-Item -ItemType Directory -Path $package | Out-Null
        New-Directory $package (New-Entries $fixture.Bytes $fixture.Bytes)
        $zip = Join-Path $root 'unused-package.zip'
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes)
        $anchorPath = Write-Anchor $root (New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip)))

        Assert-VerifierRejects { Invoke-Verifier $package $anchorPath | Out-Null } 'AllowUnverifiedDirectory'
    }

    Assert-Case 'opted-in directory reports unverified trust fields' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $package = Join-Path $root 'package'
        New-Item -ItemType Directory -Path $package | Out-Null
        New-Directory $package (New-Entries $fixture.Bytes $fixture.Bytes)
        $zip = Join-Path $root 'unused-package.zip'
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes)
        $anchorPath = Write-Anchor $root (New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip)))

        $json = (Invoke-Verifier $package $anchorPath -AllowUnverifiedDirectory).Output | ConvertFrom-Json
        Assert-Equal $true $json.ok 'opted-in directory must verify pinned files'
        Assert-Equal 'unverified-directory' $json.package_type 'package_type must mark the unverified input'
        Assert-Equal $false $json.package_sha256_verified 'archive digest cannot be verified from a directory'
        Assert-True (($json.warnings -join ' ') -match 'unverified') 'the result must warn that installation is not allowed'
        Assert-Equal 2 $json.files.Count 'pinned files must still be verified'
    }

    Assert-Case 'install root may supply the source offer and notice files' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes @('offer', 'notice'))
        $anchorPath = Write-Anchor $root (New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip)))
        $install = Join-Path $root 'install'
        New-Item -ItemType Directory -Path $install | Out-Null
        New-Directory $install (New-Entries @() @() @('dll', 'sys', 'license'))

        $json = (Invoke-Verifier $zip $anchorPath $install).Output | ConvertFrom-Json
        Assert-Equal $true $json.ok 'install-root documentation must be accepted'
        Assert-Equal 'SOURCE-OFFER.txt' $json.documents.source_offer 'source offer from install root'
        Assert-Equal 'NOTICE.txt' $json.documents.notice 'notice from install root'
    }

    Assert-Case 'LGPL license cannot be supplied from the install root' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes @('license'))
        $anchorPath = Write-Anchor $root (New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip)))
        $install = Join-Path $root 'install'
        New-Item -ItemType Directory -Path $install | Out-Null
        New-Directory $install (New-Entries @() @() @('dll', 'sys'))

        Assert-VerifierRejects { Invoke-Verifier $zip $anchorPath $install | Out-Null } 'missing LGPL license file'
    }

    Assert-Case 'single-element allowed_extra_binary_names normalizes to one name' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        $extra = @(@{ Name = 'WinDivert32.sys'; Bytes = [System.Text.Encoding]::UTF8.GetBytes('synthetic companion driver') })
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes @() $extra)
        $anchor = New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip))
        $anchor['x64']['allowed_extra_binary_names'] = @('WinDivert32.sys')
        $anchorPath = Write-Anchor $root $anchor

        $json = (Invoke-Verifier $zip $anchorPath).Output | ConvertFrom-Json
        Assert-Equal $true $json.ok 'a one-element array must be accepted'
        Assert-Equal 2 $json.files.Count 'only pinned files are reported as verified'
    }

    Assert-Case 'multi-element allowed_extra_binary_names accepts both names' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        $extra = @(
            @{ Name = 'WinDivert32.sys'; Bytes = [System.Text.Encoding]::UTF8.GetBytes('synthetic companion driver') },
            @{ Name = 'helper.dll'; Bytes = [System.Text.Encoding]::UTF8.GetBytes('synthetic helper') }
        )
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes @() $extra)
        $anchor = New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip))
        $anchor['x64']['allowed_extra_binary_names'] = @('WinDivert32.sys', 'helper.dll')
        $anchorPath = Write-Anchor $root $anchor

        $json = (Invoke-Verifier $zip $anchorPath).Output | ConvertFrom-Json
        Assert-Equal $true $json.ok 'a multi-element array must be accepted'
        Assert-Equal 2 $json.files.Count 'only pinned files are reported as verified'
    }

    Assert-Case 'string allowed_extra_binary_names is accepted' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        $extra = @(@{ Name = 'WinDivert32.sys'; Bytes = [System.Text.Encoding]::UTF8.GetBytes('synthetic companion driver') })
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes @() $extra)
        $anchor = New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip))
        $anchor['x64']['allowed_extra_binary_names'] = 'WinDivert32.sys'
        $anchorPath = Write-Anchor $root $anchor

        $json = (Invoke-Verifier $zip $anchorPath).Output | ConvertFrom-Json
        Assert-Equal $true $json.ok 'a single string must be accepted'
    }

    Assert-Case 'duplicate names in allowed_extra_binary_names are rejected' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes)
        $anchor = New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip))
        $anchor['x64']['allowed_extra_binary_names'] = @('WinDivert32.sys', 'WinDivert32.sys')
        $anchorPath = Write-Anchor $root $anchor
        Assert-VerifierRejects { Invoke-Verifier $zip $anchorPath | Out-Null } 'duplicate.*allowed_extra_binary_names'
    }

    Assert-Case 'path traversal name in allowed_extra_binary_names is rejected' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes)
        $anchor = New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip))
        $anchor['x64']['allowed_extra_binary_names'] = @('../evil.sys')
        $anchorPath = Write-Anchor $root $anchor
        Assert-VerifierRejects { Invoke-Verifier $zip $anchorPath | Out-Null } 'flat file name'
    }

    Assert-Case 'x64 copies are selected when the package also contains x86 copies' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        $decoy = [System.Text.Encoding]::UTF8.GetBytes('synthetic x86 decoy')
        $extra = @(
            @{ Name = 'x64/WinDivert.dll'; Bytes = $fixture.Bytes },
            @{ Name = 'x64/WinDivert64.sys'; Bytes = $fixture.Bytes },
            @{ Name = 'x86/WinDivert.dll'; Bytes = $decoy },
            @{ Name = 'x86/WinDivert64.sys'; Bytes = $decoy }
        )
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes @('dll', 'sys') $extra)
        $anchorPath = Write-Anchor $root (New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip)))

        $json = (Invoke-Verifier $zip $anchorPath).Output | ConvertFrom-Json
        Assert-Equal $true $json.ok 'the x64 copies must be verified'
        Assert-Equal (Get-Sha256Hex $fixture.Bytes) $json.files[0].sha256 'x64 DLL hash'
        Assert-Equal (Get-Sha256Hex $fixture.Bytes) $json.files[1].sha256 'x64 SYS hash'
    }

    Assert-Case 'ambiguous pinned file without an x64 directory fails closed' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        $decoy = [System.Text.Encoding]::UTF8.GetBytes('synthetic ambiguous copy')
        $extra = @(
            @{ Name = 'a/WinDivert64.sys'; Bytes = $decoy },
            @{ Name = 'b/WinDivert64.sys'; Bytes = $decoy }
        )
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes @() $extra)
        $anchorPath = Write-Anchor $root (New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip)))
        Assert-VerifierRejects { Invoke-Verifier $zip $anchorPath | Out-Null } 'ambiguous'
    }

    Assert-Case 'package SHA-256 mismatch fails closed' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes)
        $anchor = New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip))
        $anchor['package_sha256'] = '0' * 64
        $anchorPath = Write-Anchor $root $anchor
        Assert-VerifierRejects { Invoke-Verifier $zip $anchorPath | Out-Null } 'package SHA-256 mismatch'
    }

    Assert-Case 'package size mismatch fails closed' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes)
        $anchor = New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip))
        $anchor['package_size'] = $anchor['package_size'] + 1
        $anchorPath = Write-Anchor $root $anchor
        Assert-VerifierRejects { Invoke-Verifier $zip $anchorPath | Out-Null } 'package size mismatch'
    }

    Assert-Case 'DLL SHA-256 mismatch fails closed' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes)
        $anchor = New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip))
        $anchor['x64']['dll_sha256'] = '0' * 64
        $anchorPath = Write-Anchor $root $anchor
        Assert-VerifierRejects { Invoke-Verifier $zip $anchorPath | Out-Null } 'WinDivert.dll SHA-256 mismatch'
    }

    Assert-Case 'SYS SHA-256 mismatch fails closed' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes)
        $anchor = New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip))
        $anchor['x64']['sys_sha256'] = '0' * 64
        $anchorPath = Write-Anchor $root $anchor
        Assert-VerifierRejects { Invoke-Verifier $zip $anchorPath | Out-Null } 'WinDivert64.sys SHA-256 mismatch'
    }

    Assert-Case 'wrong publisher thumbprint fails closed' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes)
        $anchor = New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip))
        $anchor['x64']['publisher_thumbprint'] = '0' * 40
        $anchorPath = Write-Anchor $root $anchor
        Assert-VerifierRejects { Invoke-Verifier $zip $anchorPath | Out-Null } 'publisher thumbprint mismatch'
    }

    Assert-Case 'unsigned SYS file fails Authenticode even when hashes match' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        $unsigned = [System.Text.Encoding]::UTF8.GetBytes('synthetic unsigned driver text')
        New-Zip $zip (New-Entries $fixture.Bytes $unsigned)
        $anchorPath = Write-Anchor $root (New-Anchor $fixture $fixture.Bytes $unsigned ([System.IO.File]::ReadAllBytes($zip)))
        Assert-VerifierRejects { Invoke-Verifier $zip $anchorPath | Out-Null } 'Authenticode'
    }

    Assert-Case 'unexpected DLL in the package fails closed' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        $extra = @(@{ Name = 'Evil.dll'; Bytes = [System.Text.Encoding]::UTF8.GetBytes('foreign dll') })
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes @() $extra)
        $anchorPath = Write-Anchor $root (New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip)))
        Assert-VerifierRejects { Invoke-Verifier $zip $anchorPath | Out-Null } 'unexpected binary'
    }

    Assert-Case 'missing DLL fails closed' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes @('dll'))
        $anchorPath = Write-Anchor $root (New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip)))
        Assert-VerifierRejects { Invoke-Verifier $zip $anchorPath | Out-Null } 'missing required DLL'
    }

    Assert-Case 'missing SYS fails closed' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes @('sys'))
        $anchorPath = Write-Anchor $root (New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip)))
        Assert-VerifierRejects { Invoke-Verifier $zip $anchorPath | Out-Null } 'missing required SYS'
    }

    Assert-Case 'missing LGPL license fails closed' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes @('license'))
        $anchorPath = Write-Anchor $root (New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip)))
        Assert-VerifierRejects { Invoke-Verifier $zip $anchorPath | Out-Null } 'LGPL license file'
    }

    Assert-Case 'LICENSE SHA-256 mismatch fails closed' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes)
        $anchor = New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip))
        $anchor['license_sha256'] = '0' * 64
        $anchorPath = Write-Anchor $root $anchor
        Assert-VerifierRejects { Invoke-Verifier $zip $anchorPath | Out-Null } 'LICENSE SHA-256 mismatch'
    }

    Assert-Case 'LICENSE size mismatch fails closed' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes)
        $anchor = New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip))
        $anchor['license_size'] = [uint64]$anchor['license_size'] + 1
        $anchorPath = Write-Anchor $root $anchor
        Assert-VerifierRejects { Invoke-Verifier $zip $anchorPath | Out-Null } 'LICENSE size mismatch'
    }

    Assert-Case 'license without LGPL marker fails closed' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        $entries = New-Entries $fixture.Bytes $fixture.Bytes @('license')
        $proprietary = [System.Text.Encoding]::UTF8.GetBytes('proprietary license without the required notice')
        $entries += @{ Name = 'LICENSE'; Bytes = $proprietary }
        New-Zip $zip $entries
        $anchor = New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip))
        $anchor['license_size'] = $proprietary.Length
        $anchor['license_sha256'] = Get-Sha256Hex $proprietary
        $anchorPath = Write-Anchor $root $anchor
        Assert-VerifierRejects { Invoke-Verifier $zip $anchorPath | Out-Null } 'LGPL'
    }

    Assert-Case 'missing source offer fails closed' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes @('offer'))
        $anchorPath = Write-Anchor $root (New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip)))
        Assert-VerifierRejects { Invoke-Verifier $zip $anchorPath | Out-Null } 'source offer'
    }

    Assert-Case 'missing notice fails closed' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes @('notice'))
        $anchorPath = Write-Anchor $root (New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip)))
        Assert-VerifierRejects { Invoke-Verifier $zip $anchorPath | Out-Null } 'notice file'
    }

    Assert-Case 'zip path traversal entry is rejected before extraction' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        $escapedName = 'adpi-t8-traversal-evil.txt'
        $escapedPath = Join-Path ([System.IO.Path]::GetTempPath()) $escapedName
        Assert-True (-not (Test-Path -LiteralPath $escapedPath)) "test precondition: $escapedPath must not exist"
        $extra = @(@{ Name = ('../' + $escapedName); Bytes = [System.Text.Encoding]::UTF8.GetBytes('escape') })
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes @() $extra)
        $anchorPath = Write-Anchor $root (New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip)))
        Assert-VerifierRejects { Invoke-Verifier $zip $anchorPath | Out-Null } 'traversal'
        Assert-True (-not (Test-Path -LiteralPath $escapedPath)) 'nothing may be extracted into the staging parent (GetTempPath)'
    }

    Assert-Case 'zip absolute entry is rejected before extraction' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        $extra = @(@{ Name = 'C:/evil.txt'; Bytes = [System.Text.Encoding]::UTF8.GetBytes('absolute') })
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes @() $extra)
        $anchorPath = Write-Anchor $root (New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip)))
        Assert-VerifierRejects { Invoke-Verifier $zip $anchorPath | Out-Null } 'absolute path'
    }

    Assert-Case 'duplicate zip entries are rejected' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        $extra = @(@{ Name = 'WinDivert.dll'; Bytes = $fixture.Bytes })
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes @() $extra)
        $anchorPath = Write-Anchor $root (New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip)))
        Assert-VerifierRejects { Invoke-Verifier $zip $anchorPath | Out-Null } 'duplicate zip entry'
    }

    Assert-Case 'unexpected SYS in the package fails closed' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        $extra = @(@{ Name = 'Evil.sys'; Bytes = [System.Text.Encoding]::UTF8.GetBytes('foreign driver') })
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes @() $extra)
        $anchorPath = Write-Anchor $root (New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip)))
        Assert-VerifierRejects { Invoke-Verifier $zip $anchorPath | Out-Null } 'unexpected binary'
    }

    Assert-Case 'signed DLL is accepted when dll_authenticode is Valid' {
        $fixture = Get-SignedFixture
        # Both pinned binaries use the same signed local PowerShell fixture;
        # no other signed fixture path is available without admin or network.
        Assert-Equal $fixture.Source (Join-Path $PSHOME 'powershell.exe') 'this case requires the shared PowerShell signed fixture'
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes)
        $anchor = New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip))
        $anchor['x64']['dll_authenticode'] = 'Valid'
        $anchorPath = Write-Anchor $root $anchor

        $json = (Invoke-Verifier $zip $anchorPath).Output | ConvertFrom-Json
        Assert-Equal $true $json.ok 'a signed pinned DLL must pass the Valid policy'
        Assert-Equal 'Valid' $json.files[0].authenticode 'DLL signature status'
    }

    Assert-Case 'UTF-8 BOM trust anchor is rejected' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $zip = Join-Path $root 'package.zip'
        New-Zip $zip (New-Entries $fixture.Bytes $fixture.Bytes)
        $anchorPath = Join-Path $root 'bom-trust.json'
        $anchorJson = ConvertTo-Json -InputObject (New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([System.IO.File]::ReadAllBytes($zip))) -Depth 8
        [System.IO.File]::WriteAllText($anchorPath, $anchorJson, (New-Object System.Text.UTF8Encoding($true)))
        Assert-VerifierRejects { Invoke-Verifier $zip $anchorPath | Out-Null } 'UTF-8 without BOM'
    }

    Assert-Case 'missing package path fails closed' {
        $fixture = Get-SignedFixture
        $root = New-TestRoot
        $anchorPath = Write-Anchor $root (New-Anchor $fixture $fixture.Bytes $fixture.Bytes ([byte[]](1..32)))
        Assert-VerifierRejects { Invoke-Verifier (Join-Path $root 'missing.zip') $anchorPath | Out-Null } 'package not found'
    }

    Assert-Case 'invalid trust anchor JSON fails closed' {
        $root = New-TestRoot
        $anchorPath = Join-Path $root 'bad-trust.json'
        [System.IO.File]::WriteAllText($anchorPath, '{ not json', [System.Text.Encoding]::ASCII)
        Assert-VerifierRejects { Invoke-Verifier $anchorPath $anchorPath | Out-Null } 'not valid JSON'
    }

    Write-Output "windivert trust tests: $($script:passed) passed, $($script:failed) failed, $($script:skipped) skipped"
    if ($script:failed -gt 0) { exit 1 }
}
finally {
    foreach ($root in $script:tempRoots) {
        if (Test-Path -LiteralPath $root) {
            Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
