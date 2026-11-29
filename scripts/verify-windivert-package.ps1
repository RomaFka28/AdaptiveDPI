#Requires -Version 5.1
<#
.SYNOPSIS
Verifies a local WinDivert package against a pinned trust anchor before any
installer may use it.

.DESCRIPTION
Accepts a local ZIP archive, which is the only input an installer may trust,
or an already extracted directory for diagnostics only. It verifies the
archive digest and size, the pinned DLL/SYS bytes and sizes, the official
driver signature and publisher thumbprint, the WinDivert version, and the
LGPL licence plus source-offer and notice files.

A directory input cannot have its archive digest verified and is rejected by
default. Only -AllowUnverifiedDirectory opts in; that mode reports
package_type = "unverified-directory" and package_sha256_verified = false, and
must never be used for installation. The installer must copy exactly the
relative_path values reported in files[].

The script never executes a package file, never loads or installs the driver,
never writes outside a fresh temporary staging directory, and never touches
the network, firewall, routes, DNS or services. ZIP entries are validated
before extraction: traversal, absolute paths and duplicate names are rejected.

On success a compact JSON result is emitted. On any mismatch the script throws
a single short reason and exits non-zero, without printing file contents.

.PARAMETER PackagePath
Local .zip file (installable) or extracted directory (diagnostic only,
requires -AllowUnverifiedDirectory).

.PARAMETER TrustAnchorPath
Path to the pinned JSON trust anchor.

.PARAMETER InstallRoot
Optional install root. Only source-offer and notice files may be supplied
there; the LGPL LICENSE must come from the package. Nothing is written to this
directory.

.PARAMETER AllowUnverifiedDirectory
Diagnostic-only opt-in for an extracted directory. The archive SHA-256 cannot
be verified in this mode; the JSON result marks the package unverified and an
installer must reject it.

.EXAMPLE
powershell -NoProfile -File scripts/verify-windivert-package.ps1 -PackagePath WinDivert-2.2.2-A.zip -TrustAnchorPath installer/windivert-trust.json
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$PackagePath,

    [Parameter(Mandatory = $true, Position = 1)]
    [string]$TrustAnchorPath,

    [string]$InstallRoot,

    [switch]$AllowUnverifiedDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$MaxArchiveBytes = 268435456
$MaxExtractedBytes = 268435456
$MaxEntryBytes = 134217728

function Fail([string]$Message) {
    throw "WinDivert package trust: $Message"
}

function Get-Field($Object, [string]$Name) {
    if ($null -eq $Object) { return $null }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

function Get-RequiredString($Object, [string]$Name, [string]$Context) {
    $value = Get-Field $Object $Name
    if (-not ($value -is [string]) -or [string]::IsNullOrWhiteSpace($value)) {
        Fail "$Context.$Name must be a non-empty string"
    }
    return $value
}

function Get-PositiveSize($Value, [string]$Context) {
    if ($null -eq $Value -or $Value -is [bool] -or $Value -is [string]) {
        Fail "$Context must be an unsigned integer"
    }
    $integerTypes = @([int], [long], [uint16], [uint32], [uint64], [int16], [byte], [sbyte])
    if ($integerTypes -cnotcontains $Value.GetType()) {
        Fail "$Context must be an unsigned integer, found $($Value.GetType().Name)"
    }
    if ([decimal]$Value -le 0) {
        Fail "$Context must be greater than zero"
    }
    return [uint64]$Value
}

function Assert-Sha256([string]$Value, [string]$Context) {
    if ($Value -cnotmatch '^[0-9a-fA-F]{64}$') {
        Fail "$Context must be a 64-character SHA-256 digest"
    }
    return $Value.ToLowerInvariant()
}

function Assert-Thumbprint([string]$Value, [string]$Context) {
    if ($Value -cnotmatch '^[0-9a-fA-F]{40}$') {
        Fail "$Context must be a 40-character certificate thumbprint"
    }
    return $Value
}

function Assert-FlatName([string]$Name, [string]$Context) {
    if ([string]::IsNullOrWhiteSpace($Name) -or
        $Name -cne [System.IO.Path]::GetFileName($Name) -or
        $Name.Contains('/') -or $Name.Contains('\') -or $Name.Contains(':') -or
        $Name -ceq '.' -or $Name -ceq '..') {
        Fail "$Context must be a flat file name, found '$Name'"
    }
}

function Get-RelativeName([string]$RootFull, [string]$PathFull) {
    $prefix = $RootFull + [System.IO.Path]::DirectorySeparatorChar
    if (-not $PathFull.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        Fail "path '$PathFull' is outside the package root"
    }
    return $PathFull.Substring($prefix.Length).Replace('\', '/')
}

function Expand-PackageZip([string]$ZipPath, [string]$StagingFull) {
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem

    $archive = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        [uint64]$total = 0
        foreach ($entry in $archive.Entries) {
            $name = $entry.FullName.Replace('\', '/')
            if ([string]::IsNullOrWhiteSpace($name)) {
                Fail 'unsafe zip entry: empty name'
            }
            if ($name.EndsWith('/', [System.StringComparison]::Ordinal)) { continue }

            if ($name.StartsWith('/', [System.StringComparison]::Ordinal) -or
                $name.StartsWith('//', [System.StringComparison]::Ordinal) -or
                $name -cmatch '^[A-Za-z]:') {
                Fail "unsafe zip entry '$name': absolute path"
            }
            $segments = $name.Split('/')
            foreach ($segment in $segments) {
                if ($segment -ceq '..') {
                    Fail "unsafe zip entry '$name': path traversal"
                }
                if ([string]::IsNullOrEmpty($segment) -or $segment -ceq '.') {
                    Fail "unsafe zip entry '$name': invalid path segment"
                }
                if ($segment.IndexOfAny([System.IO.Path]::GetInvalidFileNameChars()) -ge 0) {
                    Fail "unsafe zip entry '$name': invalid character"
                }
            }
            if (-not $seen.Add($name)) {
                Fail "duplicate zip entry '$name'"
            }
            if ($entry.Length -gt $MaxEntryBytes) {
                Fail "zip entry '$name' is too large"
            }
            $total += [uint64]$entry.Length
            if ($total -gt $MaxExtractedBytes) {
                Fail 'extracted package is too large'
            }

            $target = Join-Path $StagingFull ($segments -join [System.IO.Path]::DirectorySeparatorChar)
            $targetFull = [System.IO.Path]::GetFullPath($target)
            if (-not $targetFull.StartsWith($StagingFull + [System.IO.Path]::DirectorySeparatorChar,
                    [System.StringComparison]::OrdinalIgnoreCase)) {
                Fail "unsafe zip entry '$name': escapes the staging root"
            }
            $parent = [System.IO.Path]::GetDirectoryName($targetFull)
            if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
                New-Item -ItemType Directory -Path $parent -Force | Out-Null
            }

            $source = $entry.Open()
            $destination = [System.IO.File]::Open($targetFull, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write)
            try {
                $buffer = New-Object byte[] 65536
                while (($read = $source.Read($buffer, 0, $buffer.Length)) -gt 0) {
                    $destination.Write($buffer, 0, $read)
                }
            }
            finally {
                $destination.Dispose()
                $source.Dispose()
            }
        }
    }
    finally {
        $archive.Dispose()
    }
}

function Get-PackageFiles([string]$RootFull) {
    $items = @(Get-ChildItem -LiteralPath $RootFull -Force -Recurse)
    foreach ($item in $items) {
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Fail "reparse points are not allowed in a package: $($item.Name)"
        }
    }
    $files = @()
    foreach ($item in $items) {
        if ($item.PSIsContainer) { continue }
        if ($item.Length -gt $MaxEntryBytes) {
            Fail "package file '$($item.Name)' is too large"
        }
        $files += [pscustomobject]@{
            Name     = $item.Name
            Relative = Get-RelativeName $RootFull $item.FullName
            FullName = $item.FullName
            Length   = $item.Length
        }
    }
    return $files
}

# The official archive carries both x86 and x64 copies of WinDivert.dll and
# WinDivert64.sys, so a file name is not unique. Keep every candidate and
# resolve pinned names by path: the x64 directory wins when present, and any
# remaining ambiguity is a hard failure.
function New-FileMap($Files, [string]$Context) {
    $map = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($file in $Files) {
        if (-not $map.ContainsKey($file.Name)) {
            $map[$file.Name] = New-Object 'System.Collections.Generic.List[object]'
        }
        $map[$file.Name].Add($file)
    }
    return $map
}

function Find-PinnedFile($Map, [string]$Name, [string]$Label, [bool]$PreferX64) {
    if ($null -eq $Map -or -not $Map.ContainsKey($Name)) {
        Fail "missing required $Label '$Name'"
    }
    $candidates = [object[]]$Map[$Name].ToArray()
    if ($candidates.Count -eq 1) { return $candidates[0] }
    if ($PreferX64) {
        $x64 = @($candidates | Where-Object { (@($_.Relative -split '/') -contains 'x64') })
        if ($x64.Count -gt 1) {
            Fail "ambiguous $Label '$Name': more than one x64 copy in package"
        }
        if ($x64.Count -eq 1) { return $x64[0] }
    }
    Fail "ambiguous $Label '$Name': $($candidates.Count) copies in package"
}

function Assert-FilePin($File, [string]$ExpectedHash, [uint64]$ExpectedSize, [string]$Label) {
    if ([uint64]$File.Length -ne $ExpectedSize) {
        Fail "$Label size mismatch (expected $ExpectedSize, got $($File.Length))"
    }
    $hash = (Get-FileHash -LiteralPath $File.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($hash -cne $ExpectedHash) {
        Fail "$Label SHA-256 mismatch (expected $ExpectedHash, got $hash)"
    }
    return $hash
}

function Assert-Authenticode($File, [string]$Label, $X64) {
    $signature = Get-AuthenticodeSignature -LiteralPath $File.FullName
    if ($signature.Status -ne 'Valid') {
        Fail "$Label Authenticode status is '$($signature.Status)', expected Valid"
    }
    if ($null -eq $signature.SignerCertificate) {
        Fail "$Label has no signer certificate"
    }
    $thumbprint = $signature.SignerCertificate.Thumbprint
    if (-not [string]::Equals($thumbprint, $X64.publisher_thumbprint, [System.StringComparison]::OrdinalIgnoreCase)) {
        Fail 'publisher thumbprint mismatch'
    }
    # publisher_subject is informational only: the pinned thumbprint is the
    # trust decision. Certificate subjects can contain Unicode and can be
    # rendered differently by console encodings, so they are never compared.
    return $thumbprint
}

function Get-Document($Name, $PackageMap, $InstallMap) {
    foreach ($map in @($PackageMap, $InstallMap)) {
        if ($null -eq $map -or -not $map.ContainsKey($Name)) { continue }
        $candidates = [object[]]$map[$Name].ToArray()
        if ($candidates.Count -gt 1) {
            Fail "ambiguous document '$Name': $($candidates.Count) copies"
        }
        return $candidates[0]
    }
    return $null
}

if ([string]::IsNullOrWhiteSpace($PackagePath)) { Fail '-PackagePath is required' }
if ([string]::IsNullOrWhiteSpace($TrustAnchorPath)) { Fail '-TrustAnchorPath is required' }

$packageFull = [System.IO.Path]::GetFullPath($PackagePath)
$anchorFull = [System.IO.Path]::GetFullPath($TrustAnchorPath)
$installFull = $null
if (-not [string]::IsNullOrWhiteSpace($InstallRoot)) {
    $installFull = [System.IO.Path]::GetFullPath($InstallRoot)
    if (-not (Test-Path -LiteralPath $installFull -PathType Container)) {
        Fail "install root not found or not a directory: $installFull"
    }
    $installItem = Get-Item -LiteralPath $installFull -Force
    if (($installItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Fail 'install root must not be a reparse point'
    }
}
if (-not (Test-Path -LiteralPath $anchorFull -PathType Leaf)) {
    Fail "trust anchor not found: $anchorFull"
}

$anchorBytes = [System.IO.File]::ReadAllBytes($anchorFull)
if ($anchorBytes.Length -ge 3 -and $anchorBytes[0] -eq 0xEF -and
    $anchorBytes[1] -eq 0xBB -and $anchorBytes[2] -eq 0xBF) {
    Fail 'trust anchor must be UTF-8 without BOM'
}
$anchorText = $null
try {
    # Windows PowerShell 5.1 decodes Get-Content -Raw with the ANSI code page,
    # which corrupts the Unicode publisher subject. Read strict UTF-8 instead.
    $anchorText = (New-Object System.Text.UTF8Encoding($false, $true)).GetString($anchorBytes)
}
catch {
    Fail "trust anchor is not valid UTF-8: $($_.Exception.Message)"
}
if ([string]::IsNullOrWhiteSpace($anchorText)) {
    Fail "trust anchor is empty: $anchorFull"
}
try {
    $anchor = $anchorText | ConvertFrom-Json
}
catch {
    Fail "trust anchor is not valid JSON: $($_.Exception.Message)"
}

if (-not (Test-Path -LiteralPath $packageFull)) {
    Fail "package not found: $packageFull"
}
$packageIsZip = Test-Path -LiteralPath $packageFull -PathType Leaf
if ($packageIsZip -and $packageFull -notmatch '\.zip$') {
    Fail 'a package file must be a .zip archive'
}
if (-not $packageIsZip -and -not (Test-Path -LiteralPath $packageFull -PathType Container)) {
    Fail 'package must be a .zip file or an extracted directory'
}
$packageRootItem = Get-Item -LiteralPath $packageFull -Force
if (($packageRootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    Fail 'package root must not be a reparse point'
}
if (1 -ne (Get-Field $anchor 'schema_version')) {
    Fail 'trust anchor schema_version must be 1'
}
if ((Get-RequiredString $anchor 'product' 'trust anchor') -cne 'WinDivert') {
    Fail "trust anchor product must be 'WinDivert'"
}
$anchorVersion = Get-RequiredString $anchor 'version' 'trust anchor'
if ($anchorVersion -cnotmatch '^\d+\.\d+\.\d+$') {
    Fail 'trust anchor version must be major.minor.patch'
}
$packageUrl = Get-RequiredString $anchor 'package_url' 'trust anchor'
if ($packageUrl -notmatch '^https://') {
    Fail 'trust anchor package_url must use https'
}
$expectedPackageSize = Get-PositiveSize (Get-Field $anchor 'package_size') 'trust anchor.package_size'
$expectedPackageHash = Assert-Sha256 (Get-RequiredString $anchor 'package_sha256' 'trust anchor') 'trust anchor.package_sha256'

$x64 = Get-Field $anchor 'x64'
if ($null -eq $x64 -or $x64 -is [string] -or $x64 -is [System.Array]) {
    Fail 'trust anchor.x64 must be an object'
}
$dllName = Get-RequiredString $x64 'dll_name' 'trust anchor.x64'
$sysName = Get-RequiredString $x64 'sys_name' 'trust anchor.x64'
Assert-FlatName $dllName 'trust anchor.x64.dll_name' | Out-Null
Assert-FlatName $sysName 'trust anchor.x64.sys_name' | Out-Null
if ([string]::Equals($dllName, $sysName, [System.StringComparison]::OrdinalIgnoreCase)) {
    Fail 'DLL and SYS names must differ'
}
$dllSize = Get-PositiveSize (Get-Field $x64 'dll_size') 'trust anchor.x64.dll_size'
$sysSize = Get-PositiveSize (Get-Field $x64 'sys_size') 'trust anchor.x64.sys_size'
$dllHash = Assert-Sha256 (Get-RequiredString $x64 'dll_sha256' 'trust anchor.x64') 'trust anchor.x64.dll_sha256'
$sysHash = Assert-Sha256 (Get-RequiredString $x64 'sys_sha256' 'trust anchor.x64') 'trust anchor.x64.sys_sha256'
$dllAuthenticode = Get-RequiredString $x64 'dll_authenticode' 'trust anchor.x64'
if ($dllAuthenticode -cne 'NotSigned' -and $dllAuthenticode -cne 'Valid') {
    Fail 'trust anchor.x64.dll_authenticode must be NotSigned or Valid'
}
if ((Get-RequiredString $x64 'sys_authenticode' 'trust anchor.x64') -cne 'Valid') {
    Fail 'trust anchor.x64.sys_authenticode must be Valid'
}
$sysFileVersion = Get-RequiredString $x64 'sys_file_version' 'trust anchor.x64'
if ($sysFileVersion -cnotmatch '^\d+\.\d+$') {
    Fail 'trust anchor.x64.sys_file_version must be major.minor'
}
$versionPrefix = $anchorVersion.Substring(0, $anchorVersion.LastIndexOf('.'))
if ($versionPrefix -cne $sysFileVersion) {
    Fail "trust anchor version $anchorVersion does not match sys_file_version $sysFileVersion"
}
$publisherThumbprint = Assert-Thumbprint (Get-RequiredString $x64 'publisher_thumbprint' 'trust anchor.x64') 'trust anchor.x64.publisher_thumbprint'
$publisherSubject = Get-Field $x64 'publisher_subject'
if ($null -ne $publisherSubject -and -not ($publisherSubject -is [string])) {
    Fail 'trust anchor.x64.publisher_subject must be a string when present'
}

$allowedExtra = @()
$allowedExtraRaw = Get-Field $x64 'allowed_extra_binary_names'
if ($null -ne $allowedExtraRaw) {
    # A one-element JSON array can surface as a scalar string in PowerShell 5.1
    # (also through function return values). Accept both shapes and normalize.
    if ($allowedExtraRaw -is [string] -or $allowedExtraRaw -is [System.Array]) {
        $allowedExtra = @($allowedExtraRaw)
    }
    else {
        Fail 'trust anchor.x64.allowed_extra_binary_names must be a string or an array'
    }
}
$seenExtra = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($name in $allowedExtra) {
    if (-not ($name -is [string]) -or [string]::IsNullOrWhiteSpace($name)) {
        Fail 'trust anchor.x64.allowed_extra_binary_names entries must be non-empty strings'
    }
    Assert-FlatName $name 'trust anchor.x64.allowed_extra_binary_names entry' | Out-Null
    if (-not $seenExtra.Add($name)) {
        Fail "duplicate entry '$name' in trust anchor.x64.allowed_extra_binary_names"
    }
}

$licenseName = Get-RequiredString $anchor 'license_file' 'trust anchor'
$licenseSize = Get-PositiveSize (Get-Field $anchor 'license_size') 'trust anchor.license_size'
$licenseHash = Assert-Sha256 (Get-RequiredString $anchor 'license_sha256' 'trust anchor') 'trust anchor.license_sha256'
$offerName = Get-RequiredString $anchor 'source_offer_file' 'trust anchor'
$noticeName = Get-RequiredString $anchor 'notice_file' 'trust anchor'
Assert-FlatName $licenseName 'trust anchor.license_file' | Out-Null
Assert-FlatName $offerName 'trust anchor.source_offer_file' | Out-Null
Assert-FlatName $noticeName 'trust anchor.notice_file' | Out-Null

$stagingFull = $null
try {
    $warnings = @()
    if ($packageIsZip) {
        $packageItem = Get-Item -LiteralPath $packageFull -Force
        if ([uint64]$packageItem.Length -gt $MaxArchiveBytes) {
            Fail 'package archive is too large'
        }
        if ([uint64]$packageItem.Length -ne $expectedPackageSize) {
            Fail "package size mismatch (expected $expectedPackageSize, got $($packageItem.Length))"
        }
        $archiveHash = (Get-FileHash -LiteralPath $packageFull -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($archiveHash -cne $expectedPackageHash) {
            Fail "package SHA-256 mismatch (expected $expectedPackageHash, got $archiveHash)"
        }
        $stagingFull = [System.IO.Path]::GetFullPath((Join-Path ([System.IO.Path]::GetTempPath()) ('adpi-windivert-verify-' + [guid]::NewGuid().ToString('N'))))
        New-Item -ItemType Directory -Path $stagingFull | Out-Null
        Expand-PackageZip $packageFull $stagingFull
        $packageRoot = $stagingFull
        $resultPackageHash = $archiveHash
        $resultPackageSize = [uint64]$packageItem.Length
        $packageHashVerified = $true
        $packageType = 'zip'
    }
    else {
        if (-not $AllowUnverifiedDirectory) {
            Fail 'directory input requires -AllowUnverifiedDirectory; the archive SHA-256 cannot be verified'
        }
        $packageRoot = [System.IO.Path]::GetFullPath($packageFull)
        $resultPackageHash = $null
        $resultPackageSize = $null
        $packageHashVerified = $false
        $packageType = 'unverified-directory'
        $warnings += 'unverified directory: package SHA-256 and size were NOT verified; this result must not be used for installation'
    }

    $files = @(Get-PackageFiles $packageRoot)
    $packageMap = New-FileMap $files 'package'
    $installMap = $null
    if ($null -ne $installFull) {
        $installItems = @(Get-ChildItem -LiteralPath $installFull -File -Force)
        foreach ($item in $installItems) {
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                Fail "reparse points are not allowed in the install root: $($item.Name)"
            }
        }
        $installMap = New-FileMap $installItems 'install root'
    }

    $allowedBinaries = @($dllName, $sysName) + $allowedExtra
    foreach ($file in $files) {
        if ($file.Name -notmatch '\.(dll|sys)$') { continue }
        $allowed = $false
        foreach ($name in $allowedBinaries) {
            if ([string]::Equals($name, $file.Name, [System.StringComparison]::OrdinalIgnoreCase)) {
                $allowed = $true
                break
            }
        }
        if (-not $allowed) {
            Fail "unexpected binary '$($file.Name)' in package"
        }
    }

    $dllFile = Find-PinnedFile $packageMap $dllName 'DLL' $true
    $sysFile = Find-PinnedFile $packageMap $sysName 'SYS' $true

    $verifiedDllHash = Assert-FilePin $dllFile $dllHash $dllSize $dllName
    $verifiedSysHash = Assert-FilePin $sysFile $sysHash $sysSize $sysName

    $dllAuthenticodeResult = $dllAuthenticode
    if ($dllAuthenticode -ceq 'Valid') {
        Assert-Authenticode $dllFile $dllName $x64 | Out-Null
    }
    $publisherThumbprintResult = Assert-Authenticode $sysFile $sysName $x64
    $sysAuthenticodeResult = 'Valid'

    $versionInfo = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($sysFile.FullName)
    if ([string]::IsNullOrWhiteSpace($versionInfo.FileVersion) -or
        $versionInfo.FileVersion -cnotmatch '^(\d+)\.(\d+)') {
        Fail "WinDivert version cannot be read from $sysName"
    }
    $actualVersion = "$($Matches[1]).$($Matches[2])"
    if ($actualVersion -cne $sysFileVersion) {
        Fail "WinDivert version mismatch (expected $sysFileVersion, got $actualVersion)"
    }

    # Only the source offer and notice may come from the install root. The
    # LGPL licence is part of the package and must not be substituted.
    $licenseDoc = Get-Document $licenseName $packageMap $null
    if ($null -eq $licenseDoc) { Fail "missing LGPL license file '$licenseName'" }
    Assert-FilePin $licenseDoc $licenseHash $licenseSize $licenseName | Out-Null
    $licenseText = [System.IO.File]::ReadAllText($licenseDoc.FullName)
    if ($licenseText -notmatch 'lesser general public license|lgpl') {
        Fail "license file '$licenseName' does not contain an LGPL notice"
    }
    $offerDoc = Get-Document $offerName $packageMap $installMap
    if ($null -eq $offerDoc) { Fail "missing source offer file '$offerName'" }
    if ($offerDoc.Length -le 0) { Fail "source offer file '$offerName' is empty" }
    $noticeDoc = Get-Document $noticeName $packageMap $installMap
    if ($null -eq $noticeDoc) { Fail "missing notice file '$noticeName'" }
    if ($noticeDoc.Length -le 0) { Fail "notice file '$noticeName' is empty" }

    $result = [ordered]@{
        ok                      = $true
        package                 = $packageFull
        package_type            = $packageType
        package_sha256          = $resultPackageHash
        package_size            = $resultPackageSize
        package_sha256_verified = $packageHashVerified
        trust_anchor            = $anchorFull
        source_url              = $packageUrl
        version                 = $anchorVersion
        sys_file_version        = $actualVersion
        install_root            = $installFull
        files                   = @(
            [ordered]@{
                name          = $dllName
                relative_path = $dllFile.Relative
                sha256        = $verifiedDllHash
                size          = $dllSize
                authenticode  = $dllAuthenticodeResult
            },
            [ordered]@{
                name                 = $sysName
                relative_path         = $sysFile.Relative
                sha256                = $verifiedSysHash
                size                  = $sysSize
                authenticode          = $sysAuthenticodeResult
                publisher_thumbprint  = $publisherThumbprintResult
            }
        )
        documents               = [ordered]@{
            license      = $licenseName
            source_offer = $offerName
            notice       = $noticeName
        }
        warnings                = @($warnings)
    }
    Write-Output (ConvertTo-Json -InputObject $result -Depth 6)
}
finally {
    if ($null -ne $stagingFull -and (Test-Path -LiteralPath $stagingFull)) {
        Remove-Item -LiteralPath $stagingFull -Recurse -Force -ErrorAction SilentlyContinue
    }
}
