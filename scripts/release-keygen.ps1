<#
.SYNOPSIS
    Creates the AdaptiveDPI release signing key (ECDSA P-256).

.DESCRIPTION
    Generates an ECDSA P-256 key, writes the private key as an unencrypted
    PKCS#8 PEM file and the public key as the uncompressed SEC1 point hex that
    the updater pins in PINNED_RELEASE_PUBLIC_KEY.

    The private key is the release root of trust: move it off this machine to
    encrypted offline media right after the ceremony and never commit it. The
    repository .gitignore already rejects *.pem.

    The script refuses to overwrite an existing key pair.

.PARAMETER OutDirectory
    Directory that receives adpi-release-key.pem and adpi-release-key.pub.txt.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/release-keygen.ps1 -OutDirectory D:\adpi-release-key
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$OutDirectory
)

$ErrorActionPreference = 'Stop'

$directory = [System.IO.Path]::GetFullPath($OutDirectory)
if (-not (Test-Path -LiteralPath $directory)) {
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
}

$privatePath = Join-Path $directory 'adpi-release-key.pem'
$publicPath = Join-Path $directory 'adpi-release-key.pub.txt'
foreach ($path in @($privatePath, $publicPath)) {
    if (Test-Path -LiteralPath $path) {
        throw "Refusing to overwrite an existing release key file: $path"
    }
}

$parameters = New-Object System.Security.Cryptography.CngKeyCreationParameters
$parameters.ExportPolicy = [System.Security.Cryptography.CngExportPolicies]::AllowExport
$parameters.Parameters.Add((New-Object System.Security.Cryptography.CngProperty(
    'Export Policy',
    [BitConverter]::GetBytes([int]3),
    [System.Security.Cryptography.CngPropertyOptions]::None)))

$keyName = 'adpi-release-' + [Guid]::NewGuid().ToString('N')
$key = [System.Security.Cryptography.CngKey]::Create(
    [System.Security.Cryptography.CngAlgorithm]::ECDsaP256,
    $keyName,
    $parameters)
try {
    $pkcs8 = $key.Export([System.Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob)
    $publicBlob = $key.Export([System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
} finally {
    $key.Delete()
}

$base64 = [Convert]::ToBase64String($pkcs8, [Base64FormattingOptions]::InsertLineBreaks)
$pem = "-----BEGIN PRIVATE KEY-----`r`n$base64`r`n-----END PRIVATE KEY-----`r`n"
[System.IO.File]::WriteAllText($privatePath, $pem, (New-Object System.Text.UTF8Encoding($false)))

# EccPublicBlob: 4-byte magic, 4-byte key length, then X || Y.
$publicHex = '04' + (([BitConverter]::ToString($publicBlob[8..71])) -replace '-', '').ToLowerInvariant()
[System.IO.File]::WriteAllText($publicPath, $publicHex + "`r`n", (New-Object System.Text.UTF8Encoding($false)))

Write-Output "Private key: $privatePath"
Write-Output "Public key:  $publicPath"
Write-Output "Pinned hexadecimal public key (130 chars):"
Write-Output $publicHex
Write-Output ''
Write-Output 'Next steps:'
Write-Output '1. Move the private key to encrypted offline media and delete the local copy.'
Write-Output '2. Give the public hex to the release owner; it is safe to share.'
Write-Output '3. Sign a prepared release with scripts/release-sign.ps1.'