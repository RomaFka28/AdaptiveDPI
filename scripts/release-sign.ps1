<#
.SYNOPSIS
    Signs a prepared AdaptiveDPI release manifest with the release key.

.DESCRIPTION
    Rebuilds the exact canonical attestation bytes the updater verifies
    (adaptivedpi-attestation-v1 header, version, channel, sorted subjects) and
    replaces attestation.signature with the detached ECDSA P-256 / SHA-256
    signature (64 bytes, R || S, lowercase hex).

    The script verifies its own output with the matching public key and refuses
    to write a manifest when the signature does not verify.

.PARAMETER DistDirectory
    Directory produced by scripts/release.ps1 that contains release.json.

.PARAMETER KeyPath
    PKCS#8 PEM file created by scripts/release-keygen.ps1.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/release-sign.ps1 -DistDirectory dist/1.0.0 -KeyPath D:\adpi-release-key\adpi-release-key.pem
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$DistDirectory,
    [Parameter(Mandatory = $true)]
    [string]$KeyPath
)

$ErrorActionPreference = 'Stop'

function Sign-ManifestFile {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [Parameter(Mandatory = $true)]
        [System.Security.Cryptography.ECDsaCng]$Ecdsa
    )

    $manifest = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    if (-not $manifest.attestation) {
        throw "$Path has no attestation block; regenerate it with scripts/release.ps1"
    }

    $subjects = @($manifest.attestation.subjects)
    [System.Array]::Sort(
        $subjects,
        [System.Comparison[object]]{
            param($a, $b)
            [System.StringComparer]::Ordinal.Compare([string]$a.name, [string]$b.name)
        }
    )
    $builder = New-Object System.Text.StringBuilder
    [void]$builder.Append("adaptivedpi-attestation-v1`n")
    [void]$builder.Append("version=$($manifest.version)`n")
    [void]$builder.Append("channel=$($manifest.channel)`n")
    foreach ($subject in $subjects) {
        [void]$builder.Append("subject=$($subject.name)`n")
        [void]$builder.Append("sha256=$($subject.sha256)`n")
    }
    $canonical = [System.Text.Encoding]::UTF8.GetBytes($builder.ToString())

    $signature = $Ecdsa.SignData($canonical)
    if ($signature.Length -ne 64) {
        throw "Unexpected signature length $($signature.Length); expected 64 (R || S)"
    }
    if (-not $Ecdsa.VerifyData($canonical, $signature)) {
        throw "The generated signature does not verify for $Path"
    }

    $signatureHex = ([BitConverter]::ToString($signature)) -replace '-', ''
    $signatureHex = $signatureHex.ToLowerInvariant()
    $manifest.attestation.signature = $signatureHex
    $json = ConvertTo-Json -InputObject $manifest -Depth 8
    [System.IO.File]::WriteAllText($Path, $json, (New-Object System.Text.UTF8Encoding($false)))

    return $signatureHex
}

$manifestPath = Join-Path $DistDirectory 'release.json'
if (-not (Test-Path -LiteralPath $manifestPath)) {
    throw "release.json not found in $DistDirectory"
}
if (-not (Test-Path -LiteralPath $KeyPath)) {
    throw "Release key not found: $KeyPath"
}

$setupManifestPath = Join-Path $DistDirectory 'setup-release.json'

$pem = [System.IO.File]::ReadAllText($KeyPath)
$body = ($pem -split "`r?`n" | Where-Object { $_ -and $_ -notmatch '^-----' }) -join ''
$key = [System.Security.Cryptography.CngKey]::Import(
    [Convert]::FromBase64String($body),
    [System.Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob)
try {
    $ecdsa = New-Object System.Security.Cryptography.ECDsaCng($key)
    $signatureHex = Sign-ManifestFile -Path $manifestPath -Ecdsa $ecdsa
    $setupSignatureHex = $null
    if (Test-Path -LiteralPath $setupManifestPath -PathType Leaf) {
        $setupSignatureHex = Sign-ManifestFile -Path $setupManifestPath -Ecdsa $ecdsa
    }
    $publicBlob = $key.Export([System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
} finally {
    $key.Delete()
}

$publicHex = '04' + (([BitConverter]::ToString($publicBlob[8..71])) -replace '-', '').ToLowerInvariant()
Write-Output "Signed $manifestPath"
Write-Output "Signature: $signatureHex"
if ($setupSignatureHex) {
    Write-Output "Signed $setupManifestPath"
    Write-Output "Setup signature: $setupSignatureHex"
}
Write-Output "Public key: $publicHex"