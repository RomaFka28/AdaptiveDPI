#Requires -Version 5.1
<#
.SYNOPSIS
  Applies the Task 9 window-package protection and verifies it.

.DESCRIPTION
  Locks a window package directory (recursively, including the Task 8
  verifier script) to owner BUILTIN\Administrators and the declared DACL
  O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU):
  full control for SYSTEM/Administrators, read-execute for Users, no
  parent inheritance (P).

  Covers both package kinds from docs/testing/maintenance-window.md 2.1:
  a manually assembled directory and a scripts/release.ps1-built dist
  (release.ps1 ships the verifier but inherits the parent ACLs, so the
  same step is required before preflight).

  Must run from an elevated shell: taking ownership for Administrators
  (icacls /setowner *S-1-5-32-544, the Administrators SID) needs it.
  Fails closed: any apply or verification error exits non-zero before
  preflight. The icacls output is printed so the operator can journal it
  (path, verifier SHA-256, applied SDDL).

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass \
    -File '<checkout>\scripts\protect-window-package.ps1' \
    -PackageDir 'C:\Program Files\AdaptiveDPI-window\<id>'
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$PackageDir,

    [Parameter(Mandatory = $false)]
    [string]$VerifierFileName = 'verify-windivert-package.ps1'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$PackageSddl = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)'
$ExpectedOwner = 'BUILTIN\Administrators'
$AdministratorsSid = '*S-1-5-32-544'

function Fail([string]$message, [int]$code = 1) {
    Write-Error $message
    exit $code
}

$principal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Fail 'protect-window-package: an elevated shell is required (owner Administrators cannot be applied without it).' 2
}

$dir = Get-Item -LiteralPath $PackageDir -ErrorAction SilentlyContinue
if (($null -eq $dir) -or -not ($dir -is [System.IO.DirectoryInfo])) {
    Fail "protect-window-package: package directory not found: $PackageDir" 2
}
$verifier = Join-Path -Path $dir.FullName -ChildPath $VerifierFileName
if (-not (Test-Path -LiteralPath $verifier -PathType Leaf)) {
    Fail "protect-window-package: verifier script missing in the package directory: $verifier" 2
}

$items = @($dir) + @(Get-ChildItem -LiteralPath $dir.FullName -Recurse -Force)

# 1. Owner Administrators on the whole tree (explicit icacls, SID form).
& icacls $dir.FullName /setowner $AdministratorsSid /T /C /Q | Out-Null
if ($LASTEXITCODE -ne 0) {
    Fail "protect-window-package: icacls /setowner $AdministratorsSid failed with exit code $LASTEXITCODE." 1
}

# 2. Locked DACL from the declared SDDL (owner part O:BA agrees with step 1).
foreach ($item in $items) {
    try {
        $acl = Get-Acl -LiteralPath $item.FullName
        $acl.SetSecurityDescriptorSddlForm($PackageSddl)
        Set-Acl -LiteralPath $item.FullName -AclObject $acl
    } catch {
        Fail ("protect-window-package: Set-Acl failed for '" + $item.FullName + "': " + $_.Exception.Message) 1
    }
}

# 3. Verify every object: owner plus the exact SDDL.
$bad = @()
foreach ($item in $items) {
    $acl = Get-Acl -LiteralPath $item.FullName
    $sddl = $acl.GetSecurityDescriptorSddlForm(
        [System.Security.AccessControl.AccessControlSections]::All)
    if (($acl.Owner -ne $ExpectedOwner) -or ($sddl -ne $PackageSddl)) {
        $bad += ($item.FullName + ' owner=' + $acl.Owner + ' sddl=' + $sddl)
    }
}
if ($bad.Count -gt 0) {
    Fail ("protect-window-package: verification failed:" + [Environment]::NewLine + ($bad -join [Environment]::NewLine)) 1
}

# 4. icacls exit-code verification; the output itself is the journal record.
$icaclsOutput = & icacls ($dir.FullName) /T 2>&1
$icaclsCode = $LASTEXITCODE
Write-Output ($icaclsOutput -join [Environment]::NewLine)
if ($icaclsCode -ne 0) {
    Fail "protect-window-package: icacls verification failed with exit code $icaclsCode." 1
}

Write-Output ("protect-window-package: OK " + $dir.FullName + " owner=" + $ExpectedOwner + " sddl=" + $PackageSddl)
exit 0
