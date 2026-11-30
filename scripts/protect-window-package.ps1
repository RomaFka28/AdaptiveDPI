#Requires -Version 5.1
<#
.SYNOPSIS
  Applies the Task 9 window-package protection and verifies it.

.DESCRIPTION
  Locks a window package directory (recursively, including the Task 8
  verifier script) to owner Administrators (SID S-1-5-32-544) and the
  declared DACL O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU):
  full control for SYSTEM/Administrators, read-execute for Users, no
  parent inheritance (P).

  Covers both package kinds from docs/testing/maintenance-window.md 2.1:
  a manually assembled directory and a scripts/release.ps1-built dist
  (release.ps1 ships the verifier but inherits the parent ACLs, so the
  same step is required before preflight).

  Must run from an elevated shell: taking ownership for Administrators
  (icacls /setowner *S-1-5-32-544, the Administrators SID) needs it.
  Dangerous targets (drive root, product roots, the repository checkout)
  and directories without the flat window-package layout are refused
  before any change. Ancestors must already be admin-protected; the exact
  icacls repair command is printed for any that are not.

  Reparse points (junctions, symlinks, volume mount points) are refused
  everywhere the script would otherwise follow them: on PackageDir, on
  every ancestor component of the walk, and on every item of the package
  tree, all before the first ACL mutation. The dangerous-target guards
  compare the resolved final path as well as the lexical one, so a link
  spelling cannot smuggle the package into a product root or the checkout.
  ACLs are applied per object, never with a recursive icacls switch: a
  junction created after the walk could not redirect the apply.

  Verification never compares raw SDDL strings or localized owner names:
  the owner is read as a SecurityIdentifier and compared with S-1-5-32-544,
  and the DACL is compared as an ordered ACE list (type, inheritance and
  propagation flags, rights mask, trustee SID) against an expectation built
  by the same .NET API from the declared SDDL (with the same descriptor
  type as the object under test). Control flags (AI/AR/P) live outside the
  ACE list, so the comparison is immune to the AI flag a parent apply
  stamps on children. The DACL is applied deepest-first so the parent,
  whose ACEs carry OI/CI, is applied last.

  The ancestor owner check is a coarse pre-screen, not a preflight
  readiness signal: preflight (Task 15 validator) additionally requires
  that every effective write ACE belongs to a trusted subject, and it
  rejects reparse components on the verifier path. A script OK does not
  imply preflight readiness.

  Fails closed: any apply or verification error exits non-zero before
  preflight. The readback prints, per object, the owner SID, the observed
  canonical Access SDDL and the expected canonical Access SDDL for that
  object's descriptor type. The verifier SHA-256 and the per-object icacls
  output are printed for the window journal.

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

# File-specific read-execute (FRFX) instead of generic (GRGX): the two name
# the same effective rights, but the OS rewrites a generic OICI ACE on
# persist into an effective plus inherit-only pair with mapped masks, which
# no in-memory expectation can match. The FRFX form round-trips exactly,
# so the applied DACL stays verifiable ACE by ACE.
$PackageSddl = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)'
$AdministratorsSid = 'S-1-5-32-544'
$IcaclsAdministratorsSid = '*S-1-5-32-544'
# Ancestor owners preflight accepts (allowed_ancestor_owners in the Task 15
# validator): Administrators, SYSTEM, TrustedInstaller and CREATOR OWNER.
# CREATOR OWNER is only an inherited-ACE subject in practice, but preflight
# lists it, so this pre-screen must not reject an ancestor preflight accepts.
# The package itself is always owned by Administrators.
$ProtectedOwnerSids = @(
    $AdministratorsSid,
    'S-1-5-18',
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',
    'S-1-3-0'
)
$RequiredPackageFiles = @(
    'adpi-cli.exe', 'adpi-service.exe',
    'service.toml', 'domains.toml', 'strategies.toml'
)

function Fail([string]$message, [int]$code = 1) {
    # Write-Error becomes a terminating error under ErrorActionPreference
    # 'Stop', so a plain exit statement would never run. Print to stderr
    # directly and return the exit code the caller requested.
    [Console]::Error.WriteLine($message)
    exit $code
}

function Get-ComparablePath([string]$Path) {
    return [System.IO.Path]::GetFullPath($Path).TrimEnd([char]92, [char]47)
}

function Test-UnderPath([string]$Path, [string]$Parent) {
    $candidate = Get-ComparablePath $Path
    $ancestor = Get-ComparablePath $Parent
    return $candidate.StartsWith($ancestor + [char]92, [StringComparison]::OrdinalIgnoreCase)
}

function Test-ReparsePoint([string]$Path) {
    # The object itself, never its target: Get-Item reads the link, so the
    # reparse attribute is visible whatever the target is.
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($null -eq $item) { return $false }
    return [bool]($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)
}

function Get-ResolvedPath([string]$Path) {
    # Follow every component's reparse target (junction, symlink, volume
    # mount point) so the dangerous-target guards compare the real location,
    # not the lexical spelling. Bounded per component: a link cycle stops at
    # the hop cap and the residual lexical path is returned.
    $full = [System.IO.Path]::GetFullPath($Path)
    $root = [System.IO.Path]::GetPathRoot($full)
    if ([string]::IsNullOrEmpty($root)) { return (Get-ComparablePath $full) }
    $segments = $full.Substring($root.Length).Split(
        [char[]]@([char]92, [char]47), [System.StringSplitOptions]::RemoveEmptyEntries)
    $separator = [System.IO.Path]::DirectorySeparatorChar
    $current = $root.TrimEnd([char]92, [char]47)
    if ([string]::IsNullOrEmpty($current)) { $current = $root }
    foreach ($segment in $segments) {
        if ($current.EndsWith([string]$separator)) { $candidate = $current + $segment }
        else { $candidate = $current + $separator + $segment }
        for ($hop = 0; ($hop -lt 32) -and (Test-ReparsePoint $candidate); $hop++) {
            $target = @((Get-Item -LiteralPath $candidate -Force).Target) |
                Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
                Select-Object -First 1
            if ([string]::IsNullOrWhiteSpace($target)) { break }
            if ($target.StartsWith('\??\')) { $target = $target.Substring(4) }
            if (-not [System.IO.Path]::IsPathRooted($target)) {
                $target = [System.IO.Path]::Combine(
                    [System.IO.Path]::GetDirectoryName($candidate), $target)
            }
            $candidate = [System.IO.Path]::GetFullPath($target)
        }
        $current = $candidate.TrimEnd([char]92, [char]47)
        if ([string]::IsNullOrEmpty($current)) { $current = $candidate }
    }
    return (Get-ComparablePath $current)
}

function Get-PackageItems([string]$Root) {
    # Explicit walk that never descends into a reparse point: recursive
    # provider and icacls traversals both follow junctions. Every reparse
    # point found is returned separately so the caller can refuse it before
    # the first ACL mutation.
    $items = @()
    $reparse = @()
    $pending = New-Object System.Collections.Stack
    $pending.Push($Root)
    while ($pending.Count -gt 0) {
        $path = $pending.Pop()
        $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        if ($null -eq $item) { continue }
        if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            $reparse += $item
            continue
        }
        $items += $item
        if ($item -is [System.IO.DirectoryInfo]) {
            foreach ($child in @(Get-ChildItem -LiteralPath $path -Force -ErrorAction SilentlyContinue)) {
                $pending.Push($child.FullName)
            }
        }
    }
    return @{ Items = $items; Reparse = $reparse }
}

function Get-OwnerSid([object]$Acl) {
    # SID comparison is culture independent; the display name is localized.
    return $Acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
}

function Get-ExpectedDescriptor([string]$Sddl, [type]$DescriptorType) {
    # Same .NET API that Set-Acl uses, same concrete descriptor type.
    $expected = [System.Activator]::CreateInstance($DescriptorType)
    $expected.SetSecurityDescriptorSddlForm($Sddl)
    return $expected
}

function Get-AceFingerprint([object]$Acl) {
    # Ordered ACE identity: type, inheritance and propagation flags, rights
    # mask and trustee SID. Descriptor control flags (AI/AR/P) live outside
    # the ACE list, so this comparison is immune to the AI flag that
    # applying a parent DACL with OI/CI stamps on not-yet-protected children
    # (which is why a raw Access-string comparison can never be trusted).
    $list = @()
    foreach ($ace in $acl.Access) {
        $sid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
        $list += ($ace.AccessControlType.ToString() + '|' +
            $ace.InheritanceFlags.ToString() + '|' +
            $ace.PropagationFlags.ToString() + '|' +
            ([int]$ace.FileSystemRights).ToString() + '|' + $sid)
    }
    return $list
}

function Test-AceListsEqual([object[]]$Actual, [object[]]$Expected) {
    if ($Actual.Count -ne $Expected.Count) { return $false }
    for ($i = 0; $i -lt $Actual.Count; $i++) {
        if (-not [string]::Equals($Actual[$i], $Expected[$i], [StringComparison]::OrdinalIgnoreCase)) { return $false }
    }
    return $true
}

function Get-ExpectedAccess([string]$Sddl, [type]$DescriptorType) {
    # Display only (journal): the canonical Access section of the expected
    # descriptor, built with the same .NET API and the same concrete
    # descriptor type as the object being checked, so directory ACEs keep
    # OICI while FileSecurity drops it. It is never compared: the Access
    # string carries the AI/AR control flags, and verification is the
    # ordered ACE-list comparison in Get-AceFingerprint/Test-AceListsEqual.
    $expected = [System.Activator]::CreateInstance($DescriptorType)
    $expected.SetSecurityDescriptorSddlForm($Sddl)
    return $expected.GetSecurityDescriptorSddlForm(
        [System.Security.AccessControl.AccessControlSections]::Access)
}

$principal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Fail 'protect-window-package: an elevated shell is required (owner Administrators cannot be applied without it).' 2
}

$dir = Get-Item -LiteralPath $PackageDir -Force -ErrorAction SilentlyContinue
if (($null -eq $dir) -or -not ($dir -is [System.IO.DirectoryInfo])) {
    Fail "protect-window-package: package directory not found: $PackageDir" 2
}
if ($dir.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
    Fail ("protect-window-package: refusing PackageDir '" + $dir.FullName +
        "' because it is a reparse point (junction, symlink or mount point); " +
        'an elevated recursive ACL change must not follow a link outside the package.') 2
}
$full = Get-ComparablePath $dir.FullName
# Resolved spelling for the dangerous-target guards: a lexical path can hide
# a product root or the checkout behind a link component.
$resolvedFull = Get-ResolvedPath $full
$guardTargets = @($full)
if (-not [string]::Equals($full, $resolvedFull, [StringComparison]::OrdinalIgnoreCase)) {
    $guardTargets += $resolvedFull
}
$guardLabel = $full
if ($guardTargets.Count -gt 1) { $guardLabel = $full + ' (resolved: ' + $resolvedFull + ')' }
$root = Get-ComparablePath ([System.IO.Path]::GetPathRoot($full))

foreach ($candidate in $guardTargets) {
    if ([string]::Equals($candidate, $root, [StringComparison]::OrdinalIgnoreCase)) {
        Fail "protect-window-package: refusing a drive root as PackageDir: $guardLabel" 2
    }
}

$programFilesX86 = [System.Environment]::GetEnvironmentVariable('ProgramFiles(x86)')
$productBases = @($env:ProgramFiles, $programFilesX86, $env:ProgramData) |
    Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
foreach ($base in $productBases) {
    $productRoot = Get-ComparablePath ([System.IO.Path]::Combine($base, 'AdaptiveDPI'))
    foreach ($candidate in $guardTargets) {
        if ([string]::Equals($candidate, $productRoot, [StringComparison]::OrdinalIgnoreCase) -or
            (Test-UnderPath $candidate $productRoot)) {
            Fail ("protect-window-package: refusing a product root as PackageDir: " +
                $guardLabel + " (root: " + $productRoot + ")") 2
        }
    }
}

$repoRoot = Get-ComparablePath (Split-Path -Parent $PSScriptRoot)
foreach ($candidate in $guardTargets) {
    if ([string]::Equals($candidate, $repoRoot, [StringComparison]::OrdinalIgnoreCase) -or
        (Test-UnderPath $candidate $repoRoot)) {
        Fail ("protect-window-package: refusing the repository checkout as PackageDir: " +
            $guardLabel + " (repo: " + $repoRoot + ")") 2
    }
}

foreach ($name in $RequiredPackageFiles) {
    $required = Join-Path -Path $full -ChildPath $name
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        Fail "protect-window-package: incomplete package layout, missing: $required" 2
    }
}
$verifier = Join-Path -Path $full -ChildPath $VerifierFileName
if (-not (Test-Path -LiteralPath $verifier -PathType Leaf)) {
    Fail "protect-window-package: verifier script missing in the package directory: $verifier" 2
}

# Coarse ancestor pre-screen only (see the script synopsis: a script OK is
# NOT a preflight readiness signal). Do not widen their DACL here: refuse
# and hand the operator the exact repair command instead. A reparse point in
# the chain would let the ACL change land outside the package, so it is
# refused outright. The walk stops before the volume root, which is the
# trust boundary preflight excludes.
$ancestor = [System.IO.Path]::GetDirectoryName($full)
while (-not [string]::IsNullOrEmpty($ancestor)) {
    if ([string]::Equals((Get-ComparablePath $ancestor), $root, [StringComparison]::OrdinalIgnoreCase)) { break }
    try {
        $ancestorItem = Get-Item -LiteralPath $ancestor -Force
        $ancestorAcl = Get-Acl -LiteralPath $ancestor
    }
    catch {
        $repair = '  icacls "' + $ancestor + '" /setowner ' + $IcaclsAdministratorsSid
        Fail ('protect-window-package: ancestor ' + $ancestor + ' is unreadable: ' + $_.Exception.Message +
            [Environment]::NewLine +
            'Run this from an elevated shell, then re-run the script:' + [Environment]::NewLine + $repair) 2
    }
    if ($ancestorItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        Fail ("protect-window-package: refusing ancestor '" + $ancestor +
            "' because it is a reparse point (junction, symlink or mount point); " +
            'an elevated ACL change must not follow a link outside the package.') 2
    }
    $ancestorSid = Get-OwnerSid $ancestorAcl
    if ($ProtectedOwnerSids -notcontains $ancestorSid) {
        $detail = 'protect-window-package: ancestor ' + $ancestor + ' has owner SID ' + $ancestorSid +
            ', which is not one of ' + ($ProtectedOwnerSids -join ', ')
        $repair = '  icacls "' + $ancestor + '" /setowner ' + $IcaclsAdministratorsSid
        Fail ($detail + [Environment]::NewLine +
            'Run this from an elevated shell, then re-run the script:' + [Environment]::NewLine + $repair) 2
    }
    $parent = [System.IO.Path]::GetDirectoryName($ancestor)
    if ([string]::Equals($parent, $ancestor, [StringComparison]::OrdinalIgnoreCase)) { break }
    $ancestor = $parent
}

# Validate that the declared SDDL really names the Administrators SID before
# changing anything (the owner is never compared by display name).
$template = New-Object System.Security.AccessControl.DirectorySecurity
$template.SetSecurityDescriptorSddlForm($PackageSddl)
$expectedOwnerSid = Get-OwnerSid $template
if (-not [string]::Equals($expectedOwnerSid, $AdministratorsSid, [StringComparison]::OrdinalIgnoreCase)) {
    Fail "protect-window-package: declared SDDL owner SID '$expectedOwnerSid' is not '$AdministratorsSid'." 2
}
$expectedAccessDir = Get-ExpectedAccess $PackageSddl ([System.Security.AccessControl.DirectorySecurity])
$expectedAccessFile = Get-ExpectedAccess $PackageSddl ([System.Security.AccessControl.FileSecurity])

# Enumerate without following links, then refuse every reparse point in the
# package before the first mutation. The residual race is a privileged swap
# in the window between this walk and the per-object apply below; the apply
# itself never recurses, so such a swap cannot redirect it.
$walk = Get-PackageItems $full
if ($walk.Reparse.Count -gt 0) {
    $found = ($walk.Reparse | ForEach-Object { '  ' + $_.FullName }) -join [Environment]::NewLine
    Fail ('protect-window-package: refusing reparse points inside the package: ' +
        [Environment]::NewLine + $found) 2
}
$items = @($walk.Items)
$verifierHash = (Get-FileHash -LiteralPath $verifier -Algorithm SHA256).Hash.ToLowerInvariant()

# Deepest-first: the parent DACL carries OI/CI, so applying it first would
# stamp inherited ACEs (and the AI control flag) on not-yet-protected
# children. The parent is applied last, when every child is already
# protected (P) and immune to that inheritance.
$applyOrder = $items | Sort-Object { $_.FullName.Length } -Descending

# 1. Owner Administrators on every object, one explicit icacls call per
# object and SID form. No recursive switch: it would follow a junction and
# its exit code covers a whole tree. No /C: a partial owner change must
# fail the script, so every call's exit code is checked.
foreach ($item in $items) {
    try {
        & icacls $item.FullName /setowner $IcaclsAdministratorsSid /Q 2>&1 | Out-Null
    }
    catch {
        Fail ("protect-window-package: icacls /setowner $IcaclsAdministratorsSid failed for '" +
            $item.FullName + "': " + $_.Exception.Message) 1
    }
    if ($LASTEXITCODE -ne 0) {
        Fail ("protect-window-package: icacls /setowner $IcaclsAdministratorsSid failed for '" +
            $item.FullName + "' with exit code $LASTEXITCODE.") 1
    }
}

# 2. Verify the owner of every object by SID before touching any DACL.
foreach ($item in $items) {
    $acl = Get-Acl -LiteralPath $item.FullName
    $ownerSid = Get-OwnerSid $acl
    if (-not [string]::Equals($ownerSid, $AdministratorsSid, [StringComparison]::OrdinalIgnoreCase)) {
        Fail ("protect-window-package: owner of '" + $item.FullName + "' is SID '" + $ownerSid +
            "', expected '$AdministratorsSid'.") 1
    }
}

# 3. Locked DACL from the declared SDDL (owner part O:BA agrees with step 1),
# deepest-first so the parent is applied last.
foreach ($item in $applyOrder) {
    try {
        $acl = Get-Acl -LiteralPath $item.FullName
        $acl.SetSecurityDescriptorSddlForm($PackageSddl)
        Set-Acl -LiteralPath $item.FullName -AclObject $acl
    }
    catch {
        Fail ("protect-window-package: Set-Acl failed for '" + $item.FullName + "': " + $_.Exception.Message) 1
    }
}

# 4. Verify every object: owner SID and the ordered ACE list against an
# expectation built with the same .NET API and the same descriptor type.
# The canonical Access strings are printed for the journal only, never
# compared (they carry the AI/AR control flags). The expected string is
# per object, so directories and files show their own canonical form.
$bad = @()
$readback = @()
foreach ($item in $items) {
    $acl = Get-Acl -LiteralPath $item.FullName
    $ownerSid = Get-OwnerSid $acl
    $access = $acl.GetSecurityDescriptorSddlForm(
        [System.Security.AccessControl.AccessControlSections]::Access)
    $expectedItem = Get-ExpectedDescriptor $PackageSddl $acl.GetType()
    $expectedItemAccess = $expectedItem.GetSecurityDescriptorSddlForm(
        [System.Security.AccessControl.AccessControlSections]::Access)
    $kind = 'file'
    if ($item -is [System.IO.DirectoryInfo]) { $kind = 'directory' }
    $readback += ('protect-window-package: readback ' + $item.FullName + ' type=' + $kind +
        ' ownerSid=' + $ownerSid + ' access=' + $access +
        ' expectedAccess=' + $expectedItemAccess)
    $acesMatch = Test-AceListsEqual (Get-AceFingerprint $acl) (Get-AceFingerprint $expectedItem)
    if (-not [string]::Equals($ownerSid, $AdministratorsSid, [StringComparison]::OrdinalIgnoreCase) -or -not $acesMatch) {
        $bad += ($item.FullName + ' ownerSid=' + $ownerSid + ' access=' + $access +
            ' expectedAccess=' + $expectedItemAccess)
    }
}
if ($bad.Count -gt 0) {
    Fail ("protect-window-package: verification failed:" + [Environment]::NewLine + ($bad -join [Environment]::NewLine)) 1
}

# 5. Per-object icacls readback for the journal. No recursive switch here
# either: the journal must equal the objects that were actually checked.
foreach ($item in $items) {
    try {
        $icaclsOutput = & icacls $item.FullName 2>&1
    }
    catch {
        Fail ("protect-window-package: icacls readback failed for '" + $item.FullName + "': " +
            $_.Exception.Message) 1
    }
    $icaclsCode = $LASTEXITCODE
    Write-Output ($icaclsOutput -join [Environment]::NewLine)
    if ($icaclsCode -ne 0) {
        Fail ("protect-window-package: icacls readback failed for '" + $item.FullName +
            "' with exit code $icaclsCode.") 1
    }
}

Write-Output ('protect-window-package: verifier ' + $verifier + ' sha256=' + $verifierHash)
$readback | ForEach-Object { Write-Output $_ }
Write-Output ('protect-window-package: OK ' + $full + ' ownerSid=' + $AdministratorsSid +
    ' expectedAccessDir=' + $expectedAccessDir + ' expectedAccessFile=' + $expectedAccessFile)
exit 0
