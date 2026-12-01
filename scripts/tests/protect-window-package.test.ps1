#Requires -Version 5.1
<#
.SYNOPSIS
  Static and in-memory unit checks for scripts/protect-window-package.ps1.

.DESCRIPTION
  The full protection script is never executed: it changes ACLs and needs
  an elevated shell. Its pure refusal/resolver/identity helpers are
  extracted by source regex and executed for real, in-process for the pure
  functions and in a child PowerShell process wherever the helper calls
  Fail (which exits). The checks parse its source, inspect the source text,
  build security descriptors in memory, run one persisted DACL round-trip
  on a temp tree (DACL-only SDDL, no owner change, no elevation; the
  sandbox is removed afterwards), and execute the refusal blocks against
  real junctions and tampered files under %TEMP% (no ACL is ever changed;
  every sandbox is removed afterwards).

    * the protection script parses with zero errors;
    * no raw SDDL string comparison or localized owner-name comparison
      survives; the owner is read as a SID and the DACL is compared as an
      ordered ACE list (type, flags, mask, SID) built by the same .NET API,
      never as an Access string carrying AI/AR control flags; the DACL is
      applied deepest-first so the parent is applied last;
    * the icacls owner change has no /C switch and is applied per object
      (no recursive switch that a junction could redirect), and every
      object's owner is checked by SID before any DACL is applied;
    * dangerous targets (lexical and resolved), an incomplete layout and
      reparse points are refused before the first mutation: on PackageDir,
      on every ancestor of the walk and on every item of the package tree;
      the ancestor walk stops before the volume root and an unreadable
      ancestor fails with exit 2 naming the ancestor and the repair command,
      the ancestor check is documented as not a preflight readiness signal,
      and the journal prints verifier SHA-256 plus a per-object readback
      with the observed and the expected Access section;
    * the junction PackageDir refusal block executes for real against a
      real junction in a child process (exit 2 with the refusal message;
      a plain directory passes with exit 0), and a junction inside the
      tree is detected by the shipped reparse helpers while the tree walk
      is never followed into the junction target (skipped when junction
      creation is unavailable);
    * a two-junction chain resolves segment-wise through the shipped
      resolver under one global hop budget (a link cycle terminates), and
      the resolver treats '\\?\Volume{GUID}\' and '\\.\' prefixes,
      device UNC roots and the NT '\??\' spellings as roots without a
      real mount point or device;
    * the per-object identity re-check always runs (no junction needed): a
      modified file, a changed ancestor directory and a vanished object
      exit 2, while an unchanged object is the positive control that
      reaches the code after the check with exit 0, and the post-apply
      object-set comparison detects additions and removals;
    * a junction swapped in after the walk is refused before any ACL
      change: a leaf swap exits 2 naming the reparse point, an intermediate
      directory swapped for a junction exits 2 naming the ancestor, an
      ancestor above PackageDir swapped for a junction exits 2 naming the
      preliminary ancestor, and in all cases the probe's apply never runs
      and the junction target's
      ACL stays untouched (junction-gated);
    * before every per-object apply the script re-checks every ancestor
      directory above PackageDir recorded at walk time, then every
      directory from PackageDir down to the item's parent and then the item
      (existence, reparse attribute, walk-time identity) in each of the
      owner apply, owner verification, DACL apply, verification, icacls
      readback and verifier hash steps, and
      after the DACL apply it re-enumerates the tree and fails on any set
      change or any new reparse point;
    * canonicalization: a descriptor built from the declared SDDL with
      SetSecurityDescriptorSddlForm has owner SID S-1-5-32-544; its Access
      section differs from the raw SDDL string (a raw comparison could
      never pass), is stable across builds, respects the concrete
      descriptor type (FileSecurity drops OICI), and detects a DACL change;
      the shipped ACE helpers match an applied descriptor, are order
      sensitive, and detect a DACL change;
    * the persisted round-trip applies a DACL-only SDDL deepest-first with
      the same Get-Acl -> SetSecurityDescriptorSddlForm -> Set-Acl ->
      Get-Acl sequence on a temp directory tree and compares the ordered
      ACE lists, with no inherited ACE left behind;
    * Fail returns the requested exit code under ErrorActionPreference
      'Stop' (verified in a child PowerShell process).

  No elevation, driver, service or network operation.
#>
$ErrorActionPreference = 'Stop'

$scriptRoot = Split-Path -Parent $PSScriptRoot
$target = Join-Path $scriptRoot 'protect-window-package.ps1'
if (-not (Test-Path -LiteralPath $target -PathType Leaf)) {
    throw "protection script not found: $target"
}

$script:passed = 0
$script:failed = 0
$script:skipped = 0

function Assert-Equal($Expected, $Actual, [string]$Message) {
    if ($Expected -cne $Actual) {
        throw "$Message (expected '$Expected', got '$Actual')"
    }
}

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

function Skip-Case([string]$Name, [string]$Reason) {
    $script:skipped++
    Write-Output "skip $Name : $Reason"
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

function Get-ShippedHelperText([string[]]$Names) {
    # Returns the source of the named shipped helpers so the caller can
    # Invoke-Expression it in its own scope (a function called from a test
    # body would define its helpers in a child scope and lose them on
    # return). Functions that call Fail (which exits) are exercised in a
    # child process instead.
    $text = @()
    foreach ($name in $Names) {
        $match = [regex]::Match($source, 'function ' + [regex]::Escape($name) + '[\s\S]*?\r?\n}')
        if (-not $match.Success) { throw "cannot extract $name" }
        $text += $match.Value
    }
    return ($text -join [Environment]::NewLine)
}

function New-ShippedProbe([string[]]$Names, [string[]]$Body) {
    # Builds a child-process probe from the shipped Fail and the named helpers
    # plus the body lines, so a refusal that calls exit is executed for real.
    # Written below %TEMP% and removed by the caller.
    $text = @()
    foreach ($name in @('Fail') + @($Names)) {
        $match = [regex]::Match($source, 'function ' + [regex]::Escape($name) + '[\s\S]*?\r?\n}')
        if (-not $match.Success) { throw "cannot extract $name" }
        $text += $match.Value
    }
    $text += @($Body)
    $path = Join-Path ([System.IO.Path]::GetTempPath()) ('adpi-probe-' + [guid]::NewGuid().ToString('N') + '.ps1')
    [System.IO.File]::WriteAllText($path, ($text -join [Environment]::NewLine) + [Environment]::NewLine, [System.Text.Encoding]::ASCII)
    return $path
}

function Invoke-ShippedProbe([string]$ProbePath) {
    $previous = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $output = & powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $ProbePath 2>&1
        $code = $LASTEXITCODE
    }
    finally { $ErrorActionPreference = $previous }
    return @{ Code = $code; Text = ($output | Out-String) }
}

function Get-AccessSddl([string]$Path) {
    # Non-elevated DACL readback used to prove that a refused apply never
    # touched the junction target.
    return (Get-Acl -LiteralPath $Path).GetSecurityDescriptorSddlForm(
        [System.Security.AccessControl.AccessControlSections]::Access)
}

function New-IdentityProbe([string]$Path, [string]$Root, [hashtable]$Fingerprints, [hashtable]$DirectoryFingerprints, [bool]$ApplyAfterCheck, [hashtable]$PreliminaryFingerprints) {
    # Probe body for the per-apply re-check: the shipped Assert-ObjectUnchanged
    # with the recorded walk-time identity, then -- only when the check lets the
    # apply through -- a DACL change and an APPLIED marker, so a refusal that
    # fires before the apply is observable as exit 2 plus an untouched ACL.
    $body = @('$__fps = @{}')
    foreach ($key in $Fingerprints.Keys) {
        $body += ('$__fps[' + [char]39 + $key + [char]39 + '] = ' + [char]39 + $Fingerprints[$key] + [char]39)
    }
    $body += '$__dirs = @{}'
    foreach ($key in $DirectoryFingerprints.Keys) {
        $body += ('$__dirs[' + [char]39 + $key + [char]39 + '] = ' + [char]39 + $DirectoryFingerprints[$key] + [char]39)
    }
    $body += '$__prelim = @{}'
    foreach ($key in $PreliminaryFingerprints.Keys) {
        $body += ('$__prelim[' + [char]39 + $key + [char]39 + '] = ' + [char]39 + $PreliminaryFingerprints[$key] + [char]39)
    }
    $body += ('$__item = New-Object System.IO.FileInfo ' + [char]39 + $Path + [char]39)
    $body += ('Assert-ObjectUnchanged $__item $__fps $__dirs ' + [char]39 + $Root + [char]39 + ' $__prelim')
    if ($ApplyAfterCheck) {
        $body += '$__acl = Get-Acl -LiteralPath $__item.FullName'
        $body += ('$__acl.SetSecurityDescriptorSddlForm(' + [char]39 + 'D:P(A;;FR;;;BU)' + [char]39 + ')')
        $body += 'Set-Acl -LiteralPath $__item.FullName -AclObject $__acl'
        $body += 'Write-Output APPLIED'
    }
    else {
        $body += 'Write-Output UNCHANGED-OK'
    }
    $body += 'exit 0'
    return (New-ShippedProbe @('Get-ComparablePath', 'Test-UnderPath', 'Get-ObjectFingerprint',
        'Get-AncestorChain', 'Assert-AncestorsUnchanged', 'Assert-ObjectUnchanged') $body)
}

function Assert-RecheckRunsBefore([string]$Section, [string]$Marker) {
    # Every apply and every readback loop must run the identity re-check
    # before it touches the object.
    $start = $source.IndexOf($Section)
    Assert-True ($start -ge 0) "section not found: $Section"
    $markerAt = $source.IndexOf($Marker, $start)
    Assert-True ($markerAt -gt $start) "marker not found after '$Section': $Marker"
    $checkAt = $source.IndexOf('Assert-ObjectUnchanged $item', $start)
    Assert-True ($checkAt -gt $start -and $checkAt -lt $markerAt) "the identity re-check must run before '$Marker'"
}

$source = Get-Content -LiteralPath $target -Raw

try {
    Assert-Case 'protection script parses without errors' {
        $tokens = $null
        $errors = $null
        [System.Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$errors) | Out-Null
        Assert-Equal 0 $errors.Count "parse errors: $(($errors | ForEach-Object { $_.Message }) -join '; ')"
    }

    Assert-Case 'no raw SDDL or localized owner comparison remains' {
        Assert-True ($source -notmatch '\$sddl\s+-ne\s+\$PackageSddl') 'raw SDDL comparison with the declared SDDL is still present'
        Assert-True ($source -notmatch '\$access\s+-ne\s+\$PackageSddl') 'raw Access SDDL comparison is still present'
        Assert-True ($source -notmatch '\$access\s+-ne\s+\$expected') 'raw Access-string comparison is still present in verification'
        Assert-True ($source -notmatch '\$acl\.Owner') 'localized $acl.Owner is still used'
        Assert-True ($source -notmatch '\$ExpectedOwner\b') 'localized $ExpectedOwner is still used'
        Assert-True ($source -match 'GetOwner\(\[System\.Security\.Principal\.SecurityIdentifier\]\)') 'owner must be read as a SID'
        Assert-True ($source -match 'function Get-AceFingerprint') 'ordered ACE fingerprint helper is missing'
        Assert-True ($source -match 'Test-AceListsEqual \(Get-AceFingerprint') 'verification must compare ordered ACE lists'
        Assert-True ($source -match 'SetSecurityDescriptorSddlForm\(\$Sddl\)') 'expectation must be built by the same .NET API'
        Assert-True ($source -match 'Sort-Object.*FullName\.Length.*-Descending') 'DACL must be applied deepest-first'
        Assert-True ($source -match 'applied last') 'deepest-first rationale comment is missing'
    }

    Assert-Case 'icacls owner change is per object, strict, and owner is checked before DACL' {
        Assert-True ($source -notmatch '/setowner[^\r\n]*/C') 'icacls /setowner must not use /C'
        Assert-True ($source.Contains('& icacls $item.FullName /setowner $IcaclsAdministratorsSid /Q')) 'expected per-object icacls owner command is missing'
        Assert-True ($source -notmatch '& icacls[^\r\n]*\s/T\b') 'no icacls invocation may use the recursive switch (junctions)'
        Assert-True ($source.Contains('foreach ($item in $items) {')) 'the owner change must iterate the enumerated items'
        Assert-True ($source.Contains('2. Verify the owner of every object by SID before touching any DACL.')) 'per-object owner verification before DACL is missing'
        Assert-True ($source -match 'LASTEXITCODE -ne 0') 'icacls exit code must be checked'
    }

    Assert-Case 'dangerous targets, layout, ancestors and journal guards are present' {
        Assert-True ($source.Contains('refusing a drive root as PackageDir')) 'drive-root refusal is missing'
        Assert-True ($source.Contains('refusing a product root as PackageDir')) 'product-root refusal is missing'
        Assert-True ($source.Contains('refusing the repository checkout as PackageDir')) 'repo-root refusal is missing'
        Assert-True ($source.Contains('$guardTargets')) 'dangerous-target guards must compare every candidate path'
        Assert-True ($source -match 'Get-ResolvedPath') 'the resolved final path must feed the dangerous-target guards'
        Assert-True ($source.Contains('refusing PackageDir')) 'PackageDir reparse refusal is missing'
        Assert-True ($source.Contains('because it is a reparse point')) 'reparse refusals must name the reparse point'
        Assert-True ($source.Contains('refusing ancestor')) 'ancestor reparse refusal is missing'
        Assert-True ($source.Contains('refusing reparse points inside the package')) 'in-tree reparse refusal is missing'
        Assert-True ($source.Contains("'S-1-3-0'")) 'ancestor owner allowlist must match preflight (CREATOR OWNER)'
        Assert-True ($source.Contains('incomplete package layout, missing:')) 'package layout check is missing'
        Assert-True ($source.Contains('which is not one of')) 'ancestor owner refusal is missing'
        Assert-True ($source.Contains('is unreadable:')) 'unreadable-ancestor refusal is missing'
        Assert-True ($source.Contains('stops')) 'volume-root stop comment is missing'
        Assert-True ($source.Contains('NOT a preflight readiness signal')) 'ancestor pre-screen disclaimer is missing'
        Assert-True ($source.Contains('/setowner ')) 'exact icacls repair command is missing'
        Assert-True ($source.Contains('sha256=')) 'verifier SHA-256 journal line is missing'
        Assert-True ($source.Contains('readback ')) 'observed SDDL readback journal line is missing'
        Assert-True ($source.Contains("' expectedAccess=' + $expectedItemAccess")) 'per-object expected Access must be printed in the readback'
        Assert-True ($source.Contains('expectedAccessDir=')) 'directory-form expected Access must be printed'
        Assert-True ($source.Contains('expectedAccessFile=')) 'file-form expected Access must be printed'
        $refuseAt = $source.IndexOf('refusing reparse points inside the package')
        $mutateAt = $source.IndexOf('& icacls $item.FullName /setowner')
        Assert-True ($refuseAt -ge 0 -and $mutateAt -gt $refuseAt) 'the in-tree reparse refusal must precede the first ACL mutation'
    }

    Assert-Case 'post-walk swap guards: identity re-check and re-enumeration' {
        Assert-True ($source.Contains('function Assert-PackageDirNotReparse')) 'the PackageDir refusal block must be an extractable function'
        Assert-True ($source.Contains('Assert-PackageDirNotReparse $dir')) 'the PackageDir refusal function must be called'
        Assert-True ($source.Contains('function Get-ObjectFingerprint')) 'walk-time identity snapshot helper is missing'
        Assert-True ($source.Contains('function Assert-ObjectUnchanged')) 'per-apply identity re-check helper is missing'
        Assert-True ($source.Contains('function Test-SameObjectSet')) 'object-set comparison helper is missing'
        Assert-True ($source.Contains('function Get-AncestorChain')) 'ancestor-chain helper is missing'
        Assert-True ($source.Contains('function Assert-AncestorsUnchanged')) 'ancestor re-check helper is missing'
        Assert-True ($source.Contains('Assert-AncestorsUnchanged $Item.FullName $PackageRoot $DirectoryFingerprints $PreliminaryFingerprints')) 'the per-apply re-check must cover every ancestor directory'
        Assert-True ($source.Contains('$directoryFingerprints[(Get-ComparablePath $item.FullName)]')) 'directory fingerprints must be recorded during the walk'
        Assert-True ($source.Contains('ancestor directory became a reparse point')) 'a swapped intermediate directory must be refused by name'
        Assert-True ($source.Contains('ancestor directory identity changed after the walk')) 'a changed ancestor must be refused by identity'
        Assert-True ($source.Contains('Assert-ObjectUnchanged $item $fingerprints $directoryFingerprints $full $preliminaryAncestorFingerprints')) 'the identity re-check must run before each per-object apply'
        Assert-True (($source -notmatch 'junction created after the walk could not redirect')) 'the false no-redirect guarantee must be gone'
        Assert-True ($source -match 'privileged swap') 'the residual privileged-swap risk must be documented'
        Assert-True ($source -match 'handle-based apply') 'the handle-based apply impracticality must be documented'
        Assert-True ($source.Contains('$fingerprints = @{}')) 'the walk must record item fingerprints'
        # Every loop that applies or reads back an object must re-check it
        # first: the owner apply, the owner verification Get-Acl, the DACL
        # apply, the verification readback, the icacls journal readback and
        # the verifier hash.
        Assert-RecheckRunsBefore '# 1. Owner Administrators' '& icacls $item.FullName /setowner'
        Assert-RecheckRunsBefore '# 2. Verify the owner' '$acl = Get-Acl -LiteralPath $item.FullName'
        Assert-RecheckRunsBefore 'foreach ($item in $applyOrder) {' 'Set-Acl -LiteralPath $item.FullName -AclObject $acl'
        Assert-RecheckRunsBefore '# 4. Verify every object' '$acl = Get-Acl -LiteralPath $item.FullName'
        Assert-RecheckRunsBefore '# 5. Per-object icacls readback' '$icaclsOutput = & icacls $item.FullName'
        Assert-True ($source.Contains('$preliminaryAncestorFingerprints = @{}')) 'the pre-walk check must record preliminary ancestor fingerprints'
        Assert-True ($source.Contains('$preliminaryAncestorFingerprints[(Get-ComparablePath $ancestor)]')) 'the pre-walk check must fingerprint every ancestor above PackageDir'
        Assert-True ($source.Contains('preliminary ancestor directory became a reparse point')) 'a swapped ancestor above PackageDir must be refused by name'
        Assert-True ($source.Contains('preliminary ancestor directory identity changed after the walk')) 'a changed ancestor above PackageDir must be refused by identity'
        Assert-True ($source.Contains('preliminary ancestor directory disappeared after the walk')) 'a vanished ancestor above PackageDir must be refused'
        Assert-True ($source.Contains('Assert-ObjectUnchanged $verifierItem $fingerprints $directoryFingerprints $full $preliminaryAncestorFingerprints')) 'the verifier hash must run after the identity re-check'
        $hashAt = $source.IndexOf('Get-FileHash -LiteralPath $verifier')
        $verifierCheckAt = $source.IndexOf('Assert-ObjectUnchanged $verifierItem')
        Assert-True ($verifierCheckAt -gt 0 -and $verifierCheckAt -lt $hashAt) 'the identity re-check must run before the verifier Get-FileHash'
        Assert-True ($source.Contains('$afterWalk = Get-PackageItems $full')) 'the tree must be re-enumerated after the DACL apply'
        Assert-True ($source.Contains('reparse points appeared after the walk')) 'a new reparse point after the walk must fail the script'
        Assert-True ($source.Contains('the package object set changed after the walk')) 'an object-set change after the walk must fail the script'
        $daclAt = $source.IndexOf('Set-Acl -LiteralPath $item.FullName -AclObject $acl')
        $reenumAt = $source.IndexOf('$afterWalk = Get-PackageItems $full')
        $verifyAt = $source.IndexOf('# 4. Verify every object')
        Assert-True ($daclAt -gt 0 -and $reenumAt -gt $daclAt -and $verifyAt -gt $reenumAt) 're-enumeration must run after the DACL apply and before verification'
        Assert-True ($source -notmatch 'for \(\$hop') 'the resolver must not use a per-component hop loop'
        Assert-True ($source -match '\$remaining = \d+') 'the resolver must use one global hop budget'
        Assert-True ($source.Contains('segment-wise')) 'the resolver must document segment-wise target expansion'
    }

    Assert-Case 'declared SDDL canonicalizes to the Administrators SID and Access section' {
        $match = [regex]::Match($source, '^\$PackageSddl\s*=\s*''([^'']+)''', [System.Text.RegularExpressions.RegexOptions]::Multiline)
        Assert-True $match.Success 'cannot read $PackageSddl from the protection script'
        $sddl = $match.Groups[1].Value

        $template = New-Object System.Security.AccessControl.DirectorySecurity
        $template.SetSecurityDescriptorSddlForm($sddl)
        $ownerSid = $template.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        Assert-Equal 'S-1-5-32-544' $ownerSid 'declared SDDL owner SID must be the Administrators SID'

        $access = $template.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
        Assert-True ($access -ne $sddl) 'raw declared SDDL must not equal the canonical Access section (raw comparison could never pass)'
        Assert-True $access.StartsWith('D:') 'the Access section must start with D:'

        $second = New-Object System.Security.AccessControl.DirectorySecurity
        $second.SetSecurityDescriptorSddlForm($sddl)
        Assert-Equal $access $second.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access) 'canonicalization must be stable across builds'

        $applied = New-Object System.Security.AccessControl.DirectorySecurity
        $applied.SetSecurityDescriptorSddlForm($sddl)
        Assert-Equal $access $applied.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access) 'an object with the declared SDDL applied must match the expectation'

        $drift = New-Object System.Security.AccessControl.DirectorySecurity
        $drift.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)')
        Assert-True ($drift.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access) -ne $access) 'a different DACL must be detected'

        $file = New-Object System.Security.AccessControl.FileSecurity
        $file.SetSecurityDescriptorSddlForm($sddl)
        $fileAccess = $file.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
        Assert-True ($fileAccess -ne $access) 'FileSecurity canonicalization differs; expectation must use the same descriptor type'
        Assert-True ($fileAccess -notmatch 'OICI') 'container-inherit flags must not survive on FileSecurity'
    }

    Assert-Case 'shipped helpers verify an applied descriptor by SID and ordered ACE list' {
        $ownerHelper = [regex]::Match($source, 'function Get-OwnerSid[\s\S]*?\r?\n}')
        $accessHelper = [regex]::Match($source, 'function Get-ExpectedAccess[\s\S]*?\r?\n}')
        $descHelper = [regex]::Match($source, 'function Get-ExpectedDescriptor[\s\S]*?\r?\n}')
        $aceHelper = [regex]::Match($source, 'function Get-AceFingerprint[\s\S]*?\r?\n}')
        $cmpHelper = [regex]::Match($source, 'function Test-AceListsEqual[\s\S]*?\r?\n}')
        Assert-True $ownerHelper.Success 'cannot extract Get-OwnerSid'
        Assert-True $accessHelper.Success 'cannot extract Get-ExpectedAccess'
        Assert-True $descHelper.Success 'cannot extract Get-ExpectedDescriptor'
        Assert-True $aceHelper.Success 'cannot extract Get-AceFingerprint'
        Assert-True $cmpHelper.Success 'cannot extract Test-AceListsEqual'
        Invoke-Expression ($ownerHelper.Value + [Environment]::NewLine + $accessHelper.Value +
            [Environment]::NewLine + $descHelper.Value + [Environment]::NewLine +
            $aceHelper.Value + [Environment]::NewLine + $cmpHelper.Value)

        $sddlMatch = [regex]::Match($source, '^\$PackageSddl\s*=\s*''([^'']+)''', [System.Text.RegularExpressions.RegexOptions]::Multiline)
        $declared = $sddlMatch.Groups[1].Value
        foreach ($typeName in @('System.Security.AccessControl.DirectorySecurity', 'System.Security.AccessControl.FileSecurity')) {
            $applied = New-Object $typeName
            $applied.SetSecurityDescriptorSddlForm($declared)
            $expected = Get-ExpectedDescriptor $declared $applied.GetType()
            Assert-True (Test-AceListsEqual (Get-AceFingerprint $applied) (Get-AceFingerprint $expected)) "shipped ACE comparison must match the applied descriptor for $typeName"
            $expectedAccess = Get-ExpectedAccess $declared $applied.GetType()
            $actualAccess = $applied.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
            Assert-Equal $expectedAccess $actualAccess "shipped Access display must match the applied Access section for $typeName"
            Assert-Equal 'S-1-5-32-544' (Get-OwnerSid $applied) "shipped owner SID helper for $typeName"
            $reversed = @(Get-AceFingerprint $expected)
            [array]::Reverse($reversed)
            Assert-True (-not (Test-AceListsEqual (Get-AceFingerprint $applied) $reversed)) "ACE comparison must be order sensitive for $typeName"
            $drift = New-Object $typeName
            $drift.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)')
            Assert-True (-not (Test-AceListsEqual (Get-AceFingerprint $drift) (Get-AceFingerprint $expected))) "ACE comparison must detect a DACL change for $typeName"
        }
    }

    Assert-Case 'persisted DACL round-trip on a temp tree without elevation' {
        $descHelper = [regex]::Match($source, 'function Get-ExpectedDescriptor[\s\S]*?\r?\n}')
        $aceHelper = [regex]::Match($source, 'function Get-AceFingerprint[\s\S]*?\r?\n}')
        $cmpHelper = [regex]::Match($source, 'function Test-AceListsEqual[\s\S]*?\r?\n}')
        Assert-True $descHelper.Success 'cannot extract Get-ExpectedDescriptor'
        Assert-True $aceHelper.Success 'cannot extract Get-AceFingerprint'
        Assert-True $cmpHelper.Success 'cannot extract Test-AceListsEqual'
        Invoke-Expression ($descHelper.Value + [Environment]::NewLine +
            $aceHelper.Value + [Environment]::NewLine + $cmpHelper.Value)

        # DACL-only SDDL: no owner change, so no elevation is required, but
        # the sequence mirrors the protection script step for step.
        $daclOnly = 'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)'
        $sandbox = Join-Path ([System.IO.Path]::GetTempPath()) ('adpi-acl-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $sandbox | Out-Null
        try {
            $child = New-Item -ItemType Directory -Path (Join-Path $sandbox 'child')
            $leaf = New-Item -ItemType File -Path (Join-Path $child.FullName 'probe.txt')
            Set-Content -LiteralPath $leaf.FullName -Value 'acl probe' | Out-Null
            $targets = @((Get-Item -LiteralPath $sandbox)) + @(Get-ChildItem -LiteralPath $sandbox -Recurse -Force)
            $deepest = $targets | Sort-Object { $_.FullName.Length } -Descending
            Assert-Equal $sandbox $deepest[-1].FullName 'deepest-first order must apply the parent last'
            foreach ($target in $deepest) {
                $staged = Get-Acl -LiteralPath $target.FullName
                $staged.SetSecurityDescriptorSddlForm($daclOnly)
                Set-Acl -LiteralPath $target.FullName -AclObject $staged
            }
            foreach ($target in $targets) {
                $actual = Get-Acl -LiteralPath $target.FullName
                $expected = Get-ExpectedDescriptor $daclOnly $actual.GetType()
                Assert-True (Test-AceListsEqual (Get-AceFingerprint $actual) (Get-AceFingerprint $expected)) ('persisted ACE list mismatch for ' + $target.FullName)
                foreach ($ace in $actual.Access) {
                    Assert-True (-not $ace.IsInherited) ('no inherited ACE may survive on ' + $target.FullName)
                }
            }
        }
        finally {
            if (Test-Path -LiteralPath $sandbox) {
                # Re-enable inheritance first so the sandbox deletes with the
                # ambient rights even though its DACL was just locked down.
                # (A Set-Acl restore round-trips the SACL and needs
                # SeSecurityPrivilege here, so icacls /reset does the job
                # instead; it only touches the sandbox below %TEMP%.)
                try { & icacls $sandbox /reset /T /C /Q 2>&1 | Out-Null } catch { }
                Remove-Item -LiteralPath $sandbox -Recurse -Force
            }
        }
    }

    # Junction availability probe: directory junctions need neither
    # elevation nor developer mode, but a filesystem without reparse support
    # exists, so the two cases below skip rather than fail.
    $junctionRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('adpi-junc-probe-' + [guid]::NewGuid().ToString('N'))
    $junctionTarget = Join-Path ([System.IO.Path]::GetTempPath()) ('adpi-junc-target-' + [guid]::NewGuid().ToString('N'))
    $junctionsAvailable = $false
    try {
        New-Item -ItemType Directory -Path $junctionRoot -Force | Out-Null
        New-Item -ItemType Directory -Path $junctionTarget -Force | Out-Null
        $probeLink = Join-Path $junctionRoot 'link'
        New-Item -ItemType Junction -Path $probeLink -Target $junctionTarget -ErrorAction Stop | Out-Null
        $junctionsAvailable = [bool]((Get-Item -LiteralPath $probeLink -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint)
    }
    catch { }
    finally {
        if (Test-Path -LiteralPath (Join-Path $junctionRoot 'link')) {
            try { & cmd /c rmdir (Join-Path $junctionRoot 'link') 2>&1 | Out-Null } catch { }
        }
        foreach ($path in @($junctionRoot, $junctionTarget)) {
            if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
        }
    }

    # The next two cases never need a junction, so they run everywhere: the
    # resolver's device-prefix roots and the per-apply identity re-check with
    # its positive control.
    Assert-Case 'resolver treats volume and device prefixes as roots' {
        Invoke-Expression (Get-ShippedHelperText @('Get-ComparablePath', 'Test-UnderPath', 'Test-ReparsePoint',
            'Get-PathRootOrDevicePrefix', 'Get-ResolvedPath'))
        # No mount point is needed: '\\?\Volume{GUID}\' has an empty
        # GetPathRoot on this runtime, so the resolver must supply the root
        # itself instead of walking a relative suffix.
        $volume = '\\?\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}'
        $device = '\\.\C:\Windows'
        Assert-Equal $volume (Get-ResolvedPath ($volume + '\')) 'a volume root must resolve to itself'
        Assert-Equal ($volume + '\dir\sub') (Get-ResolvedPath ($volume + '\dir\sub')) 'a volume path must keep its prefix'
        Assert-Equal ($volume + '\dir\sub') (Get-ResolvedPath ($volume + '\dir\sub\')) 'a trailing separator must not change the result'
        Assert-Equal $device (Get-ResolvedPath $device) 'a device path must keep its prefix'
        Assert-Equal ($volume + '\') (Get-PathRootOrDevicePrefix ($volume + '\dir')) 'the volume prefix must be reported as the root'
        Assert-Equal '' (Get-PathRootOrDevicePrefix 'AdaptiveDPI\relative') 'a relative path must not invent a root'
        # The NT spelling a junction Target can carry needs no device either:
        # it resolves to itself instead of a relative suffix walk.
        $ntVolume = '\??\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}'
        Assert-Equal ($ntVolume + '\dir\sub') (Get-ResolvedPath ($ntVolume + '\dir\sub')) 'an NT volume path must keep its prefix'
        Assert-True (-not [string]::IsNullOrEmpty((Get-PathRootOrDevicePrefix ($ntVolume + '\dir')))) 'the NT volume prefix must be treated as a root'
        Assert-True (-not [string]::IsNullOrEmpty((Get-PathRootOrDevicePrefix '\??\UNC\server\share\dir'))) 'the NT UNC prefix must be treated as a root'
        Assert-True ((Get-PathRootOrDevicePrefix '\\?\UNC\server\share\dir').StartsWith('\\?\UNC\server\share')) 'the device UNC prefix must be reported as the root'
        Assert-True ($source.Contains('?\'' + $target.Substring(4)')) 'NT targets must be mapped to the device prefix before resolving'
    }

    Assert-Case 'per-apply re-check refuses a changed object and accepts an unchanged one' {
        Invoke-Expression (Get-ShippedHelperText @('Get-ComparablePath', 'Test-UnderPath', 'Get-ObjectFingerprint', 'Test-SameObjectSet'))

        $sandbox = Join-Path ([System.IO.Path]::GetTempPath()) ('adpi-ident-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $sandbox -Force | Out-Null
        try {
            $file = New-Item -ItemType File -Path (Join-Path $sandbox 'probe.txt') -Force
            Set-Content -LiteralPath $file.FullName -Value 'v1' | Out-Null
            $file = Get-Item -LiteralPath $file.FullName -Force
            $dirItem = Get-Item -LiteralPath $sandbox -Force
            $fileFp = Get-ObjectFingerprint $file
            Assert-Equal $fileFp (Get-ObjectFingerprint $file) 'an unchanged object must keep its fingerprint'

            $fingerprints = @{}
            $fingerprints[$file.FullName] = $fileFp
            # The sandbox directory's own write time moves whenever its file
            # set changes, so its fingerprint is refreshed before each probe;
            # the item fingerprint stays at its walk-time value on purpose.
            $directories = @{}
            $directories[(Get-ComparablePath $sandbox)] = Get-ObjectFingerprint $dirItem

            $before = @(Get-Item -LiteralPath $sandbox -Force) + @(Get-ChildItem -LiteralPath $sandbox -Force)
            Assert-True (Test-SameObjectSet $before $before) 'an unchanged set must compare equal'
            $extra = New-Item -ItemType File -Path (Join-Path $sandbox 'extra.txt') -Force
            $after = @(Get-Item -LiteralPath $sandbox -Force) + @(Get-ChildItem -LiteralPath $sandbox -Force)
            Assert-True (-not (Test-SameObjectSet $before $after)) 'an added object must be detected'
            Assert-True (-not (Test-SameObjectSet $after $before)) 'a removed object must be detected'
            Remove-Item -LiteralPath $extra.FullName -Force

            $directories[(Get-ComparablePath $sandbox)] = Get-ObjectFingerprint (Get-Item -LiteralPath $sandbox -Force)
            # Positive control: an unchanged object passes the shipped check
            # with exit 0 and reaches the line after it.
            $probe = New-IdentityProbe $file.FullName $sandbox $fingerprints $directories $false @{}
            try {
                $result = Invoke-ShippedProbe $probe
                Assert-Equal 0 $result.Code ('an unchanged object must pass the re-check (output: ' + $result.Text.Trim() + ')')
                Assert-True ($result.Text -match 'UNCHANGED-OK') 'the positive control must reach the code after the re-check'
            }
            finally {
                if (Test-Path -LiteralPath $probe) { Remove-Item -LiteralPath $probe -Force }
            }

            # A content change invalidates the fingerprint.
            $directories[(Get-ComparablePath $sandbox)] = Get-ObjectFingerprint (Get-Item -LiteralPath $sandbox -Force)
            Set-Content -LiteralPath $file.FullName -Value 'v1 with more bytes' | Out-Null
            $probe = New-IdentityProbe $file.FullName $sandbox $fingerprints $directories $false @{}
            try {
                $result = Invoke-ShippedProbe $probe
                Assert-Equal 2 $result.Code ('a modified file must exit 2 (output: ' + $result.Text.Trim() + ')')
                Assert-True ($result.Text -match 'identity changed') 'the re-check must name the identity change'
            }
            finally {
                if (Test-Path -LiteralPath $probe) { Remove-Item -LiteralPath $probe -Force }
            }

            # A changed ancestor fingerprint is refused before the item is
            # even looked at (no junction needed for this one either).
            $tampered = @{}
            foreach ($key in $directories.Keys) { $tampered[$key] = ($directories[$key] + '-tampered') }
            $probe = New-IdentityProbe $file.FullName $sandbox $fingerprints $tampered $false @{}
            try {
                $result = Invoke-ShippedProbe $probe
                Assert-Equal 2 $result.Code ('a changed ancestor must exit 2 (output: ' + $result.Text.Trim() + ')')
                Assert-True ($result.Text -match 'ancestor directory identity changed') 'the re-check must name the changed ancestor directory'
            }
            finally {
                if (Test-Path -LiteralPath $probe) { Remove-Item -LiteralPath $probe -Force }
            }

            # A vanished object is refused.
            Remove-Item -LiteralPath $file.FullName -Force
            $directories[(Get-ComparablePath $sandbox)] = Get-ObjectFingerprint (Get-Item -LiteralPath $sandbox -Force)
            $probe = New-IdentityProbe $file.FullName $sandbox $fingerprints $directories $false @{}
            try {
                $result = Invoke-ShippedProbe $probe
                Assert-Equal 2 $result.Code ('a vanished object must exit 2 (output: ' + $result.Text.Trim() + ')')
                Assert-True ($result.Text -match 'object disappeared') 'the re-check must name the vanished object'
            }
            finally {
                if (Test-Path -LiteralPath $probe) { Remove-Item -LiteralPath $probe -Force }
            }
        }
        finally {
            if (Test-Path -LiteralPath $sandbox) { Remove-Item -LiteralPath $sandbox -Recurse -Force }
        }
    }

    if (-not $junctionsAvailable) {
        Skip-Case 'junction PackageDir is refused' 'junction creation is unavailable'
        Skip-Case 'junction inside the tree is detected and not followed' 'junction creation is unavailable'
        Skip-Case 'two-junction chain resolves segment-wise under one global budget' 'junction creation is unavailable'
        Skip-Case 'post-walk junction swaps are refused before any ACL change' 'junction creation is unavailable'
        Skip-Case 'an ancestor above PackageDir swapped for a junction is refused before any ACL change' 'junction creation is unavailable'
    }
    else {
        Assert-Case 'junction PackageDir is refused' {
            $helpers = @()
            foreach ($name in @('Get-ComparablePath', 'Test-ReparsePoint', 'Get-PathRootOrDevicePrefix', 'Get-ResolvedPath')) {
                $match = [regex]::Match($source, 'function ' + [regex]::Escape($name) + '[\s\S]*?\r?\n}')
                Assert-True $match.Success "cannot extract $name"
                $helpers += $match.Value
            }
            Invoke-Expression ($helpers -join [Environment]::NewLine)

            $failMatch = [regex]::Match($source, 'function Fail[\s\S]*?\r?\n}')
            Assert-True $failMatch.Success 'cannot extract the Fail function'
            $refuseMatch = [regex]::Match($source, 'function Assert-PackageDirNotReparse[\s\S]*?\r?\n}')
            Assert-True $refuseMatch.Success 'cannot extract Assert-PackageDirNotReparse'

            $sandbox = Join-Path ([System.IO.Path]::GetTempPath()) ('adpi-junc-pkg-' + [guid]::NewGuid().ToString('N'))
            $targetDir = Join-Path ([System.IO.Path]::GetTempPath()) ('adpi-junc-pkg-target-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $targetDir -Force | Out-Null
            try {
                New-Item -ItemType Junction -Path $sandbox -Target $targetDir -ErrorAction Stop | Out-Null
                Assert-True (Test-ReparsePoint $sandbox) 'the shipped reparse helper must flag a junction PackageDir'
                Assert-True (-not (Test-ReparsePoint $targetDir)) 'a plain directory must not be flagged as a reparse point'
                Assert-True ($source -match 'refusing PackageDir[\s\S]{0,400}reparse point') 'PackageDir refusal must name the reparse point'
                Assert-Equal (Get-ComparablePath $targetDir) (Get-ResolvedPath $sandbox) 'the resolved path must expose the junction target to the dangerous-target guards'

                # Execute the shipped refusal block for real in a child
                # process: a junction PackageDir must exit 2 naming the
                # reparse point, and a plain directory must pass with exit 0.
                $probeBody = $failMatch.Value + [Environment]::NewLine +
                    $refuseMatch.Value + [Environment]::NewLine +
                    '$__dir = Get-Item -LiteralPath <<PATH>> -Force' + [Environment]::NewLine +
                    'Assert-PackageDirNotReparse $__dir' + [Environment]::NewLine +
                    'exit 0' + [Environment]::NewLine
                foreach ($case in @(
                    @{ Path = $sandbox; Code = 2; Name = 'junction PackageDir' },
                    @{ Path = $targetDir; Code = 0; Name = 'plain directory' }
                )) {
                    $probe = Join-Path ([System.IO.Path]::GetTempPath()) ('adpi-refuse-probe-' + [guid]::NewGuid().ToString('N') + '.ps1')
                    try {
                        [System.IO.File]::WriteAllText($probe,
                            $probeBody.Replace('<<PATH>>', ("'" + $case.Path + "'")),
                            [System.Text.Encoding]::ASCII)
                        $previous = $ErrorActionPreference
                        try {
                            $ErrorActionPreference = 'Continue'
                            $output = & powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $probe 2>&1
                            $code = $LASTEXITCODE
                        }
                        finally { $ErrorActionPreference = $previous }
                        Assert-Equal $case.Code $code ($case.Name + ' refusal exit code (output: ' + (($output | Out-String).Trim()) + ')')
                        if ($case.Code -eq 2) {
                            Assert-True ((($output | Out-String) -match 'refusing PackageDir') -and (($output | Out-String) -match 'reparse point')) ($case.Name + ' must name the PackageDir reparse point')
                        }
                    }
                    finally {
                        if (Test-Path -LiteralPath $probe) { Remove-Item -LiteralPath $probe -Force }
                    }
                }
            }
            finally {
                if (Test-Path -LiteralPath $sandbox) { try { & cmd /c rmdir $sandbox 2>&1 | Out-Null } catch { } }
                if (Test-Path -LiteralPath $targetDir) { Remove-Item -LiteralPath $targetDir -Recurse -Force }
            }
        }

        Assert-Case 'junction inside the tree is detected and not followed' {
            $helpers = @()
            foreach ($name in @('Test-ReparsePoint', 'Get-PackageItems')) {
                $match = [regex]::Match($source, 'function ' + [regex]::Escape($name) + '[\s\S]*?\r?\n}')
                Assert-True $match.Success "cannot extract $name"
                $helpers += $match.Value
            }
            Invoke-Expression ($helpers -join [Environment]::NewLine)

            $sandbox = Join-Path ([System.IO.Path]::GetTempPath()) ('adpi-junc-tree-' + [guid]::NewGuid().ToString('N'))
            $outside = Join-Path ([System.IO.Path]::GetTempPath()) ('adpi-junc-tree-target-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path (Join-Path $sandbox 'child') -Force | Out-Null
            New-Item -ItemType Directory -Path $outside -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $sandbox 'child\probe.txt') -Value 'probe'
            Set-Content -LiteralPath (Join-Path $outside 'outside.txt') -Value 'outside'
            $link = Join-Path $sandbox 'link'
            try {
                New-Item -ItemType Junction -Path $link -Target $outside -ErrorAction Stop | Out-Null
                $walk = Get-PackageItems $sandbox
                Assert-Equal 1 @($walk.Reparse).Count 'the junction must be reported as a reparse point'
                Assert-Equal $link (@($walk.Reparse)[0].FullName) 'the reported reparse point must be the junction'
                $followed = @($walk.Items) | Where-Object { $_.FullName -eq (Join-Path $outside 'outside.txt') }
                Assert-True (@($followed).Count -eq 0) 'the walk must not follow the junction into its target'
                Assert-True ($source.Contains('refusing reparse points inside the package')) 'in-tree reparse refusal is missing'
                $refuseAt = $source.IndexOf('refusing reparse points inside the package')
                $mutateAt = $source.IndexOf('& icacls $item.FullName /setowner')
                Assert-True ($refuseAt -ge 0 -and $mutateAt -gt $refuseAt) 'the in-tree reparse refusal must precede the first ACL mutation'
            }
            finally {
                if (Test-Path -LiteralPath $link) { try { & cmd /c rmdir $link 2>&1 | Out-Null } catch { } }
                Remove-Item -LiteralPath $sandbox -Recurse -Force
                Remove-Item -LiteralPath $outside -Recurse -Force
            }
        }

        Assert-Case 'two-junction chain resolves segment-wise under one global budget' {
            Invoke-Expression (Get-ShippedHelperText @('Get-ComparablePath', 'Test-UnderPath', 'Test-ReparsePoint',
                'Get-PathRootOrDevicePrefix', 'Get-ResolvedPath'))

            $chain = Join-Path ([System.IO.Path]::GetTempPath()) ('adpi-chain-' + [guid]::NewGuid().ToString('N'))
            $final = Join-Path $chain 'final'
            $mid = Join-Path $chain 'mid'
            $top = Join-Path $chain 'top'
            New-Item -ItemType Directory -Path $final -Force | Out-Null
            New-Item -ItemType Directory -Path $mid -Force | Out-Null
            New-Item -ItemType Directory -Path $top -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $final 'marker.txt') -Value 'final' | Out-Null
            $link2 = Join-Path $mid 'link2'
            $link1 = Join-Path $top 'link1'
            try {
                # link1 -> mid, and mid contains link2 -> final: the target of
                # the first junction contains a reparse component that must
                # itself be expanded segment-wise.
                New-Item -ItemType Junction -Path $link2 -Target $final -ErrorAction Stop | Out-Null
                New-Item -ItemType Junction -Path $link1 -Target $mid -ErrorAction Stop | Out-Null
                Assert-Equal (Get-ComparablePath $mid) (Get-ResolvedPath $link1) 'one junction must resolve to its target'
                Assert-Equal (Get-ComparablePath $final) (Get-ResolvedPath (Join-Path $link1 'link2')) 'the chain must resolve through the reparse component inside the first target'
                Assert-Equal (Get-ComparablePath $final) (Get-ResolvedPath (Join-Path $link1 'link2\')) 'the chain must resolve with a trailing separator too'
            }
            finally {
                foreach ($link in @($link1, $link2)) {
                    if (Test-Path -LiteralPath $link) { try { & cmd /c rmdir $link 2>&1 | Out-Null } catch { } }
                }
                if (Test-Path -LiteralPath $chain) { Remove-Item -LiteralPath $chain -Recurse -Force }
            }

            # A link cycle must terminate on the global hop budget instead of
            # looping forever: dirA/linkB -> dirB and dirB/linkA -> dirA.
            $cycle = Join-Path ([System.IO.Path]::GetTempPath()) ('adpi-cycle-' + [guid]::NewGuid().ToString('N'))
            $dirA = Join-Path $cycle 'dirA'
            $dirB = Join-Path $cycle 'dirB'
            New-Item -ItemType Directory -Path $dirA -Force | Out-Null
            New-Item -ItemType Directory -Path $dirB -Force | Out-Null
            $linkB = Join-Path $dirA 'linkB'
            $linkA = Join-Path $dirB 'linkA'
            try {
                New-Item -ItemType Junction -Path $linkB -Target $dirB -ErrorAction Stop | Out-Null
                New-Item -ItemType Junction -Path $linkA -Target $dirA -ErrorAction Stop | Out-Null
                $cycled = Get-ResolvedPath (Join-Path $linkB 'linkA\linkB')
                Assert-True (-not [string]::IsNullOrWhiteSpace($cycled)) 'a link cycle must still return a residual path'
            }
            finally {
                foreach ($link in @($linkB, $linkA)) {
                    if (Test-Path -LiteralPath $link) { try { & cmd /c rmdir $link 2>&1 | Out-Null } catch { } }
                }
                if (Test-Path -LiteralPath $cycle) { Remove-Item -LiteralPath $cycle -Recurse -Force }
            }
        }

        Assert-Case 'post-walk junction swaps are refused before any ACL change' {
            # An intermediate directory swapped for a junction redirects every
            # path below it, so only the ancestor re-check can see it before
            # the apply. The probe applies a DACL once the check lets it
            # through, so an unrefused swap shows up as an APPLIED line and a
            # changed target ACL. Both must stay untouched.
            Invoke-Expression (Get-ShippedHelperText @('Get-ComparablePath', 'Test-UnderPath', 'Get-ObjectFingerprint'))

            $pkg = Join-Path ([System.IO.Path]::GetTempPath()) ('adpi-swap-' + [guid]::NewGuid().ToString('N'))
            $outside = Join-Path ([System.IO.Path]::GetTempPath()) ('adpi-swap-target-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path (Join-Path $pkg 'child') -Force | Out-Null
            New-Item -ItemType Directory -Path $outside -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $pkg 'child\victim.txt') -Value 'victim' | Out-Null
            Set-Content -LiteralPath (Join-Path $outside 'victim.txt') -Value 'outside' | Out-Null
            Set-Content -LiteralPath (Join-Path $outside 'target.txt') -Value 'target' | Out-Null
            try {
                $pkgItem = Get-Item -LiteralPath $pkg -Force
                $childItem = Get-Item -LiteralPath (Join-Path $pkg 'child') -Force
                $leafItem = Get-Item -LiteralPath (Join-Path $pkg 'child\victim.txt') -Force
                $fingerprints = @{}
                $fingerprints[$leafItem.FullName] = Get-ObjectFingerprint $leafItem
                $directories = @{}
                $directories[(Get-ComparablePath $pkgItem.FullName)] = Get-ObjectFingerprint $pkgItem
                $directories[(Get-ComparablePath $childItem.FullName)] = Get-ObjectFingerprint $childItem
                $targetAcl = Get-AccessSddl (Join-Path $outside 'target.txt')

                Remove-Item -LiteralPath $childItem.FullName -Recurse -Force
                $junction = Join-Path $pkg 'child'
                New-Item -ItemType Junction -Path $junction -Target $outside -ErrorAction Stop | Out-Null
                try {
                    $probe = New-IdentityProbe (Join-Path $junction 'victim.txt') $pkgItem.FullName $fingerprints $directories $true @{}
                    try {
                        $result = Invoke-ShippedProbe $probe
                        Assert-Equal 2 $result.Code ('intermediate directory swap must exit 2 (output: ' + $result.Text.Trim() + ')')
                        Assert-True ($result.Text -match 'ancestor directory became a reparse point') 'the refusal must name the swapped ancestor directory'
                        Assert-True (-not ($result.Text -match 'APPLIED')) 'no apply may run after a refused ancestor swap'
                        Assert-Equal $targetAcl (Get-AccessSddl (Join-Path $outside 'target.txt')) 'the junction target ACL must be unchanged'
                    }
                    finally {
                        if (Test-Path -LiteralPath $probe) { Remove-Item -LiteralPath $probe -Force }
                    }
                }
                finally {
                    if (Test-Path -LiteralPath $junction) { try { & cmd /c rmdir $junction 2>&1 | Out-Null } catch { } }
                }
            }
            finally {
                foreach ($path in @($pkg, $outside)) {
                    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
                }
            }

            # Leaf swap: the item itself becomes a junction.
            $pkg2 = Join-Path ([System.IO.Path]::GetTempPath()) ('adpi-swap-leaf-' + [guid]::NewGuid().ToString('N'))
            $outside2 = Join-Path ([System.IO.Path]::GetTempPath()) ('adpi-swap-leaf-target-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $pkg2 -Force | Out-Null
            New-Item -ItemType Directory -Path $outside2 -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $pkg2 'victim.txt') -Value 'victim' | Out-Null
            Set-Content -LiteralPath (Join-Path $outside2 'target.txt') -Value 'target' | Out-Null
            try {
                $pkg2Item = Get-Item -LiteralPath $pkg2 -Force
                $victimItem = Get-Item -LiteralPath (Join-Path $pkg2 'victim.txt') -Force
                $fingerprints2 = @{}
                $fingerprints2[$victimItem.FullName] = Get-ObjectFingerprint $victimItem
                $directories2 = @{}
                $directories2[(Get-ComparablePath $pkg2Item.FullName)] = Get-ObjectFingerprint $pkg2Item
                $targetAcl2 = Get-AccessSddl (Join-Path $outside2 'target.txt')

                Remove-Item -LiteralPath $victimItem.FullName -Force
                New-Item -ItemType Junction -Path $victimItem.FullName -Target $outside2 -ErrorAction Stop | Out-Null
                # Replacing the file also moves the parent's write time, so
                # the parent fingerprint is refreshed here to isolate the
                # leaf check: the ancestor is genuine, the item is a link.
                $directories2[(Get-ComparablePath $pkg2Item.FullName)] = Get-ObjectFingerprint (Get-Item -LiteralPath $pkg2Item.FullName -Force)
                try {
                    $probe2 = New-IdentityProbe $victimItem.FullName $pkg2Item.FullName $fingerprints2 $directories2 $true @{}
                    try {
                        $result2 = Invoke-ShippedProbe $probe2
                        Assert-Equal 2 $result2.Code ('leaf junction swap must exit 2 (output: ' + $result2.Text.Trim() + ')')
                        Assert-True ($result2.Text -match 'became a reparse point') 'the refusal must name the swapped-in reparse point'
                        Assert-True (-not ($result2.Text -match 'APPLIED')) 'no apply may run after a refused leaf swap'
                        Assert-Equal $targetAcl2 (Get-AccessSddl (Join-Path $outside2 'target.txt')) 'the leaf junction target ACL must be unchanged'
                    }
                    finally {
                        if (Test-Path -LiteralPath $probe2) { Remove-Item -LiteralPath $probe2 -Force }
                    }
                }
                finally {
                    if (Test-Path -LiteralPath $victimItem.FullName) { try { & cmd /c rmdir $victimItem.FullName 2>&1 | Out-Null } catch { } }
                }
            }
            finally {
                foreach ($path in @($pkg2, $outside2)) {
                    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
                }
            }
        }

        Assert-Case 'an ancestor above PackageDir swapped for a junction is refused before any ACL change' {
            # Replacing a preliminary ancestor (above PackageDir) with a
            # junction redirects every apply below it while the whole
            # in-package chain stays intact, so only the preliminary half of
            # the re-check can see it. The probe applies a DACL once the
            # check lets it through, so an unrefused swap shows up as an
            # APPLIED line and a changed target ACL. Both must stay untouched.
            Invoke-Expression (Get-ShippedHelperText @('Get-ComparablePath', 'Test-UnderPath', 'Get-ObjectFingerprint'))

            $base = Join-Path ([System.IO.Path]::GetTempPath()) ('adpi-above-' + [guid]::NewGuid().ToString('N'))
            $mid = Join-Path $base 'mid'
            $pkg = Join-Path $mid 'pkg'
            New-Item -ItemType Directory -Path $pkg -Force | Out-Null
            $outside = Join-Path ([System.IO.Path]::GetTempPath()) ('adpi-above-target-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path (Join-Path $outside 'pkg') -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $pkg 'victim.txt') -Value 'victim' | Out-Null
            Set-Content -LiteralPath (Join-Path $outside 'pkg\victim.txt') -Value 'outside' | Out-Null
            Set-Content -LiteralPath (Join-Path $outside 'target.txt') -Value 'target' | Out-Null
            try {
                $leafItem = Get-Item -LiteralPath (Join-Path $pkg 'victim.txt') -Force
                $pkgItem = Get-Item -LiteralPath $pkg -Force
                $midItem = Get-Item -LiteralPath $mid -Force
                $fingerprints = @{}
                $fingerprints[$leafItem.FullName] = Get-ObjectFingerprint $leafItem
                $directories = @{}
                $directories[(Get-ComparablePath $pkgItem.FullName)] = Get-ObjectFingerprint $pkgItem
                $prelim = @{}
                $prelim[(Get-ComparablePath $midItem.FullName)] = Get-ObjectFingerprint $midItem
                $targetAcl = Get-AccessSddl (Join-Path $outside 'target.txt')

                Remove-Item -LiteralPath $mid -Recurse -Force
                New-Item -ItemType Junction -Path $mid -Target $outside -ErrorAction Stop | Out-Null
                try {
                    $probe = New-IdentityProbe (Join-Path $mid 'pkg\victim.txt') $pkgItem.FullName $fingerprints $directories $true $prelim
                    try {
                        $result = Invoke-ShippedProbe $probe
                        Assert-Equal 2 $result.Code ('an above-package ancestor swap must exit 2 (output: ' + $result.Text.Trim() + ')')
                        Assert-True ($result.Text -match 'preliminary ancestor directory became a reparse point') 'the refusal must name the swapped preliminary ancestor'
                        Assert-True (-not ($result.Text -match 'APPLIED')) 'no apply may run after a refused preliminary ancestor swap'
                        Assert-Equal $targetAcl (Get-AccessSddl (Join-Path $outside 'target.txt')) 'the junction target ACL must be unchanged'
                    }
                    finally {
                        if (Test-Path -LiteralPath $probe) { Remove-Item -LiteralPath $probe -Force }
                    }
                }
                finally {
                    if (Test-Path -LiteralPath $mid) { try { & cmd /c rmdir $mid 2>&1 | Out-Null } catch { } }
                }
            }
            finally {
                foreach ($path in @($base, $outside)) {
                    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
                }
            }
        }
    }
    Assert-Case 'Fail returns the requested exit code under Stop' {
        $match = [regex]::Match($source, 'function Fail[\s\S]*?\r?\n}')
        Assert-True $match.Success 'cannot extract the Fail function'
        $probeText = '$ErrorActionPreference=''Stop''' + [Environment]::NewLine +
            $match.Value + [Environment]::NewLine +
            'Fail ''unit check'' 7' + [Environment]::NewLine
        $probe = Join-Path ([System.IO.Path]::GetTempPath()) ('adpi-fail-probe-' + [guid]::NewGuid().ToString('N') + '.ps1')
        try {
            [System.IO.File]::WriteAllText($probe, $probeText, [System.Text.Encoding]::ASCII)
            $previous = $ErrorActionPreference
            try {
                # The child writes to stderr; with 'Stop' that would become a
                # terminating error here before $LASTEXITCODE can be read.
                $ErrorActionPreference = 'Continue'
                $output = & powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $probe 2>&1
                $code = $LASTEXITCODE
            }
            finally { $ErrorActionPreference = $previous }
            Assert-Equal 7 $code "Fail exit code (output: $(($output | Out-String).Trim()))"
            Assert-True (($output | Out-String) -match 'unit check') 'Fail must print the message to stderr'
        }
        finally {
            if (Test-Path -LiteralPath $probe) { Remove-Item -LiteralPath $probe -Force }
        }
    }

    Write-Output "protect-window-package checks: $($script:passed) passed, $($script:failed) failed, $($script:skipped) skipped"
    if ($script:failed -gt 0) { exit 1 }
}
finally {
    # Every case builds its fixtures below %TEMP% and removes them; no ACL
    # outside %TEMP% is ever changed and no junction target is deleted.
}
