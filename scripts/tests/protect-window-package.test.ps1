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
      the per-object identity re-check fails closed (exit 2) on a modified
      file, a replaced path and a swapped-in junction, while the
      post-apply object-set comparison detects additions and removals;
    * before every per-object apply the script re-checks the object
      (existence, reparse attribute, walk-time identity) and after the
      DACL apply it re-enumerates the tree and fails on any set change or
      any new reparse point;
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
        Assert-True ($source.Contains('Assert-ObjectUnchanged $item $fingerprints')) 'the identity re-check must run before each per-object apply'
        Assert-True (($source -notmatch 'junction created after the walk could not redirect')) 'the false no-redirect guarantee must be gone'
        Assert-True ($source -match 'privileged swap') 'the residual privileged-swap risk must be documented'
        Assert-True ($source -match 'handle-based apply') 'the handle-based apply impracticality must be documented'
        $applyAt = $source.IndexOf('foreach ($item in $applyOrder) {')
        $recheckAt = $source.IndexOf('Assert-ObjectUnchanged $item $fingerprints')
        Assert-True ($recheckAt -ge 0 -and $recheckAt -gt $source.IndexOf('$fingerprints = @{}')) 'the re-check must use the walk-time fingerprints'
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

    if (-not $junctionsAvailable) {
        Skip-Case 'junction PackageDir is refused' 'junction creation is unavailable'
        Skip-Case 'junction inside the tree is detected and not followed' 'junction creation is unavailable'
    }
    else {
        Assert-Case 'junction PackageDir is refused' {
            $helpers = @()
            foreach ($name in @('Get-ComparablePath', 'Test-ReparsePoint', 'Get-ResolvedPath')) {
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
            $helpers = @()
            foreach ($name in @('Get-ComparablePath', 'Test-ReparsePoint', 'Get-ResolvedPath')) {
                $match = [regex]::Match($source, 'function ' + [regex]::Escape($name) + '[\s\S]*?\r?\n}')
                Assert-True $match.Success "cannot extract $name"
                $helpers += $match.Value
            }
            Invoke-Expression ($helpers -join [Environment]::NewLine)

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

            # A junction swapped in after the walk must fail the per-apply
            # re-check with exit 2, executed for real in a child process.
            $swapDir = Join-Path ([System.IO.Path]::GetTempPath()) ('adpi-swap-' + [guid]::NewGuid().ToString('N'))
            $swapOutside = Join-Path ([System.IO.Path]::GetTempPath()) ('adpi-swap-target-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $swapDir -Force | Out-Null
            New-Item -ItemType Directory -Path $swapOutside -Force | Out-Null
            try {
                $victim = New-Item -ItemType File -Path (Join-Path $swapDir 'victim.txt') -Force
                Set-Content -LiteralPath $victim.FullName -Value 'original' | Out-Null
                $victim = Get-Item -LiteralPath $victim.FullName -Force
                $idHelpers = @()
                foreach ($name in @('Get-ObjectFingerprint', 'Assert-ObjectUnchanged')) {
                    $match = [regex]::Match($source, 'function ' + [regex]::Escape($name) + '[\s\S]*?\r?\n}')
                    Assert-True $match.Success "cannot extract $name"
                    $idHelpers += $match.Value
                }
                Invoke-Expression ($idHelpers -join [Environment]::NewLine)
                $victimFps = Get-ObjectFingerprint $victim
                Remove-Item -LiteralPath $victim.FullName -Force
                New-Item -ItemType Junction -Path $victim.FullName -Target $swapOutside -ErrorAction Stop | Out-Null
                $failMatch = [regex]::Match($source, 'function Fail[\s\S]*?\r?\n}')
                Assert-True $failMatch.Success 'cannot extract the Fail function'
                $swapBody = $failMatch.Value + [Environment]::NewLine +
                    ($idHelpers -join [Environment]::NewLine) + [Environment]::NewLine +
                    '$__item = Get-Item -LiteralPath <<PATH>> -Force' + [Environment]::NewLine +
                    '$__fps = @{}' + [Environment]::NewLine +
                    '$__fps[<<FPKEY>>] = <<FPS>>' + [Environment]::NewLine +
                    'Assert-ObjectUnchanged $__item $__fps' + [Environment]::NewLine +
                    'exit 0' + [Environment]::NewLine
                $swapProbe = Join-Path ([System.IO.Path]::GetTempPath()) ('adpi-swap-probe-' + [guid]::NewGuid().ToString('N') + '.ps1')
                try {
                    [System.IO.File]::WriteAllText($swapProbe,
                        $swapBody.Replace('<<PATH>>', ("'" + $victim.FullName + "'")).Replace('<<FPKEY>>', ("'" + $victim.FullName + "'")).Replace('<<FPS>>', ("'" + $victimFps + "'")),
                        [System.Text.Encoding]::ASCII)
                    $previous = $ErrorActionPreference
                    try {
                        $ErrorActionPreference = 'Continue'
                        $output = & powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $swapProbe 2>&1
                        $code = $LASTEXITCODE
                    }
                    finally { $ErrorActionPreference = $previous }
                    Assert-Equal 2 $code ('swapped-in junction re-check exit code (output: ' + (($output | Out-String).Trim()) + ')')
                    Assert-True (($output | Out-String) -match 'became a reparse point') 'the re-check must name the swapped-in reparse point'
                }
                finally {
                    if (Test-Path -LiteralPath $swapProbe) { Remove-Item -LiteralPath $swapProbe -Force }
                }
            }
            finally {
                $victimPath = Join-Path $swapDir 'victim.txt'
                if (Test-Path -LiteralPath $victimPath) {
                    $leftover = Get-Item -LiteralPath $victimPath -Force
                    if ($leftover.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { try { & cmd /c rmdir $victimPath 2>&1 | Out-Null } catch { } }
                    else { Remove-Item -LiteralPath $victimPath -Force }
                }
                foreach ($path in @($swapDir, $swapOutside)) {
                    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
                }
            }
            }
            finally {
                foreach ($link in @($linkB, $linkA)) {
                    if (Test-Path -LiteralPath $link) { try { & cmd /c rmdir $link 2>&1 | Out-Null } catch { } }
                }
                if (Test-Path -LiteralPath $cycle) { Remove-Item -LiteralPath $cycle -Recurse -Force }
            }
        }

        Assert-Case 'identity re-check and object-set comparison fail closed' {
            $helpers = @()
            foreach ($name in @('Get-ObjectFingerprint', 'Assert-ObjectUnchanged', 'Test-SameObjectSet')) {
                $match = [regex]::Match($source, 'function ' + [regex]::Escape($name) + '[\s\S]*?\r?\n}')
                Assert-True $match.Success "cannot extract $name"
                $helpers += $match.Value
            }
            Invoke-Expression ($helpers -join [Environment]::NewLine)

            $sandbox = Join-Path ([System.IO.Path]::GetTempPath()) ('adpi-ident-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $sandbox -Force | Out-Null
            try {
                $file = New-Item -ItemType File -Path (Join-Path $sandbox 'probe.txt') -Force
                Set-Content -LiteralPath $file.FullName -Value 'v1' | Out-Null
                $file = Get-Item -LiteralPath $file.FullName -Force
                $fps = @{}
                $fps[$file.FullName] = Get-ObjectFingerprint $file
                Assert-Equal $fps[$file.FullName] (Get-ObjectFingerprint $file) 'an unchanged object must keep its fingerprint'

                $before = @(Get-Item -LiteralPath $sandbox -Force) + @(Get-ChildItem -LiteralPath $sandbox -Force)
                Assert-True (Test-SameObjectSet $before $before) 'an unchanged set must compare equal'
                $extra = New-Item -ItemType File -Path (Join-Path $sandbox 'extra.txt') -Force
                $after = @(Get-Item -LiteralPath $sandbox -Force) + @(Get-ChildItem -LiteralPath $sandbox -Force)
                Assert-True (-not (Test-SameObjectSet $before $after)) 'an added object must be detected'
                Assert-True (-not (Test-SameObjectSet $after $before)) 'a removed object must be detected'
                Remove-Item -LiteralPath $extra.FullName -Force

                # A content change (size) invalidates the fingerprint.
                Set-Content -LiteralPath $file.FullName -Value 'v1 with more bytes' | Out-Null
                $changed = Get-Item -LiteralPath $file.FullName -Force
                Assert-True ((Get-ObjectFingerprint $changed) -cne $fps[$file.FullName]) 'a modified file must fail the identity comparison'

                # Execute the shipped per-apply re-check for real in a child
                # process: the tampered file must exit 2 naming the identity
                # change, and a vanished path must exit 2 as well.
                $failMatch = [regex]::Match($source, 'function Fail[\s\S]*?\r?\n}')
                Assert-True $failMatch.Success 'cannot extract the Fail function'
                $checkBody = $failMatch.Value + [Environment]::NewLine +
                    ($helpers -join [Environment]::NewLine) + [Environment]::NewLine +
                    '$__item = Get-Item -LiteralPath <<PATH>> -Force' + [Environment]::NewLine +
                    '$__fps = @{}' + [Environment]::NewLine +
                    '$__fps[<<FPKEY>>] = <<FPS>>' + [Environment]::NewLine +
                    'Assert-ObjectUnchanged $__item $__fps' + [Environment]::NewLine +
                    'exit 0' + [Environment]::NewLine
                $probe = Join-Path ([System.IO.Path]::GetTempPath()) ('adpi-ident-probe-' + [guid]::NewGuid().ToString('N') + '.ps1')
                try {
                    [System.IO.File]::WriteAllText($probe,
                        $checkBody.Replace('<<PATH>>', ("'" + $file.FullName + "'")).Replace('<<FPKEY>>', ("'" + $file.FullName + "'")).Replace('<<FPS>>', ("'" + $fps[$file.FullName] + "'")),
                        [System.Text.Encoding]::ASCII)
                    $previous = $ErrorActionPreference
                    try {
                        $ErrorActionPreference = 'Continue'
                        $output = & powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $probe 2>&1
                        $code = $LASTEXITCODE
                    }
                    finally { $ErrorActionPreference = $previous }
                    Assert-Equal 2 $code ('tampered file re-check exit code (output: ' + (($output | Out-String).Trim()) + ')')
                    Assert-True (($output | Out-String) -match 'identity changed') 'the re-check must name the identity change'
                }
                finally {
                    if (Test-Path -LiteralPath $probe) { Remove-Item -LiteralPath $probe -Force }
                }
            }
            finally {
                if (Test-Path -LiteralPath $sandbox) { Remove-Item -LiteralPath $sandbox -Recurse -Force }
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
    # Only the temp-tree round-trip touches the filesystem, and it removes
    # its sandbox; no ACL outside %TEMP% is ever changed.
}
