#Requires -Version 5.1
<#
.SYNOPSIS
  Static and in-memory unit checks for scripts/protect-window-package.ps1.

.DESCRIPTION
  The protection script is never executed: it changes ACLs and needs an
  elevated shell. These checks only parse its source, inspect the source
  text, and build security descriptors in memory.

    * the protection script parses with zero errors;
    * no raw SDDL string comparison or localized owner-name comparison
      survives; the owner is read as a SID and only the Access section from
      the same .NET API is compared;
    * the icacls owner change has no /C switch, and every object's owner is
      checked by SID before any DACL is applied;
    * dangerous targets and an incomplete layout are refused, ancestors are
      checked, and the journal prints verifier SHA-256 plus readback;
    * canonicalization: a descriptor built from the declared SDDL with
      SetSecurityDescriptorSddlForm has owner SID S-1-5-32-544; its Access
      section differs from the raw SDDL string (a raw comparison could
      never pass), is stable across builds, equals the Access section of a
      descriptor to which the same SDDL was applied, respects the concrete
      descriptor type (FileSecurity drops OICI), and detects a DACL change;
    * Fail returns the requested exit code under ErrorActionPreference
      'Stop' (verified in a child PowerShell process).

  No elevation, ACL mutation, driver, service or network operation.
#>
$ErrorActionPreference = 'Stop'

$scriptRoot = Split-Path -Parent $PSScriptRoot
$target = Join-Path $scriptRoot 'protect-window-package.ps1'
if (-not (Test-Path -LiteralPath $target -PathType Leaf)) {
    throw "protection script not found: $target"
}

$script:passed = 0
$script:failed = 0

function Assert-Equal($Expected, $Actual, [string]$Message) {
    if ($Expected -cne $Actual) {
        throw "$Message (expected '$Expected', got '$Actual')"
    }
}

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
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
        Assert-True ($source -notmatch '\$acl\.Owner') 'localized $acl.Owner is still used'
        Assert-True ($source -notmatch '\$ExpectedOwner\b') 'localized $ExpectedOwner is still used'
        Assert-True ($source -match 'GetOwner\(\[System\.Security\.Principal\.SecurityIdentifier\]\)') 'owner must be read as a SID'
        Assert-True ($source -match 'AccessControlSections\]::Access') 'only the Access section may be compared'
        Assert-True ($source -match 'SetSecurityDescriptorSddlForm\(\$Sddl\)') 'expectation must be built by the same .NET API'
    }

    Assert-Case 'icacls owner change is strict and owner is checked before DACL' {
        Assert-True ($source -notmatch '/setowner[^\r\n]*/C') 'icacls /setowner must not use /C'
        Assert-True ($source.Contains('/setowner $IcaclsAdministratorsSid /T /Q')) 'expected strict icacls owner command is missing'
        Assert-True ($source.Contains('2. Verify the owner of every object by SID before touching any DACL.')) 'per-object owner verification before DACL is missing'
        Assert-True ($source -match 'LASTEXITCODE -ne 0') 'icacls exit code must be checked'
    }

    Assert-Case 'dangerous targets, layout, ancestors and journal guards are present' {
        Assert-True ($source.Contains('refusing a drive root as PackageDir')) 'drive-root refusal is missing'
        Assert-True ($source.Contains('refusing a product root as PackageDir')) 'product-root refusal is missing'
        Assert-True ($source.Contains('refusing the repository checkout as PackageDir')) 'repo-root refusal is missing'
        Assert-True ($source.Contains('incomplete package layout, missing:')) 'package layout check is missing'
        Assert-True ($source.Contains('which is not one of')) 'ancestor owner refusal is missing'
        Assert-True ($source.Contains('/setowner ')) 'exact icacls repair command is missing'
        Assert-True ($source.Contains('sha256=')) 'verifier SHA-256 journal line is missing'
        Assert-True ($source.Contains('readback ')) 'observed SDDL readback journal line is missing'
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

    Assert-Case 'shipped helpers verify an applied descriptor by SID and Access section' {
        $ownerHelper = [regex]::Match($source, 'function Get-OwnerSid[\s\S]*?\r?\n}')
        $accessHelper = [regex]::Match($source, 'function Get-ExpectedAccess[\s\S]*?\r?\n}')
        Assert-True $ownerHelper.Success 'cannot extract Get-OwnerSid'
        Assert-True $accessHelper.Success 'cannot extract Get-ExpectedAccess'
        Invoke-Expression ($ownerHelper.Value + [Environment]::NewLine + $accessHelper.Value)

        $sddlMatch = [regex]::Match($source, '^\$PackageSddl\s*=\s*''([^'']+)''', [System.Text.RegularExpressions.RegexOptions]::Multiline)
        $declared = $sddlMatch.Groups[1].Value
        foreach ($typeName in @('System.Security.AccessControl.DirectorySecurity', 'System.Security.AccessControl.FileSecurity')) {
            $applied = New-Object $typeName
            $applied.SetSecurityDescriptorSddlForm($declared)
            $expectedAccess = Get-ExpectedAccess $declared $applied.GetType()
            $actualAccess = $applied.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
            Assert-Equal $expectedAccess $actualAccess "shipped expectation must match the applied Access section for $typeName"
            Assert-Equal 'S-1-5-32-544' (Get-OwnerSid $applied) "shipped owner SID helper for $typeName"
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

    Write-Output "protect-window-package checks: $($script:passed) passed, $($script:failed) failed"
    if ($script:failed -gt 0) { exit 1 }
}
finally {
    # No filesystem or ACL fixture is created by these checks.
}
