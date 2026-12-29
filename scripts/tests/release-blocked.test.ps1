#Requires -Version 5.1
<#
.SYNOPSIS
Static contract test for the packaging policy and the generated
release-blocked.txt wording in scripts/release.ps1.

.DESCRIPTION
The test parses scripts/release.ps1 with the PowerShell AST and reads the
literal assignments that drive packaging and the blocked notice:

  * allowedBinaries - the only executable names that may reach dist;
  * configNames     - the flat configuration assets;
  * blockedLines    - the notice written to dist/<version>/release-blocked.txt.

It then fails when

  * the allowed artifact set no longer contains both adpi-cli.exe and
    adpi-service.exe, or when the asset set is not derived from cargo
    compiler-artifact messages;
  * the blocked notice claims that the service binary is not a build target or
    that only the CLI and configs ship;
  * the notice repeats stale claims that the installer is missing, WinDivert
    installer wiring is pending, or the LGPL notice/source offer is not shipped;
  * one of the still-open gates (publication, unsigned attestation,
    signing/publication with the pinned P-256 key, clean-machine admin/live
    driver, loopback/runtime/soak at final HEAD, manual publication with HTTPS
    transport and pinned P-256 trust) disappears from the notice, or the
    removed official-downloader claim reappears.

No build and no release are performed; only the shipped script is inspected.
#>
$ErrorActionPreference = 'Stop'

$releaseScript = Join-Path (Split-Path -Parent $PSScriptRoot) 'release.ps1'
if (-not (Test-Path -LiteralPath $releaseScript -PathType Leaf)) {
    throw "release script not found: $releaseScript"
}

$script:passed = 0
$script:failed = 0

$tokens = $null
$parseErrors = $null
$script:ast = [System.Management.Automation.Language.Parser]::ParseFile($releaseScript, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors -and $parseErrors.Count -gt 0) {
    throw "release.ps1 does not parse: $((@($parseErrors) | ForEach-Object { $_.Message }) -join '; ')"
}

function Get-LiteralText($Node) {
    if ($Node -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
        return $Node.Value
    }
    if ($Node -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
        $text = $Node.Value
        for ($i = 0; $i -lt $Node.NestedExpressions.Count; $i++) {
            $text = $text.Replace('{' + $i + '}', $Node.NestedExpressions[$i].Extent.Text)
        }
        return $text
    }
    throw "expected a string literal, found: $($Node.Extent.Text)"
}

function Get-Assignment($Name) {
    $variable = '$' + $Name
    $assignments = @($script:ast.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
            $node.Left.Extent.Text -ceq $variable
    }, $true))
    if ($assignments.Count -ne 1) {
        throw "expected exactly one assignment to $variable, found $($assignments.Count)"
    }
    return $assignments[0]
}

function Get-AssignedStringArray([string]$Name) {
    $assignment = Get-Assignment $Name
    $arrays = @($assignment.Right.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.ArrayLiteralAst] -and $node.Elements.Count -gt 0
    }, $true))
    if ($arrays.Count -ne 1) {
        throw "expected the assignment to $Name to hold one literal array, found $($arrays.Count)"
    }
    return @($arrays[0].Elements | ForEach-Object { Get-LiteralText $_ })
}

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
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

$allowedBinaries = @(Get-AssignedStringArray 'allowedBinaries')
$configNames = @(Get-AssignedStringArray 'configNames')
$blockedLines = @(Get-AssignedStringArray 'blockedLines')
$blockedText = $blockedLines -join [Environment]::NewLine
$sourceText = $script:ast.Extent.Text

Assert-Case 'release.ps1 parses and exposes the packaging policy' {
    Assert-True ($allowedBinaries.Count -gt 0) 'allowedBinaries must not be empty'
    Assert-True ($configNames.Count -gt 0) 'configNames must not be empty'
    Assert-True ($blockedLines.Count -gt 0) 'blockedLines must not be empty'
}

Assert-Case 'allowed binaries are exactly the two release executables' {
    $expected = @('adpi-cli.exe', 'adpi-service.exe')
    Assert-True ($allowedBinaries.Count -eq 2) "expected 2 allowed binaries, found: $($allowedBinaries -join ', ')"
    foreach ($name in $expected) {
        Assert-True ($allowedBinaries -ccontains $name) "allowed binaries must include $name; found: $($allowedBinaries -join ', ')"
    }
    foreach ($name in $allowedBinaries) {
        Assert-True ($expected -ccontains $name) "unexpected allowed binary: $name"
    }
}

Assert-Case 'config assets are the three flat names' {
    $expected = @('service.toml', 'domains.toml', 'strategies.toml')
    foreach ($name in $expected) {
        Assert-True ($configNames -ccontains $name) "config assets must include $name; found: $($configNames -join ', ')"
    }
    Assert-True ($configNames.Count -eq $expected.Count) "expected 3 config assets, found: $($configNames -join ', ')"
}

Assert-Case 'release build names only the two packaged crates' {
    $cargoArguments = (Get-Assignment 'cargoArguments').Extent.Text
    Assert-True ($cargoArguments -match "'-p',\s*'adpi-cli'") 'the release build must explicitly select adpi-cli'
    Assert-True ($cargoArguments -match "'-p',\s*'adpi-service'") 'the release build must explicitly select adpi-service'
    Assert-True ($cargoArguments -notmatch '--workspace') 'a new workspace member must not silently enter the release build'
    Assert-True (-not ($allowedBinaries -ccontains 'adpi-window.exe')) 'adpi-window is a test orchestrator, not a release artifact'
    Assert-True (-not ($allowedBinaries -ccontains 'adpi-window-grandchild.exe')) 'the grandchild helper is a test-only artifact'
}

Assert-Case 'asset set comes from cargo compiler-artifact messages' {
    Assert-True ($sourceText -match '--message-format=json') 'release.ps1 must build with --message-format=json'
    Assert-True ($sourceText -match "reason -cne 'compiler-artifact'") 'release.ps1 must filter compiler-artifact messages'
    $expectedText = (Get-Assignment 'expectedBinaries').Extent.Text
    Assert-True ($expectedText -match '\$builtExecutables') 'expected binaries must come from the parsed build messages'
    Assert-True ($expectedText -match '\$allowedBinaries') 'expected binaries must be constrained by the allowed binary set'
    $binariesText = (Get-Assignment 'binaries').Extent.Text
    Assert-True ($binariesText -match '\$expectedBinaries') 'packaged binaries must come from the expected (built) set'
}

Assert-Case 'blocked notice does not claim the service binary is missing' {
    $stalePatterns = @(
        'not a built target',
        'not a bin target',
        'is not a bin',
        'bin target yet',
        'bin-\u0446\u0435\u043b\u044c',
        'configs only',
        'and configs',
        'only adpi-cli\.exe',
        'adpi-cli\.exe and configs',
        '\u043d\u0435 \u043f\u043e\u0441\u0442\u0430\u0432\u043b\u044f\u0435\u0442\u0441\u044f',
        '\u043d\u0435 \u0443\u043f\u0430\u043a\u043e\u0432\u0430\u043d',
        '\u043d\u0435 \u0441\u043e\u0431\u0438\u0440\u0430\u0435\u0442\u0441\u044f'
    )
    foreach ($pattern in $stalePatterns) {
        Assert-True (-not ($blockedText -match $pattern)) "blocked notice still contains a claim matching '$pattern': $blockedText"
    }
}

Assert-Case 'blocked notice names both permitted executables' {
    foreach ($name in @('adpi-cli.exe', 'adpi-service.exe')) {
        Assert-True ($blockedText -match [regex]::Escape($name)) "blocked notice must name $name as a permitted artifact"
    }
}

Assert-Case 'blocked notice drops the stale installer and licence claims' {
    $staleClaims = @(
        'installer is not implemented',
        'installer wiring is pending',
        'source offer for WinDivert are not shipped',
        'LGPL notice and source offer for WinDivert are not shipped'
    )
    foreach ($claim in $staleClaims) {
        Assert-True (-not ($blockedText -match [regex]::Escape($claim))) "blocked notice still repeats the stale claim '$claim': $blockedText"
    }
}

Assert-Case 'blocked notice keeps every open gate' {
    $gates = [ordered]@{
        'publication disabled' = 'Publication is disabled'
        'unsigned attestation' = 'UNSIGNED: release.json carries the placeholder attestation signature'
        'manual signing with pinned P-256 key' = 'signing is a manual owner step (scripts/release-sign.ps1) with the pinned P-256 key'
        'clean-machine admin/live driver' = 'clean-machine admin install/uninstall and live driver gates have not run on a real service'
        'loopback/runtime/soak at final HEAD' = 'loopback self-test, queue overflow and runtime/soak gates (soak at final HEAD) have not run'
        'manual publication with HTTPS/P-256 trust' = 'publication is manual; the HTTPS transport and the pinned P-256 trust are implemented in the client'
    }
    foreach ($gate in $gates.Keys) {
        Assert-True ($blockedText -match [regex]::Escape($gates[$gate])) "blocked notice must keep the $gate gate"
    }
    Assert-True (-not ($blockedText -match [regex]::Escape('official WinDivert package downloader is not implemented'))) 'blocked notice must not repeat the removed official-downloader claim'
    Assert-True (-not ($blockedText -match [regex]::Escape('downloader'))) 'blocked notice must not keep any downloader gate line'
    # signing/publication, clean-machine admin/live, loopback/runtime/soak, manual publication/HTTPS.
    $blockedCount = @($blockedLines | Where-Object { $_ -match '^BLOCKED:' }).Count
    Assert-True ($blockedCount -eq 4) "expected exactly 4 BLOCKED lines, found $blockedCount"
}

Assert-Case 'the WinDivert verifier script is a packaged manifest asset' {
    Assert-True ($sourceText -match 'verify-windivert-package\.ps1') 'release.ps1 must name the verifier script'
    Assert-True ($sourceText -match '\$verifierName') 'the verifier name must be used in the asset set'
    Assert-True ($sourceText -match 'Copy-Item -LiteralPath \$verifierSource') 'release.ps1 must copy the verifier into the package'
    Assert-True ($blockedText -match 'verify-windivert-package\.ps1') 'the blocked notice must describe the verifier asset'
}

Assert-Case 'non-packaged executables warn instead of failing the build' {
    Assert-True ($sourceText -notmatch 'Unexpected release binaries') 'non-packaged executables (for example adpi-window.exe from a prior workspace build) must not fail packaging'
    Assert-True ($sourceText -match 'Write-Warning') 'non-packaged executables left in the release dir must warn'
    Assert-True ($sourceText -match 'Ignoring non-packaged executable') 'the warning must name the ignored executable'
    Assert-True ($sourceText -match 'Stale build output') 'stale copies of the packaged names must still fail hard'
}

Assert-Case 'setup payload builds and bundles adpi-gui.exe separately from release.json' {
    Assert-True ($sourceText -match "'-p',\s*'adpi-gui'") 'release.ps1 must explicitly build adpi-gui for the setup payload'
    Assert-True ($sourceText -match '''adpi-gui\.exe''\s*=\s*\$guiSource') 'release.ps1 must add adpi-gui.exe to $extraPayload'
    Assert-True (-not ($allowedBinaries -ccontains 'adpi-gui.exe')) 'adpi-gui.exe must stay outside release.json allowedBinaries'
}

Write-Output "release blocked-notice tests: $($script:passed) passed, $($script:failed) failed"
if ($script:failed -gt 0) {
    exit 1
}
