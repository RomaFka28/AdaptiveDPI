#Requires -Version 5.1
<#
.SYNOPSIS
Local tests for scripts/collect-diag.ps1.

.DESCRIPTION
Exercises the sanitizer fixtures and the bundle writer without calling a real
CLI or touching the system. The bundle case replaces Invoke-CapturedProcess with
a recording stub, so it verifies section wiring, stable IPv4/IPv6 pseudonyms,
path/token masking, JSON output and failure recording. Neither the service nor
WinDivert, the network, or any real log file is touched.
#>
$ErrorActionPreference = 'Stop'

$scriptRoot = Split-Path -Parent $PSScriptRoot
$collectorScript = Join-Path $scriptRoot 'collect-diag.ps1'
if (-not (Test-Path -LiteralPath $collectorScript -PathType Leaf)) {
    throw "collector script not found: $collectorScript"
}

$script:passed = 0
$script:failed = 0
$script:tempRoots = New-Object 'System.Collections.Generic.List[string]'

function New-TestRoot {
    $base = Join-Path ([IO.Path]::GetTempPath()) 'opencode'
    if (-not (Test-Path -LiteralPath $base -PathType Container)) {
        New-Item -ItemType Directory -Path $base -Force | Out-Null
    }
    $root = Join-Path $base ('adpi-collect-diag-test-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $root | Out-Null
    $script:tempRoots.Add($root)
    return $root
}

function New-CaptureResult {
    param(
        $ExitCode,
        [string]$StdOut = '',
        [string]$StdErr = '',
        [string]$ErrorCode = $null
    )
    return [pscustomobject]@{
        exit_code = $ExitCode
        stdout    = $StdOut
        stderr    = $StdErr
        error     = $ErrorCode
    }
}

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

function Assert-Equal($Expected, $Actual, [string]$Message) {
    if ($Expected -cne $Actual) {
        throw "$Message (expected '$Expected', got '$Actual')"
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

try {
    Assert-Case 'built-in -SelfTest fixtures pass' {
        . $collectorScript
        $ok = Invoke-CollectDiagSelfTest
        Assert-True ($ok -eq $true) 'collect-diag -SelfTest must pass'
    }

    Assert-Case 'IPv4/IPv6 pseudo values stay stable and non-IP numbers survive' {
        . $collectorScript
        Reset-IpPseudonymMap
        $first = Protect-DiagnosticText 'peer=203.0.113.10 alt=198.51.100.7 v6=2001:db8::1 version=1.2.0 at 2026-12-28T12:34:56Z clock=12:34:56'
        $second = Protect-DiagnosticText 'same=203.0.113.10 full=2001:db8:0:0:0:0:0:1'

        Assert-True (-not $first.Contains('203.0.113.10')) 'IPv4 must be removed'
        Assert-True (-not $first.Contains('198.51.100.7')) 'second IPv4 must be removed'
        Assert-True (-not $first.Contains('2001:db8')) 'IPv6 must be removed'
        Assert-True ($first.Contains('<IP-1>')) 'first IPv4 must become <IP-1>'
        Assert-True ($first.Contains('<IP-2>')) 'second IPv4 must become <IP-2>'
        Assert-True ($first.Contains('<IP-3>')) 'IPv6 must become <IP-3>'
        Assert-True ($first.Contains('version=1.2.0')) 'version 1.2.0 must survive'
        Assert-True ($first.Contains('2026-12-28T12:34:56Z')) 'ISO timestamp must survive'
        Assert-True ($first.Contains('clock=12:34:56')) 'clock time must survive'
        Assert-True ($second.Contains('<IP-1>')) 'repeated IPv4 must keep its alias'
        Assert-True ($second.Contains('<IP-4>')) 'full IPv6 must get the next alias'
        Assert-True (-not $second.Contains('2001:db8')) 'full IPv6 must be removed'
    }

    Assert-Case 'loopback, multicast and link-local addresses stay readable and do not consume aliases' {
        . $collectorScript
        Reset-IpPseudonymMap
        $fixture = '127.0.0.1 [::1]:10808 any=0.0.0.0 v6any=:: mcast=224.0.0.251 ff02::fb ll=169.254.10.20 fe80::1%12 global=203.0.113.10'
        $out = Protect-DiagnosticText $fixture

        Assert-True ($out.Contains('127.0.0.1 [::1]:10808')) 'loopback endpoints must stay readable'
        Assert-True ($out.Contains('any=0.0.0.0')) 'unspecified IPv4 must stay readable'
        Assert-True ($out.Contains('v6any=::')) 'unspecified IPv6 must stay readable'
        Assert-True ($out.Contains('mcast=224.0.0.251 ff02::fb')) 'multicast addresses must stay readable'
        Assert-True ($out.Contains('ll=169.254.10.20 fe80::1%12')) 'link-local addresses must stay readable'
        Assert-True ($out.Contains('global=<IP-1>')) 'first global address must still get <IP-1>'
        Assert-True (-not $out.Contains('203.0.113.10')) 'global address must be masked'
        Assert-True ((Protect-DiagnosticText $out) -ceq $out) 'masking must be idempotent'
    }

    Assert-Case 'URL credentials and UNC paths are masked without hiding trailing text' {
        . $collectorScript
        Reset-IpPseudonymMap
        $out = Protect-DiagnosticText 'url=https://user:pass@example.test/share/path?x=1 unc=\\fileserver\teamshare\Users\Alice\AppData\Roaming\AdaptiveDPI ext=\\?\C:\Users\Alice\AppData'

        Assert-True (-not $out.Contains('user:pass')) 'URL userinfo must be removed'
        Assert-True ($out.Contains('url=https://<REDACTED>@example.test/share/path?x=1')) 'URL scheme, host and path must stay'
        Assert-True (-not $out.Contains('fileserver')) 'UNC server must be removed'
        Assert-True (-not $out.Contains('teamshare')) 'UNC share must be removed'
        Assert-True (-not $out.Contains('Alice')) 'UNC and extended-path user name must be removed'
        Assert-True ($out.Contains('unc=\\<host>\<share>\Users\<user>\AppData\Roaming\AdaptiveDPI')) 'UNC trailing path must stay'
        Assert-True ($out.Contains('ext=\\?\C:\Users\<user>\AppData')) 'extended-length prefix must stay readable'
        Assert-True ((Protect-DiagnosticText $out) -ceq $out) 'masking must be idempotent'

        $jsonPath = Protect-DiagnosticText '{"path":"C:\\Users\\Alice\\AppData"}'
        Assert-True ($jsonPath.Contains('C:\\Users\\<user>\\AppData')) 'JSON-escaped doubled separators must keep their structure'
        Assert-True (-not $jsonPath.Contains('Alice')) 'JSON-escaped user name must be removed'
    }

    Assert-Case 'user profile paths are masked without hiding trailing text' {
        . $collectorScript
        Reset-IpPseudonymMap
        $out = Protect-DiagnosticText 'C:\Users\Alice\AppData\Roaming\AdaptiveDPI C:/Users/Bob/AppData /Users/carol/Library/Application Support/AdaptiveDPI %USERPROFILE%\Downloads'

        Assert-True (-not $out.Contains('Alice')) 'Windows user name must be removed'
        Assert-True (-not $out.Contains('Bob')) 'forward-slash Windows user name must be removed'
        Assert-True (-not $out.Contains('carol')) 'macOS user name must be removed'
        Assert-True (-not $out.Contains('%USERPROFILE%')) 'USERPROFILE token must be removed'
        Assert-True ($out.Contains('C:\Users\<user>\AppData\Roaming\AdaptiveDPI')) 'Windows path must keep its suffix'
        Assert-True ($out.Contains('C:/Users/<user>/AppData')) 'forward-slash Windows path must keep its separator'
        Assert-True ($out.Contains('/Users/<user>/Library/Application Support/AdaptiveDPI')) 'macOS path must keep its suffix'
        Assert-True ($out.Contains('<user>\Downloads')) 'USERPROFILE suffix must remain'
    }

    Assert-Case 'tokens, headers and JSON secrets are redacted idempotently' {
        . $collectorScript
        Reset-IpPseudonymMap
        $fixture = @'
Authorization: Bearer abc.DEF-123_456
Proxy-Authorization: Basic dXNlcjpwYXNz
curl -H "Authorization: Bearer inline-token-789"
scheme Bearer standaloneToken123
{"access_token":"jwt-secret-value","refresh_token":"refresh-secret-value"}
{"password":"json-password-value"}
url https://example.test/path?token=topsecret123&x=1
client_secret=client-secret-value
ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789
Basic information should stay intact
'@
        $out = Protect-DiagnosticText $fixture

        foreach ($secret in @('abc.DEF-123_456', 'dXNlcjpwYXNz', 'inline-token-789', 'standaloneToken123', 'jwt-secret-value', 'refresh-secret-value', 'json-password-value', 'topsecret123', 'client-secret-value', 'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789')) {
            Assert-True (-not $out.Contains($secret)) "secret must be removed: $secret"
        }
        Assert-True ($out.Contains('Authorization: <REDACTED>')) 'header value must be redacted'
        Assert-True ($out.Contains('curl -H "Authorization: <REDACTED>"')) 'inline authorization must keep its closing quote'
        Assert-True ($out.Contains('"access_token":"<REDACTED>"')) 'JSON access_token must be redacted'
        Assert-True ($out.Contains('"password":"<REDACTED>"')) 'JSON password must be redacted'
        Assert-True ($out.Contains('token=<REDACTED>&x=1')) 'query token must be redacted'
        Assert-True ($out.Contains('client_secret=<REDACTED>')) 'client_secret must be redacted'
        Assert-True ($out.Contains('Basic information should stay intact')) 'ordinary prose must not be redacted'
        Assert-True ((Protect-DiagnosticText $out) -ceq $out) 'masking must be idempotent'
    }

    Assert-Case 'bundle records all sections, masks values and survives CLI failures' {
        $root = New-TestRoot
        . $collectorScript
        $global:collectDiagCalls = New-Object 'System.Collections.Generic.List[string]'
        $global:collectDiagFail = $false
        function Invoke-CapturedProcess {
            param([string]$FilePath, [string]$Arguments = '', [int]$TimeoutMs = 30000)
            $global:collectDiagCalls.Add($Arguments) | Out-Null
            if ($global:collectDiagFail) {
                return (New-CaptureResult -ErrorCode 'cli_missing')
            }
            if ($Arguments -like '*Invoke-AdaptiveDPIDoctor.ps1*') {
                return (New-CaptureResult -ExitCode 0 -StdOut '{"outcome":"ok","path":"C:\\Users\\Alice\\AppData\\Roaming","unc":"\\\\fileserver\\teamshare\\Users\\Alice\\AppData","peer":"203.0.113.10","note":"Authorization: Bearer doctor-secret-token-1","version":"1.2.0"}')
            }
            if ($Arguments -eq 'status --json') {
                return (New-CaptureResult -ExitCode 0 -StdOut '{"state":"running","pipeline":"attached","peer":"203.0.113.10","ipv6":"2001:db8::1","version":"1.2.0","domains":["youtube.com","example.com"]}')
            }
            if ($Arguments -eq 'doctor --local --json') {
                return (New-CaptureResult -ExitCode 1 -StdOut '{"verdict":"degraded","service":{"state":"running"}}')
            }
            if ($Arguments -eq 'diagnose --suite --json') {
                return (New-CaptureResult -ExitCode 0 -StdOut '{"schema_version":1,"service":{"state":"running"},"entries":[{"domain":"example.com","verdict":"ok"},{"domain":"youtube.com","verdict":"tls_failed"},{"domain":"discord.com","verdict":"tcp_refused"}],"summary":{"total":3,"ok":1,"failed":2,"likely_blocked":1,"blocked":1,"inconclusive":0,"control_ok":true,"headline":"ok"}}')
            }
            if ($Arguments -eq 'log-tail 200 --json') {
                return (New-CaptureResult -ExitCode 0 -StdOut '{"stored":1,"lines":[{"line":"token=tail-secret-token"}]}')
            }
            return (New-CaptureResult -ExitCode 2 -StdErr ('unexpected arguments: ' + $Arguments))
        }

        $textFile = Join-Path $root 'diag.txt'
        $written = Invoke-CollectDiagBundle -InstallRoot $root -DataRoot $root -LogLines 200 -OutFile $textFile -Json:$false
        Assert-Equal $textFile $written 'the requested text path must be returned'
        Assert-Equal 5 $global:collectDiagCalls.Count 'all five diagnostics calls must run'
        Assert-True ($global:collectDiagCalls -contains 'status --json') 'status --json must be called'
        Assert-True ($global:collectDiagCalls -contains 'doctor --local --json') 'doctor --local --json must be called'
        Assert-True ($global:collectDiagCalls -contains 'diagnose --suite --json') 'diagnose --suite --json must be called'
        Assert-True ($global:collectDiagCalls -contains 'log-tail 200 --json') 'log-tail 200 --json must be called'
        Assert-True ([bool]($global:collectDiagCalls | Where-Object { $_ -like '*Invoke-AdaptiveDPIDoctor.ps1*' })) 'the doctor wrapper must be called'

        $text = [IO.File]::ReadAllText($textFile)
        Assert-True ($text.Contains('AdaptiveDPI diagnostic bundle (sanitized)')) 'text bundle must carry its header'
        Assert-True ($text.Contains('=== doctor report (tools/doctor -Json) ===')) 'doctor section must exist'
        Assert-True ($text.Contains('=== status --json ===')) 'status section must exist'
        Assert-True ($text.Contains('=== doctor --local --json ===')) 'doctor --local section must exist'
        Assert-True ($text.Contains('=== diagnose --suite --json ===')) 'diagnose --suite section must exist'
        Assert-True ($text.Contains('=== log-tail 200 --json ===')) 'log-tail section must exist'
        Assert-True ($text.Contains('exit_code: 1')) 'non-zero doctor exit code must be kept'
        Assert-True ($text.Contains('<IP-1>')) 'IPv4 must be pseudonymized in the bundle'
        Assert-True (([regex]::Matches($text, [regex]::Escape('<IP-1>'))).Count -ge 2) 'the same IPv4 must share one alias across sections'
        Assert-True ($text.Contains('<IP-2>')) 'IPv6 must be pseudonymized in the bundle'
        Assert-True ($text.Contains('1.2.0')) 'the application version must survive in the bundle'
        Assert-True (-not $text.Contains('203.0.113.10')) 'raw IPv4 must not reach the bundle'
        Assert-True (-not $text.Contains('2001:db8')) 'raw IPv6 must not reach the bundle'
        Assert-True (-not $text.Contains('Alice')) 'raw user name must not reach the bundle'
        Assert-True (-not $text.Contains('doctor-secret-token-1')) 'raw doctor token must not reach the bundle'
        Assert-True (-not $text.Contains('tail-secret-token')) 'raw log token must not reach the bundle'
        Assert-True (-not $text.Contains('fileserver')) 'raw UNC server must not reach the bundle'
        Assert-True (-not $text.Contains('teamshare')) 'raw UNC share must not reach the bundle'
        Assert-True ($text.Contains('\\\\<host>\\<share>\\Users\\<user>\\AppData')) 'JSON-escaped UNC path must be masked without hiding its trailing path'

        $jsonFile = Join-Path $root 'diag.json'
        $global:collectDiagCalls.Clear()
        $writtenJson = Invoke-CollectDiagBundle -InstallRoot $root -DataRoot $root -LogLines 200 -OutFile $jsonFile -Json:$true
        Assert-Equal $jsonFile $writtenJson 'the requested JSON path must be returned'
        $rawJson = [IO.File]::ReadAllText($jsonFile)
        Assert-True (-not $rawJson.Contains('203.0.113.10')) 'raw IPv4 must not reach JSON'
        Assert-True (-not $rawJson.Contains('Alice')) 'raw user name must not reach JSON'
        Assert-True (-not $rawJson.Contains('doctor-secret-token-1')) 'raw token must not reach JSON'
        Assert-True (-not $rawJson.Contains('fileserver')) 'raw UNC server must not reach JSON'
        Assert-True (-not $rawJson.Contains('teamshare')) 'raw UNC share must not reach JSON'
        Assert-True (-not $rawJson.Contains('\<')) 'JSON bundle must not contain invalid \< escape'
        $document = ConvertFrom-Json -InputObject $rawJson
        Assert-Equal 1 $document.schema_version 'JSON bundle must carry schema_version 1'
        Assert-Equal 0 $document.sections.doctor.exit_code 'doctor exit code must be numeric'
        Assert-Equal '<IP-1>' $document.sections.status.document.peer 'sanitized JSON document must keep its alias'
        Assert-Equal '1.2.0' $document.sections.status.document.version 'version must survive JSON serialization'
        Assert-Equal '\\<host>\<share>\Users\<user>\AppData' $document.sections.doctor.document.unc 'JSON UNC must be masked while keeping its trailing path'
        Assert-Equal 1 $document.sections.doctor_local.exit_code 'doctor --local exit code must be kept'
        Assert-True ($null -ne $document.sections.log_tail.document) 'log-tail JSON must be parsed into a document'
        Assert-True (-not $rawJson.Contains('youtube.com')) 'user domain youtube.com must be pseudonymized in JSON bundle'
        Assert-True (-not $rawJson.Contains('discord.com')) 'user domain discord.com must be pseudonymized in JSON bundle'
        Assert-True ($rawJson.Contains('example.com')) 'control domain example.com must stay readable'
        Assert-Equal '<DOMAIN-1>' $document.sections.status.document.domains[0] 'status domain must become <DOMAIN-1>'
        Assert-Equal 'example.com' $document.sections.status.document.domains[1] 'control domain in status must stay readable'
        Assert-Equal '<DOMAIN-1>' $document.sections.diagnose_suite.document.entries[1].domain 'repeated domain across status and diagnose must keep alias <DOMAIN-1>'
        Assert-Equal '<DOMAIN-2>' $document.sections.diagnose_suite.document.entries[2].domain 'second domain must become <DOMAIN-2>'

        $emptyOut = Protect-DiagnosticDomainsInJson -JsonText '{"entries":[],"domains":[]}' -SectionName 'diagnose_suite'
        $emptyDoc = ConvertFrom-Json -InputObject $emptyOut
        Assert-True ($emptyDoc.entries -is [System.Array] -and $emptyDoc.entries.Count -eq 0) 'empty entries must remain JSON array'
        Assert-True ($emptyDoc.domains -is [System.Array] -and $emptyDoc.domains.Count -eq 0) 'empty domains must remain JSON array'

        $singleOut = Protect-DiagnosticDomainsInJson -JsonText '{"entries":[{"domain":"xn--e1afmkfd.xn--p1ai","verdict":"ok"}],"domains":["youtube.com"]}' -SectionName 'diagnose_suite'
        Assert-True (-not $singleOut.Contains('xn--e1afmkfd.xn--p1ai')) 'punycode domain must be pseudonymized'
        Assert-True (-not $singleOut.Contains('youtube.com')) 'single domain array element must be pseudonymized'
        $singleDoc = ConvertFrom-Json -InputObject $singleOut
        Assert-True ($singleDoc.entries -is [System.Array] -and $singleDoc.entries.Count -eq 1) 'single-element entries must remain JSON array'
        Assert-True ($singleDoc.domains -is [System.Array] -and $singleDoc.domains.Count -eq 1) 'single-element domains must remain JSON array'

        $global:collectDiagFail = $true
        $failFile = Join-Path $root 'diag-fail.txt'
        $writtenFail = Invoke-CollectDiagBundle -InstallRoot $root -DataRoot $root -LogLines 200 -OutFile $failFile -Json:$false
        Assert-Equal $failFile $writtenFail 'a failed CLI must not prevent writing the bundle'
        $failText = [IO.File]::ReadAllText($failFile)
        Assert-True ($failText.Contains('error: cli_missing')) 'CLI failure must be recorded in its section'
        $global:collectDiagFail = $false

        $defaultPath = Invoke-CollectDiagBundle -InstallRoot $root -DataRoot $root -LogLines 200 -OutFile ''
        Assert-True ($defaultPath -match 'AdaptiveDPI-diag-\d{8}T\d{6}Z\.txt$') "unexpected default file name: $defaultPath"
        if (Test-Path -LiteralPath $defaultPath) { Remove-Item -LiteralPath $defaultPath -Force }
    }

    Assert-Case 'source wires the required doctor and CLI entry points' {
        $source = [IO.File]::ReadAllText($collectorScript)
        foreach ($needle in @('Invoke-AdaptiveDPIDoctor.ps1', 'status --json', 'doctor --local --json', 'diagnose --suite --json', 'log-tail ', '[switch]$SelfTest', 'AdaptiveDPI-diag-', '[IO.Path]::GetTempPath()')) {
            Assert-True ($source.Contains($needle)) "collector source must contain: $needle"
        }
    }

    Write-Output "collect-diag tests: $($script:passed) passed, $($script:failed) failed"
    if ($script:failed -gt 0) { exit 1 }
}
finally {
    foreach ($root in $script:tempRoots) {
        if (Test-Path -LiteralPath $root) {
            Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
