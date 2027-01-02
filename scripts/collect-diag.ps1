#Requires -Version 5.1
<#
.SYNOPSIS
Collects a sanitized AdaptiveDPI diagnostic bundle.

.DESCRIPTION
Wraps tools/doctor/Invoke-AdaptiveDPIDoctor.ps1 -Json and read-only CLI calls
(status --json, doctor --local --json, diagnose --suite --json, log-tail) into
one text or JSON report. IPv4/IPv6 addresses become <IP-N> (loopback,
unspecified, multicast and link-local addresses stay readable), secrets and URL
credentials become <REDACTED>, user profile path segments become <user>, and
UNC server/share names become \\<host>\<share>.

.PARAMETER OutFile
Destination path. Defaults to %TEMP%\AdaptiveDPI-diag-<UTC>.txt (or .json with -Json).

.PARAMETER Json
Write the bundle as one JSON document instead of text.

.PARAMETER SelfTest
Run masking fixtures without calling the CLI or writing files.

.PARAMETER InstallRoot
AdaptiveDPI installation root passed to tools/doctor.

.PARAMETER DataRoot
AdaptiveDPI data root passed to tools/doctor.

.PARAMETER LogLines
Number of audit log lines passed to log-tail (1..10000, default 200).
#>
[CmdletBinding()]
param(
    [string]$OutFile,
    [switch]$Json,
    [switch]$SelfTest,
    [string]$InstallRoot = (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'AdaptiveDPI'),
    [string]$DataRoot = (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'AdaptiveDPI'),
    [int]$LogLines = 200
)

$ErrorActionPreference = 'Stop'
$script:CollectorRoot = $PSScriptRoot
$script:ipPseudonyms = $null
$script:ipCounter = 0
$script:domainPseudonyms = $null
$script:domainCounter = 0
$script:domainAllowlist = @('example.com')

function Reset-IpPseudonymMap {
    $script:ipPseudonyms = @{}
    $script:ipCounter = 0
    $script:domainPseudonyms = @{}
    $script:domainCounter = 0
}

function Get-DomainPseudonym {
    param([string]$Domain)
    if ([string]::IsNullOrWhiteSpace($Domain)) { return $Domain }
    $normalized = $Domain.Trim().TrimEnd('.').ToLowerInvariant()
    if ($script:domainAllowlist -contains $normalized) {
        return $Domain
    }
    if ($null -eq $script:domainPseudonyms) {
        $script:domainPseudonyms = @{}
        $script:domainCounter = 0
    }
    if (-not $script:domainPseudonyms.ContainsKey($normalized)) {
        $script:domainCounter = [int]$script:domainCounter + 1
        $script:domainPseudonyms[$normalized] = '<DOMAIN-' + [string]$script:domainCounter + '>'
    }
    return $script:domainPseudonyms[$normalized]
}

function Test-DomainLikeValue {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    if ($Value -match '^<DOMAIN-\d+>$') { return $false }
    if ($Value -notmatch '\.') { return $false }
    if ($Value -match '\s|://|\\|/') { return $false }
    $parts = $Value.TrimEnd('.').Split('.')
    if ($parts.Count -lt 2) { return $false }
    $tld = $parts[$parts.Count - 1]
    $isAlphaTld = ($tld.Length -ge 2 -and $tld -match '^\p{L}+$')
    $isPunycodeTld = ($tld.ToLowerInvariant() -match '^xn--[a-z0-9-]+$' -and -not $tld.EndsWith('-'))
    if (-not ($isAlphaTld -or $isPunycodeTld)) { return $false }
    $nonDomain = @('log','toml','yaml','yml','json','txt','exe','dll','ps1','md','rs','sys','bak','cfg','ini','conf','xml','csv','tmp','lock')
    if ($nonDomain -contains $tld.ToLowerInvariant()) { return $false }
    return $true
}

function Protect-DiagnosticDomainNode {
    param($Node, [string]$ParentKey = '')
    if ($null -eq $Node) { return $null }
    if ($Node -is [string]) {
        if (($ParentKey -eq 'domain' -or $ParentKey -eq 'domains') -and (Test-DomainLikeValue $Node)) {
            return (Get-DomainPseudonym $Node)
        }
        return $Node
    }
    if ($Node -is [System.Collections.IDictionary]) {
        foreach ($k in @($Node.Keys)) {
            $Node[$k] = Protect-DiagnosticDomainNode -Node $Node[$k] -ParentKey ([string]$k)
        }
        return $Node
    }
    if ($Node -is [System.Management.Automation.PSCustomObject]) {
        foreach ($prop in @($Node.PSObject.Properties)) {
            $prop.Value = Protect-DiagnosticDomainNode -Node $prop.Value -ParentKey $prop.Name
        }
        return $Node
    }
    if ($Node -is [System.Collections.IEnumerable] -and -not ($Node -is [string])) {
        $items = New-Object 'System.Collections.Generic.List[object]'
        foreach ($el in $Node) {
            $items.Add((Protect-DiagnosticDomainNode -Node $el -ParentKey $ParentKey))
        }
        return ,($items.ToArray())
    }
    return $Node
}

function Protect-DiagnosticDomainsInJson {
    param([string]$JsonText, [string]$SectionName)
    if ($SectionName -notin @('status', 'diagnose_suite')) { return $JsonText }
    if ([string]::IsNullOrWhiteSpace($JsonText)) { return $JsonText }
    try {
        $doc = ConvertFrom-Json -InputObject $JsonText -ErrorAction Stop
        $sanitized = Protect-DiagnosticDomainNode -Node $doc
        $json = ConvertTo-Json -InputObject $sanitized -Depth 20 -Compress
        return [regex]::Replace($json, '\\u003c((?:IP|DOMAIN)-\d+|REDACTED|user|host|share)\\u003e', '<$1>')
    } catch {
        return $JsonText
    }
}

function Get-IpPseudonym {
    param([string]$Address)
    $key = $Address.ToLowerInvariant()
    if (-not $script:ipPseudonyms.ContainsKey($key)) {
        $script:ipCounter = [int]$script:ipCounter + 1
        $script:ipPseudonyms[$key] = '<IP-' + [string]$script:ipCounter + '>'
    }
    return $script:ipPseudonyms[$key]
}

function Test-PreservedAddress {
    param([string]$Address)
    $candidate = $Address
    $zoneIndex = $candidate.IndexOf('%')
    if ($zoneIndex -ge 0) { $candidate = $candidate.Substring(0, $zoneIndex) }
    $ip = $null
    try {
        $ip = [System.Net.IPAddress]::Parse($candidate)
    } catch {
        return $false
    }
    if ([System.Net.IPAddress]::IsLoopback($ip)) { return $true }
    $isUnspecified = $ip.Equals([System.Net.IPAddress]::Any) -or $ip.Equals([System.Net.IPAddress]::IPv6Any) -or $ip.Equals([System.Net.IPAddress]::Broadcast)
    if ($isUnspecified) { return $true }
    if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        $bytes = $ip.GetAddressBytes()
        $isMulticast = (($bytes[0] -ge 224) -and ($bytes[0] -le 239))
        $isLinkLocal = (($bytes[0] -eq 169) -and ($bytes[1] -eq 254))
        return ($isMulticast -or $isLinkLocal)
    }
    if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        return ($ip.IsIPv6Multicast -or $ip.IsIPv6LinkLocal -or $ip.IsIPv6SiteLocal)
    }
    return $false
}

function Protect-DiagnosticText {
    param([AllowNull()][AllowEmptyString()][string]$Text)

    if ($null -eq $Text) { return '' }
    if ($null -eq $script:ipPseudonyms) { Reset-IpPseudonymMap }
    $value = $Text

    # JSON fields that may carry credentials.
    $value = [regex]::Replace(
        $value,
        '(?i)("(?:proxy[-_]?authorization|proxyAuthorization|authorization|token|access_token|refresh_token|id_token|api_key|apikey|password|passwd|secret|client_secret)"\s*:\s*")(?:[^"\\]|\\.)*(")',
        '$1<REDACTED>$2'
    )

    # Authorization header lines.
    $value = [regex]::Replace($value, '(?im)^(\s*(?:proxy-)?authorization\s*:\s*)[^\r\n]*', '$1<REDACTED>')

    # Inline Authorization: / Authorization= values with optional scheme.
    $value = [regex]::Replace(
        $value,
        '(?i)((?:proxy-)?authorization\s*[:=]\s*)(?:(?:Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]+|"[^"]*"|''[^'']*''|[^\s&;,"''<>]+)',
        '$1<REDACTED>'
    )

    # Bearer/Basic scheme tokens outside an Authorization field.
    $value = [regex]::Replace($value, '(?i)\b(Bearer|Basic)\s+(?=[A-Za-z0-9._~+/=-]*[0-9._~+/=-])[A-Za-z0-9._~+/=-]{4,}', '$1 <REDACTED>')

    # key=value / key: value secrets in plain text and query strings.
    $value = [regex]::Replace(
        $value,
        '(?i)\b(access_token|refresh_token|id_token|api_key|apikey|client_secret|password|passwd|pwd|secret|token)\b(\s*[=:]\s*)("[^"]*"|''[^'']*''|[^\s&;,"''<>}]+)',
        '$1$2<REDACTED>'
    )

    # Common GitHub token formats.
    $value = [regex]::Replace($value, '\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,})\b', '<REDACTED>')

    # URL userinfo (user:password@) in URLs with a scheme.
    $value = [regex]::Replace($value, '(?i)\b([a-z][a-z0-9+.-]*://)([^/\s@?#]+)@', '$1<REDACTED>@')

    # User profile path segments on Windows, macOS and UNC shares.
    $value = [regex]::Replace($value, '(?i)([\\/]+Users[\\/]+)([^\\/\s"''<>|:;,]+)', '$1<user>')
    $value = [regex]::Replace($value, '(?i)%USERPROFILE%', '<user>')

    # UNC paths: hide server and share names while keeping the trailing path.
    # Match both plain \\server\share and JSON-escaped \\\\server\\share forms,
    # preserving the original backslash run lengths so JSON stays valid.
    $value = [regex]::Replace(
        $value,
        '(?<![\w\\])(\\{4}|\\{2})([A-Za-z0-9_][^\\\s"''<>|:;]*)(\\{2}|\\{1})([^\\\s"''<>|:;]+)',
        '$1<host>$3<share>'
    )

    # IPv4 addresses; expect 4 octets so versions like 1.2.0 stay intact.
    $ipv4Pattern = '(?<![\d.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![\d.])'
    $ipv4Evaluator = [System.Text.RegularExpressions.MatchEvaluator]{
        param($match)
        if (Test-PreservedAddress $match.Value) { return $match.Value }
        Get-IpPseudonym $match.Value
    }
    $value = [regex]::Replace($value, $ipv4Pattern, $ipv4Evaluator)

    # IPv6 addresses (full and compressed forms) with optional zone index.
    $ipv6Pattern = @(
        '(?i)(?<![0-9a-f:])(?:',
        '(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|',
        '(?:[0-9a-f]{1,4}:){1,7}:|',
        '(?:[0-9a-f]{1,4}:){1,6}:[0-9a-f]{1,4}|',
        '(?:[0-9a-f]{1,4}:){1,5}(?::[0-9a-f]{1,4}){1,2}|',
        '(?:[0-9a-f]{1,4}:){1,4}(?::[0-9a-f]{1,4}){1,3}|',
        '(?:[0-9a-f]{1,4}:){1,3}(?::[0-9a-f]{1,4}){1,4}|',
        '(?:[0-9a-f]{1,4}:){1,2}(?::[0-9a-f]{1,4}){1,5}|',
        '[0-9a-f]{1,4}:(?::[0-9a-f]{1,4}){1,6}|',
        ':(?:(?::[0-9a-f]{1,4}){1,7}|:)',
        ')(?:%[0-9a-z_.-]+)?(?![0-9a-f:])'
    ) -join ''
    $ipv6Evaluator = [System.Text.RegularExpressions.MatchEvaluator]{
        param($match)
        if (Test-PreservedAddress $match.Value) { return $match.Value }
        Get-IpPseudonym $match.Value
    }
    $value = [regex]::Replace($value, $ipv6Pattern, $ipv6Evaluator)

    return $value
}

function ConvertTo-QuotedArgument {
    param([string]$Value)
    return '"' + ($Value -replace '"', '\"') + '"'
}

function Get-PowerShellExecutable {
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $windowsPowerShell = Join-Path $PSHOME 'powershell.exe'
        if (Test-Path -LiteralPath $windowsPowerShell -PathType Leaf) { return $windowsPowerShell }
    }
    try {
        $current = (Get-Process -Id $PID).Path
        if ($current) { return $current }
    } catch { }
    $pwsh = Join-Path $PSHOME 'pwsh.exe'
    if (Test-Path -LiteralPath $pwsh -PathType Leaf) { return $pwsh }
    if ($env:SystemRoot) {
        $fallback = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        if (Test-Path -LiteralPath $fallback -PathType Leaf) { return $fallback }
    }
    return 'powershell.exe'
}

function New-CapturedResult {
    param([string]$ErrorCode)
    return [pscustomobject]@{ exit_code = $null; stdout = ''; stderr = ''; error = $ErrorCode }
}

function Invoke-CapturedProcess {
    param(
        [string]$FilePath,
        [string]$Arguments = '',
        [int]$TimeoutMs = 30000
    )
    $result = New-CapturedResult -ErrorCode $null
    $process = $null
    try {
        if (-not $FilePath -or -not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
            $result.error = 'cli_missing'
            return $result
        }
        $process = [Diagnostics.Process]::new()
        $process.StartInfo.FileName = $FilePath
        $process.StartInfo.Arguments = $Arguments
        $directory = Split-Path -Parent $FilePath
        if ($directory) { $process.StartInfo.WorkingDirectory = $directory }
        $process.StartInfo.UseShellExecute = $false
        $process.StartInfo.CreateNoWindow = $true
        $process.StartInfo.RedirectStandardOutput = $true
        $process.StartInfo.RedirectStandardError = $true
        [void]$process.Start()
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($TimeoutMs)) {
            try { $process.Kill() } catch { }
            $result.error = 'timeout'
            return $result
        }
        $process.WaitForExit()
        $result.exit_code = $process.ExitCode
        $result.stdout = $stdoutTask.GetAwaiter().GetResult()
        $result.stderr = $stderrTask.GetAwaiter().GetResult()
    } catch {
        if (-not $result.error) { $result.error = 'process_unavailable' }
    } finally {
        if ($process) { $process.Dispose() }
    }
    return $result
}

function New-DiagnosticText {
    param(
        [string]$GeneratedUtc,
        [System.Collections.IDictionary]$Items,
        [string]$MaskingNote
    )
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $lines.Add('AdaptiveDPI diagnostic bundle (sanitized)')
    $lines.Add('generated_utc: ' + $GeneratedUtc)
    $lines.Add('masking: ' + $MaskingNote)
    $lines.Add('review before sharing: see CONTRIBUTING.md')
    foreach ($name in $Items.Keys) {
        $item = $Items[$name]
        $lines.Add('')
        $lines.Add('=== ' + $item.title + ' ===')
        if ($null -ne $item.exit_code) { $lines.Add('exit_code: ' + $item.exit_code) }
        if ($item.error) { $lines.Add('error: ' + $item.error) }
        if (-not [string]::IsNullOrWhiteSpace($item.stdout)) {
            $lines.Add($item.stdout.TrimEnd())
        }
        if (-not [string]::IsNullOrWhiteSpace($item.stderr)) {
            $lines.Add('[stderr]')
            $lines.Add($item.stderr.TrimEnd())
        }
    }
    return (($lines -join [Environment]::NewLine) + [Environment]::NewLine)
}

function New-DiagnosticJson {
    param(
        [string]$GeneratedUtc,
        [System.Collections.IDictionary]$Items,
        [string]$MaskingNote
    )
    $sections = [ordered]@{}
    foreach ($name in $Items.Keys) {
        $item = $Items[$name]
        $section = [ordered]@{}
        if ($null -ne $item.exit_code) { $section.exit_code = [int]$item.exit_code }
        if ($item.error) { $section.error = [string]$item.error }
        if ($item.valid_json) {
            $section.document = $item.document
        } elseif (-not [string]::IsNullOrWhiteSpace($item.stdout)) {
            $section.output = $item.stdout
        }
        if (-not [string]::IsNullOrWhiteSpace($item.stderr)) { $section.stderr = $item.stderr }
        $sections[$name] = $section
    }
    $bundle = [ordered]@{
        schema_version = 1
        generated_utc = $GeneratedUtc
        masking = $MaskingNote
        sections = $sections
    }
    return ($bundle | ConvertTo-Json -Depth 20)
}

function Invoke-CollectDiagBundle {
    param(
        [string]$InstallRoot,
        [string]$DataRoot,
        [int]$LogLines,
        [string]$OutFile,
        [switch]$Json
    )

    $doctorDir = Join-Path (Split-Path -Parent $script:CollectorRoot) 'tools/doctor'
    $doctorLib = Join-Path $doctorDir 'Doctor.ps1'
    $doctorWrapper = Join-Path $doctorDir 'Invoke-AdaptiveDPIDoctor.ps1'
    if (-not (Test-Path -LiteralPath $doctorLib -PathType Leaf)) {
        throw 'tools/doctor/Doctor.ps1 not found'
    }
    . $doctorLib
    $cli = Get-DoctorCliPath $InstallRoot

    Reset-IpPseudonymMap
    $generatedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')

    if (Test-Path -LiteralPath $doctorWrapper -PathType Leaf) {
        $hostExe = Get-PowerShellExecutable
        $arguments = '-NoProfile -ExecutionPolicy Bypass -File ' +
            (ConvertTo-QuotedArgument $doctorWrapper) +
            ' -Json -InstallRoot ' + (ConvertTo-QuotedArgument $InstallRoot.TrimEnd('\')) +
            ' -DataRoot ' + (ConvertTo-QuotedArgument $DataRoot.TrimEnd('\'))
        $doctorCapture = Invoke-CapturedProcess -FilePath $hostExe -Arguments $arguments -TimeoutMs 45000
    } else {
        $doctorCapture = New-CapturedResult -ErrorCode 'doctor_wrapper_missing'
    }

    $captureSpecs = [ordered]@{
        doctor = [pscustomobject]@{
            title = 'doctor report (tools/doctor -Json)'
            capture = $doctorCapture
        }
        status = [pscustomobject]@{
            title = 'status --json'
            capture = (Invoke-CapturedProcess -FilePath $cli -Arguments 'status --json' -TimeoutMs 20000)
        }
        doctor_local = [pscustomobject]@{
            title = 'doctor --local --json'
            capture = (Invoke-CapturedProcess -FilePath $cli -Arguments 'doctor --local --json' -TimeoutMs 30000)
        }
        diagnose_suite = [pscustomobject]@{
            title = 'diagnose --suite --json'
            capture = (Invoke-CapturedProcess -FilePath $cli -Arguments 'diagnose --suite --json' -TimeoutMs 120000)
        }
        log_tail = [pscustomobject]@{
            title = ('log-tail ' + $LogLines + ' --json')
            capture = (Invoke-CapturedProcess -FilePath $cli -Arguments ('log-tail ' + $LogLines + ' --json') -TimeoutMs 20000)
        }
    }

    $maskingNote = 'IPv4/IPv6 -> <IP-N>; user domains -> <DOMAIN-N>; tokens/URL credentials -> <REDACTED>; user paths -> <user>; UNC host/share -> \\<host>\<share>'
    $items = [ordered]@{}
    foreach ($name in $captureSpecs.Keys) {
        $spec = $captureSpecs[$name]
        $capture = $spec.capture
        $stdout = Protect-DiagnosticText ([string]$capture.stdout)
        $stdout = Protect-DiagnosticDomainsInJson -JsonText $stdout -SectionName $name
        $stderr = Protect-DiagnosticText ([string]$capture.stderr)
        $item = [pscustomobject]@{
            title = $spec.title
            exit_code = $capture.exit_code
            error = $capture.error
            stdout = $stdout
            stderr = $stderr
            valid_json = $false
            document = $null
        }
        if (-not $item.error -and -not [string]::IsNullOrWhiteSpace($stdout)) {
            try {
                $item.document = ConvertFrom-Json -InputObject $stdout -ErrorAction Stop
                $item.valid_json = $true
            } catch {
                $item.error = 'invalid_json'
            }
        } elseif (-not $item.error -and [string]::IsNullOrWhiteSpace($stdout)) {
            $item.error = 'empty_output'
        }
        $items[$name] = $item
    }

    if ($Json) {
        # All sections/documents are already sanitized before this point.
        # Re-running the text regexes over ConvertTo-Json output corrupts
        # PS 5.1 \u003c/\u003e escapes and can produce invalid JSON.
        $output = New-DiagnosticJson -GeneratedUtc $generatedUtc -Items $items -MaskingNote $maskingNote
        $extension = '.json'
    } else {
        $output = Protect-DiagnosticText (New-DiagnosticText -GeneratedUtc $generatedUtc -Items $items -MaskingNote $maskingNote)
        $extension = '.txt'
    }

    if ([string]::IsNullOrWhiteSpace($OutFile)) {
        $stamp = $generatedUtc.Replace('-', '').Replace(':', '')
        $OutFile = Join-Path ([IO.Path]::GetTempPath()) ('AdaptiveDPI-diag-' + $stamp + $extension)
    }
    $parent = Split-Path -Parent $OutFile
    if ($parent -and -not (Test-Path -LiteralPath $parent -PathType Container)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    [IO.File]::WriteAllText($OutFile, $output, [Text.UTF8Encoding]::new($false))
    return $OutFile
}

function Invoke-CollectDiagSelfTest {
    Reset-IpPseudonymMap
    $fixture = @'
127.0.0.1 [::1]:10808 0.0.0.0 :: 224.0.0.251 ff02::fb 169.254.10.20 fe80::1%12
203.0.113.10 203.0.113.10 198.51.100.7
2001:db8::1 2001:db8::2
version 1.2.0 timestamp 12:34:56 iso 2026-12-28T12:34:56Z
C:\Users\Alice\AppData\Local\AdaptiveDPI\adaptivedpi.log
%USERPROFILE%\AppData\Roaming\AdaptiveDPI
/Users/alice/Library/Application Support/AdaptiveDPI
\\fileserver\teamshare\Users\Alice\AppData\Roaming\AdaptiveDPI
Authorization: Bearer abc.DEF-123_456
curl -H "Authorization: Bearer inline-token-789"
scheme Bearer standaloneToken123
{"access_token":"jwt-secret-value","refresh_token":"refresh-secret-value"}
{"password":"json-password-value"}
url https://user:pass@example.test/path?token=topsecret123&x=1
client_secret=client-secret-value
ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789
'@
    $out = Protect-DiagnosticText $fixture
    $checks = [ordered]@{
        'ipv4 addresses are pseudonymized consistently' = ((-not $out.Contains('203.0.113.10')) -and (@([regex]::Matches($out, [regex]::Escape('<IP-1>'))).Count -eq 2) -and $out.Contains('<IP-2>') -and (-not $out.Contains('198.51.100.7')))
        'special-purpose addresses stay readable without consuming aliases' = $out.Contains('127.0.0.1 [::1]:10808 0.0.0.0 :: 224.0.0.251 ff02::fb 169.254.10.20 fe80::1%12')
        'ipv6 addresses are pseudonymized' = ((-not $out.Contains('2001:db8')) -and $out.Contains('<IP-3>') -and $out.Contains('<IP-4>'))
        'version and timestamps are preserved' = ($out.Contains('1.2.0') -and $out.Contains('12:34:56') -and $out.Contains('2026-12-28T12:34:56Z'))
        'windows user path is masked' = ((-not $out.Contains('Alice')) -and $out.Contains('C:\Users\<user>\AppData\Local\AdaptiveDPI\adaptivedpi.log'))
        'userprofile variable is masked' = ((-not $out.Contains('%USERPROFILE%')) -and $out.Contains('<user>\AppData\Roaming\AdaptiveDPI'))
        'macos user path is masked' = ((-not $out.Contains('/Users/alice')) -and $out.Contains('/Users/<user>/Library/Application Support/AdaptiveDPI'))
        'unc host, share and user path are masked' = ((-not $out.Contains('fileserver')) -and (-not $out.Contains('teamshare')) -and $out.Contains('\\<host>\<share>\Users\<user>\AppData\Roaming\AdaptiveDPI'))
        'url credentials are redacted' = ((-not $out.Contains('user:pass')) -and $out.Contains('https://<REDACTED>@example.test/path?token=<REDACTED>&x=1'))
        'authorization and bearer tokens are redacted' = ((-not $out.Contains('abc.DEF-123_456')) -and (-not $out.Contains('inline-token-789')) -and (-not $out.Contains('standaloneToken123')) -and $out.Contains('Authorization: <REDACTED>'))
        'json secrets are redacted' = ((-not $out.Contains('jwt-secret-value')) -and (-not $out.Contains('refresh-secret-value')) -and (-not $out.Contains('json-password-value')) -and $out.Contains('"access_token":"<REDACTED>"') -and $out.Contains('"refresh_token":"<REDACTED>"') -and $out.Contains('"password":"<REDACTED>"'))
        'query and key-value secrets are redacted' = ((-not $out.Contains('topsecret123')) -and (-not $out.Contains('client-secret-value')) -and $out.Contains('token=<REDACTED>&x=1') -and $out.Contains('client_secret=<REDACTED>'))
        'github token is redacted' = ((-not $out.Contains('ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789')) -and $out.Contains('<REDACTED>'))
        'masking is idempotent' = ((Protect-DiagnosticText $out) -ceq $out)
    }
    $failed = 0
    foreach ($name in $checks.Keys) {
        if ($checks[$name]) {
            Write-Host ('PASS ' + $name)
        } else {
            Write-Host ('FAIL ' + $name)
            $failed++
        }
    }
    Write-Host ('collect-diag self-test: ' + ($checks.Count - $failed) + '/' + $checks.Count + ' checks passed')
    return ($failed -eq 0)
}

if ($MyInvocation.InvocationName -ne '.') {
    if ($SelfTest) {
        if (Invoke-CollectDiagSelfTest) { exit 0 }
        exit 1
    }
    if ($LogLines -lt 1 -or $LogLines -gt 10000) {
        [Console]::Error.WriteLine('collect-diag: -LogLines must be in 1..10000')
        exit 2
    }
    try {
        $destination = Invoke-CollectDiagBundle -InstallRoot $InstallRoot -DataRoot $DataRoot -LogLines $LogLines -OutFile $OutFile -Json:$Json
        Write-Output ('Diagnostic bundle written: ' + $destination)
    } catch {
        [Console]::Error.WriteLine('collect-diag failed: ' + $_.Exception.Message)
        exit 1
    }
}
