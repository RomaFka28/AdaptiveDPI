$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
$session = $null
$response = @{ ok = $false; code = 'ADPI_GUEST_CONNECT_FAILED'; data = $null }
try {
    $requestXml = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadLine()))
    $request = [System.Management.Automation.PSSerializer]::Deserialize($requestXml)
    $session = New-PSSession -VMId ([guid]$request.vmId) -Credential $request.credential
    $response.code = 'ADPI_GUEST_OPERATION_FAILED'
    $response.data = switch ($request.operation) {
        'Guest' {
            $checks = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Lifecycle.Checks.ps1') -Raw
            $guest = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Lifecycle.Guest.ps1') -Raw
            Invoke-Command -Session $session -ScriptBlock {
                param($ChecksSource, $GuestSource, [array]$GuestArguments)
                . ([scriptblock]::Create($ChecksSource))
                & ([scriptblock]::Create($GuestSource)) @GuestArguments
            } -ArgumentList $checks, $guest, @($request.arguments)
        }
        'Upload' {
            Invoke-Command -Session $session -ScriptBlock {
                param($Path)
                New-Item -ItemType Directory -Path $Path -ErrorAction Stop | Out-Null
            } -ArgumentList $request.destination
            Copy-Item -LiteralPath $request.source -Destination (Join-Path $request.destination 'AdaptiveDPI-Setup.exe') -ToSession $session
        }
        'Logs' {
            $logs = @(Invoke-Command -Session $session -ScriptBlock {
                param($Path)
                Get-ChildItem -LiteralPath $Path -Filter '*.txt' -File | Where-Object {
                    $_.Length -le 1048576 -and $_.Name -match '^[A-Za-z]+-[0-9a-f]{32}\.(out|err)\.txt$'
                } | Select-Object -First 100 -ExpandProperty FullName
            } -ArgumentList $request.source)
            foreach ($log in $logs) {
                Copy-Item -LiteralPath $log -FromSession $session -Destination $request.destination
            }
        }
        default { throw 'ADPI_BAD_TRANSPORT_OPERATION' }
    }
    $response.ok = $true
} catch {
    if ($_.Exception.Message -match '^ADPI_[A-Z0-9_]+$') { $response.code = $_.Exception.Message }
    elseif ($session) { [Console]::Error.WriteLine($_.Exception.Message) }
} finally {
    if ($session) { Remove-PSSession -Session $session -ErrorAction SilentlyContinue }
}
$xml = [System.Management.Automation.PSSerializer]::Serialize($response, 8)
[Console]::Out.WriteLine([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($xml)))
