# Klaxon publish helper (Windows PowerShell). Usage:
#   alert.ps1 -Severity 4 -Title "Something happened" [-Body "..."] [-ClickUrl https://...] [-DedupeKey x] [-RequestId id]
# Severity: 1=info 2=low 3=notice 4=urgent 5=siren
# Key file: %ProgramData%\Klaxon\pc.key, or KLAXON_KEY_FILE.
# Broker: KLAXON_BROKER, %ProgramData%\Klaxon\broker.url, or default http://127.0.0.1:8590.
#
# One request_id is chosen per invocation (-RequestId, else KLAXON_REQUEST_ID,
# else a new GUID) and reused on every retry. The JSON payload is the v1
# object plus that field. Older brokers ignore the extra field.
#
# Exit status:
#   0  confirmed durable acceptance, or a legacy 2xx receipt that has an id
#      and no durable field
#   1  alert NOT accepted (4xx other than 429, or the connection was never
#      established)
#   2  degraded receipt: the broker answered 2xx and set durable to false
#   3  ambiguous transport after retries: admission was NOT confirmed and the
#      broker may already have the alert
#
# -Retries / KLAXON_RETRIES (default 3) is the last attempt number that still
# retries, so the helper tries that many plus one. Timeout default 15 seconds.
# Retry delay starts at 2 seconds, doubles, and caps at 8.
param(
    [Parameter(Mandatory)][ValidateRange(1,5)][int]$Severity,
    [Parameter(Mandatory)][string]$Title,
    [string]$Body = "",
    [string]$ClickUrl,
    [string]$ActionLabel,
    [string]$ItemsJson,
    [string]$ActionsJson,
    [string]$DedupeKey,
    [string]$RequestId,
    [int]$Retries = $(if ($null -ne $env:KLAXON_RETRIES -and $env:KLAXON_RETRIES -ne "") { [int]$env:KLAXON_RETRIES } else { 3 }),
    [int]$TimeoutSec = $(if ($null -ne $env:KLAXON_TIMEOUT -and $env:KLAXON_TIMEOUT -ne "") { [int]$env:KLAXON_TIMEOUT } else { 15 }),
    [int]$RetryDelay = $(if ($null -ne $env:KLAXON_RETRY_DELAY -and $env:KLAXON_RETRY_DELAY -ne "") { [int]$env:KLAXON_RETRY_DELAY } else { 2 })
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
} catch {
}

function Write-Err([string]$Message) {
    [Console]::Error.WriteLine($Message)
}

if ($Retries -lt 0) {
    Write-Err "alert.ps1: KLAXON_RETRIES must be a non-negative integer"
    exit 1
}
if ($TimeoutSec -lt 1) {
    Write-Err "alert.ps1: KLAXON_TIMEOUT must be an integer >= 1"
    exit 1
}
if ($RetryDelay -lt 0) {
    Write-Err "alert.ps1: KLAXON_RETRY_DELAY must be a non-negative integer"
    exit 1
}

if (-not $RequestId) { $RequestId = $env:KLAXON_REQUEST_ID }
if (-not $RequestId) { $RequestId = [guid]::NewGuid().ToString() }
if ($RequestId -notmatch '\A[A-Za-z0-9._:-]{1,128}\z') {
    Write-Err "alert.ps1: request_id must be 1-128 characters from [A-Za-z0-9._:-]"
    exit 1
}

$keyPath = if ($env:KLAXON_KEY_FILE) {
    $env:KLAXON_KEY_FILE
} elseif ($env:ProgramData) {
    [System.IO.Path]::Combine($env:ProgramData, "Klaxon", "pc.key")
} else {
    ""
}
if (-not $keyPath -or -not (Test-Path -LiteralPath $keyPath)) {
    Write-Err "alert.ps1: key file not found"
    exit 1
}
$rawKey = Get-Content -LiteralPath $keyPath -Raw
if ($null -eq $rawKey) {
    Write-Err "alert.ps1: key file is empty"
    exit 1
}
$key = $rawKey.Trim()
if (-not $key) {
    Write-Err "alert.ps1: key file is empty"
    exit 1
}

$brokerUrlFile = if ($env:ProgramData) { [System.IO.Path]::Combine($env:ProgramData, "Klaxon", "broker.url") } else { "" }
if ($env:KLAXON_BROKER) {
    $broker = $env:KLAXON_BROKER
} elseif ($brokerUrlFile -and (Test-Path -LiteralPath $brokerUrlFile)) {
    $broker = (Get-Content -LiteralPath $brokerUrlFile -Raw).Trim()
} else {
    $broker = "http://127.0.0.1:8590"
}
if (-not $broker) { $broker = "http://127.0.0.1:8590" }
$payload = [ordered]@{
    severity   = $Severity
    title      = $Title
    body       = $Body
    request_id = $RequestId
}
if ($ClickUrl) { $payload.click_url = $ClickUrl }
if ($ActionLabel) { $payload.action_label = $ActionLabel }
if ($ItemsJson) {
    if (-not $ItemsJson.Trim().StartsWith("[")) {
        Write-Err "alert.ps1: ItemsJson must be a JSON array"
        exit 1
    }
    try {
        $parsedItems = ConvertFrom-Json -InputObject $ItemsJson
    } catch {
        Write-Err "alert.ps1: ItemsJson must be valid JSON"
        exit 1
    }
    $payload.items = @($parsedItems)
}
if ($ActionsJson) {
    if (-not $ActionsJson.Trim().StartsWith("[")) {
        Write-Err "alert.ps1: ActionsJson must be a JSON array"
        exit 1
    }
    try {
        $parsedActions = ConvertFrom-Json -InputObject $ActionsJson
    } catch {
        Write-Err "alert.ps1: ActionsJson must be valid JSON"
        exit 1
    }
    $payload.actions = @($parsedActions)
}
if ($DedupeKey) { $payload.dedupe_key = $DedupeKey }
$json = $payload | ConvertTo-Json -Depth 8 -Compress

function Test-StringList($Value) {
    if ($null -eq $Value) { return $false }
    if ($Value -isnot [System.Array]) { return $false }
    foreach ($item in $Value) {
        if ($item -isnot [string]) { return $false }
    }
    return $true
}

function Get-ReceiptClass($Transport, $Status, [string]$Text) {
    $obj = $null
    $parsed = $false
    if ($Text) {
        try {
            $obj = $Text | ConvertFrom-Json
            $parsed = $true
        } catch {
            $parsed = $false
            $obj = $null
        }
    }
    $is2xx = ($Status -ge 200 -and $Status -lt 300)
    $hasDurable = $parsed -and $null -ne $obj -and ($obj.PSObject.Properties.Name -contains "durable")
    if ($is2xx -and $hasDurable -and $obj.durable -is [bool] -and -not $obj.durable) {
        return @{ Outcome = "degraded"; Reason = "durable false" }
    }
    $complete = $false
    if ($is2xx -and $hasDurable -and $obj.durable -is [bool] -and $obj.durable) {
        $idOk = ($obj.id -is [string]) -and $obj.id.Length -gt 0
        $supOk = $obj.suppressed -is [bool]
        $delOk = Test-StringList $obj.delivered
        $complete = $idOk -and $supOk -and $delOk
    }
    if ($complete) {
        return @{ Outcome = "durable"; Reason = "ok" }
    }
    $legacy = $false
    if ($is2xx -and $parsed -and -not $hasDurable) {
        $legacy = ($obj.id -is [string]) -and $obj.id.Length -gt 0
    }
    if ($legacy) {
        return @{ Outcome = "legacy"; Reason = "ok" }
    }
    if ($Transport -eq "not_sent") {
        return @{ Outcome = "not_sent"; Reason = "connection refused" }
    }
    if ($Transport -eq "ambiguous") {
        return @{ Outcome = "ambiguous"; Reason = "timeout" }
    }
    if ($Status -eq 429) {
        return @{ Outcome = "rejected_retry"; Reason = "HTTP 429" }
    }
    if ($Status -ge 400 -and $Status -lt 500) {
        return @{ Outcome = "rejected"; Reason = "HTTP $Status" }
    }
    if ($is2xx) {
        return @{ Outcome = "ambiguous"; Reason = "incomplete receipt" }
    }
    if ($Status -ge 500) {
        return @{ Outcome = "ambiguous"; Reason = "HTTP $Status" }
    }
    return @{ Outcome = "ambiguous"; Reason = "HTTP $Status" }
}

function Get-Transport($ErrorRecord) {
    $blob = New-Object System.Text.StringBuilder
    $current = $ErrorRecord
    for ($i = 0; $i -lt 8 -and $null -ne $current; $i++) {
        [void]$blob.AppendLine($current.GetType().FullName)
        if ($current -is [System.Net.WebException]) {
            [void]$blob.AppendLine([string]$current.Status)
        }
        if ($current.Message) { [void]$blob.AppendLine([string]$current.Message) }
        if ($current -is [System.Management.Automation.ErrorRecord]) {
            $current = $current.Exception
        } else {
            $current = $current.InnerException
        }
    }
    $text = $blob.ToString()
    if ($text -match 'actively refused|No such host is known|No such host|Name or service not known|getaddrinfo|cannot be used as a target address|The remote name could not be resolved|The requested address is not valid in its context|Unable to connect to the remote server|NameResolutionFailure|ConnectFailure|ProxyNameResolutionFailure|TrustFailure|SecureChannelFailure|UriFormatException|Invalid URI') {
        return "not_sent"
    }
    return "ambiguous"
}

function Write-Ambiguous {
    $doc = [ordered]@{
        outcome    = "ambiguous"
        durable    = $false
        id         = $null
        suppressed = $false
        delivered  = @()
        request_id = $RequestId
    }
    $line = $doc | ConvertTo-Json -Compress
    [Console]::Out.WriteLine($line)
}

Add-Type -AssemblyName System.Net.Http
$handler = New-Object System.Net.Http.HttpClientHandler
$handler.AllowAutoRedirect = $false
$client = New-Object System.Net.Http.HttpClient($handler)
$client.Timeout = [TimeSpan]::FromSeconds($TimeoutSec)
$payloadBytes = [System.Text.Encoding]::UTF8.GetBytes($json)

$attempt = 0
$delay = $RetryDelay
$sawAmbiguous = $false
$lastOutcome = "not_sent"
$lastReason = "connection refused"
$lastText = ""
try {
    while ($true) {
        $attempt++
        $transport = "none"
        $status = 0
        $text = ""
        $content = $null
        $req = $null
        $resp = $null
        try {
            $content = New-Object System.Net.Http.ByteArrayContent(,$payloadBytes)
            $content.Headers.ContentType = [System.Net.Http.Headers.MediaTypeHeaderValue]::Parse("application/json; charset=utf-8")
            $req = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::Post, "$broker/v1/alert")
            $req.Content = $content
            $req.Headers.ExpectContinue = $false
            [void]$req.Headers.TryAddWithoutValidation("Authorization", "Bearer $key")
            $resp = $client.SendAsync($req).GetAwaiter().GetResult()
            $status = [int]$resp.StatusCode
            $respBytes = $resp.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
            if ($null -ne $respBytes -and $respBytes.Length -gt 0) {
                $text = [System.Text.Encoding]::UTF8.GetString($respBytes)
            }
        } catch {
            $transport = Get-Transport $_
            $status = 0
            $text = ""
        } finally {
            if ($null -ne $resp) { $resp.Dispose() }
            if ($null -ne $req) { $req.Dispose() }
            if ($null -ne $content) { $content.Dispose() }
        }
        $class = Get-ReceiptClass $transport $status $text
        $lastOutcome = $class.Outcome
        $lastReason = $class.Reason
        $lastText = $text
        if ($lastOutcome -eq "durable" -or $lastOutcome -eq "legacy") {
            [Console]::Out.WriteLine($text)
            exit 0
        }
        if ($lastOutcome -eq "degraded") {
            [Console]::Out.WriteLine($text)
            Write-Err "alert.ps1: degraded receipt (durable false); alert NOT durably accepted: [$Severity] $Title"
            exit 2
        }
        if ($lastOutcome -eq "rejected") {
            if ($text) { [Console]::Out.WriteLine($text) }
            Write-Err "alert.ps1: broker returned $lastReason; alert NOT accepted: [$Severity] $Title"
            exit 1
        }
        if ($lastOutcome -eq "ambiguous") { $sawAmbiguous = $true }
        if ($attempt -gt $Retries) { break }
        if ($delay -gt 0) { Start-Sleep -Seconds $delay }
        $delay = [Math]::Min($delay * 2, 8)
    }

    if ($sawAmbiguous) {
        Write-Ambiguous
        Write-Err "alert.ps1: ambiguous transport after $attempt attempts ($lastReason); admission NOT confirmed (request_id ${RequestId}): [$Severity] $Title"
        exit 3
    }
    if ($lastText) { [Console]::Out.WriteLine($lastText) }
    Write-Err "alert.ps1: could not deliver to broker at $broker after $attempt attempts ($lastReason); alert NOT sent: [$Severity] $Title"
    exit 1
} finally {
    $client.Dispose()
    $handler.Dispose()
}
