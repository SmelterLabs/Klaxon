# Klaxon turnkey onboarding for Windows workstations.
#
# Supports two topologies:
#   1. All-in-one single PC (-Mode local): runs BOTH the Klaxon broker (127.0.0.1:8590)
#      and the desktop renderer on this Windows PC — no separate Linux server required.
#   2. Paired workstation (-Mode remote): pairs this Windows PC with a Klaxon broker
#      running on a Linux host, homelab server, or VPS.
#
# Interactive:
#   powershell -ExecutionPolicy Bypass -File .\deploy\setup-pc.ps1
#
# Non-interactive (single PC):
#   powershell -ExecutionPolicy Bypass -File .\deploy\setup-pc.ps1 -Mode local -Mobile ntfy-sh -Yes
#
# Non-interactive (pair with Linux broker):
#   powershell -ExecutionPolicy Bypass -File .\deploy\setup-pc.ps1 -Mode remote -BrokerUrl "http://192.168.1.50:8590" -Key "<workstation-key>" -Yes

param(
    [ValidateSet("", "local", "remote")]
    [string]$Mode = "",
    [string]$BrokerUrl = "",
    [string]$Key = "",
    [ValidateSet("", "ntfy-sh", "custom", "none")]
    [string]$Mobile = "",
    [string]$NtfyUrl = "",
    [string]$NtfyTopic = "",
    [string]$NtfyToken = "",
    [string]$DiscordWebhook = "",
    [string]$TwilioSid = "",
    [string]$TwilioToken = "",
    [string]$TwilioFrom = "",
    [string]$CallTo = "",
    [string]$StageDir = "",
    [string]$SkillDir = "",
    [switch]$SkipTasks,
    [switch]$SkipTestAlert,
    [switch]$NoSkill,
    [switch]$Yes
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir "..")).Path
$RendererDir = Join-Path $RepoRoot "renderer"
$BrokerDir = Join-Path $RepoRoot "broker"

function New-RandomHex([int]$ByteCount = 24) {
    $bytes = New-Object byte[] $ByteCount
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    return ([System.BitConverter]::ToString($bytes)).Replace("-", "").ToLowerInvariant()
}

function Write-Utf8NoBom([string]$Path, [string]$Content) {
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $enc)
}

if ($StageDir) {
    $DataDir = Join-Path $StageDir "ProgramData\Klaxon"
    $UserHome = Join-Path $StageDir "UserHome"
} else {
    $basePd = if ($env:ProgramData) { $env:ProgramData } elseif ($env:PROGRAMDATA) { $env:PROGRAMDATA } else { "C:\ProgramData" }
    $DataDir = Join-Path $basePd "Klaxon"
    $UserHome = if ($env:USERPROFILE) { $env:USERPROFILE } else { $HOME }
}

New-Item -ItemType Directory -Force -Path (Join-Path $DataDir "logs") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $UserHome ".local\bin") | Out-Null

# 1. Choose topology (local all-in-one vs remote broker)
if (-not $Mode) {
    if ($BrokerUrl -and $BrokerUrl -notmatch '^https?://(127\.0\.0\.1|localhost)(:|/|$)') {
        $Mode = "remote"
    } elseif ($Yes) {
        $Mode = "local"
    } else {
        Write-Host ""
        Write-Host "=== Klaxon Setup ===" -ForegroundColor Cyan
        Write-Host "Where should the Klaxon alert broker run?"
        Write-Host "  [1] All on this PC (Recommended for single-machine setups — zero Linux server needed)"
        Write-Host "  [2] Connect to a Klaxon broker on another machine (Linux server / homelab / VPS)"
        $choice = Read-Host "Choice [1]"
        $Mode = if ($choice -eq "2") { "remote" } else { "local" }
    }
}

if ($Mode -eq "remote") {
    if (-not $BrokerUrl) {
        if ($Yes) {
            throw "-BrokerUrl is required in -Mode remote when -Yes is specified."
        }
        $BrokerUrl = (Read-Host "Broker URL (e.g. http://192.168.1.50:8590)").Trim()
    }
    $BrokerUrl = $BrokerUrl.TrimEnd('/')
    if (-not $Key) {
        $existingKeyFile = Join-Path $DataDir "pc.key"
        if (Test-Path $existingKeyFile) {
            $Key = (Get-Content -Raw $existingKeyFile).Trim()
        }
    }
    if (-not $Key) {
        if ($Yes) {
            throw "-Key is required in -Mode remote when -Yes is specified."
        }
        $Key = (Read-Host "Workstation API key (printed by setup-broker.sh)").Trim()
    }

    if (-not $StageDir) {
        Write-Host "Checking broker health at $BrokerUrl/v1/health ..."
        try {
            $h = Invoke-RestMethod -Method Get -Uri "$BrokerUrl/v1/health" -TimeoutSec 8
            if (-not $h.healthy) {
                Write-Warning "Broker responded at $BrokerUrl/v1/health, but reported healthy=false."
            }
        } catch {
            throw "Could not reach Klaxon broker at $BrokerUrl/v1/health ($($_.Exception.Message)). Verify the URL, firewall port 8590, or Tailscale connection."
        }
    }
} else {
    $BrokerUrl = "http://127.0.0.1:8590"
    $existingKeyFile = Join-Path $DataDir "pc.key"
    if (-not $Key -and (Test-Path $existingKeyFile)) {
        $Key = (Get-Content -Raw $existingKeyFile).Trim()
    }
    if (-not $Key) {
        $Key = New-RandomHex 24
    }

    if (-not $Mobile) {
        if ($Yes) {
            $Mobile = "none"
        } else {
            Write-Host ""
            Write-Host "Mobile phone notifications (via the free ntfy app on iOS / Android):"
            Write-Host "  [1] Desktop popups only for now (you can enable mobile push anytime)"
            Write-Host "  [2] Instant mobile push via ntfy.sh with a private random topic (no server setup)"
            Write-Host "  [3] Custom self-hosted ntfy server URL"
            $m = Read-Host "Choice [1]"
            $Mobile = switch ($m) {
                "2" { "ntfy-sh" }
                "3" { "custom" }
                default { "none" }
            }
        }
    }

    if ($Mobile -eq "custom" -and -not $Yes) {
        if (-not $NtfyUrl) { $NtfyUrl = (Read-Host "Custom ntfy server URL (e.g. https://ntfy.example.com)").Trim() }
        if (-not $NtfyTopic) {
            $t = (Read-Host "ntfy topic [klaxon]").Trim()
            $NtfyTopic = if ($t) { $t } else { "klaxon" }
        }
        if (-not $NtfyToken) { $NtfyToken = (Read-Host "ntfy bearer token (optional, Enter to skip)").Trim() }
    }

    if (-not $Yes -and -not $DiscordWebhook) {
        $DiscordWebhook = (Read-Host "Optional Discord webhook URL for full alert history (Enter to skip)").Trim()
    }

    $ntfyEnabledYaml = "true"
    $ntfyTokenLine = ""
    if ($Mobile -eq "none") {
        $ntfyEnabledYaml = "false"
        $NtfyUrl = ""
        $NtfyTopic = "klaxon"
    } elseif ($Mobile -eq "ntfy-sh") {
        $NtfyUrl = "https://ntfy.sh"
        if (-not $NtfyTopic) {
            $NtfyTopic = "klaxon-$(New-RandomHex 12)"
        }
    } elseif ($Mobile -eq "custom") {
        $NtfyUrl = $NtfyUrl.TrimEnd('/')
        if (-not $NtfyTopic) { $NtfyTopic = "klaxon" }
        if ($NtfyToken) {
            $ntfyTokPath = (Join-Path $DataDir "ntfy-token")
            Write-Utf8NoBom $ntfyTokPath ($NtfyToken + "`n")
            $ntfyTokenLine = "ntfy_token_file: `"$($ntfyTokPath.Replace('\','/'))`"`n"
        }
    }

    $tokenSecretPath = Join-Path $DataDir "token-secret"
    if (-not (Test-Path $tokenSecretPath)) {
        Write-Utf8NoBom $tokenSecretPath ((New-RandomHex 32) + "`n")
    }

    $discordPath = Join-Path $DataDir "discord-webhook"
    if ($DiscordWebhook) {
        Write-Utf8NoBom $discordPath ($DiscordWebhook + "`n")
    }

    $callYaml = "call:`n  enabled: false"
    if ($TwilioSid -and $TwilioToken -and $TwilioFrom -and $CallTo) {
        $sidFile = Join-Path $DataDir "twilio-account-sid"
        $tokFile = Join-Path $DataDir "twilio-auth-token"
        $fromFile = Join-Path $DataDir "twilio-from-number"
        $toFile = Join-Path $DataDir "call-to-number"
        Write-Utf8NoBom $sidFile ($TwilioSid + "`n")
        Write-Utf8NoBom $tokFile ($TwilioToken + "`n")
        Write-Utf8NoBom $fromFile ($TwilioFrom + "`n")
        Write-Utf8NoBom $toFile ($CallTo + "`n")
        $callYaml = @"
call:
  enabled: true
  provider: "twilio"
  account_sid_file: "$($sidFile.Replace('\','/'))"
  auth_token_file: "$($tokFile.Replace('\','/'))"
  from_number_file: "$($fromFile.Replace('\','/'))"
  to_number_file: "$($toFile.Replace('\','/'))"
"@
    }

    $dbFile = (Join-Path $DataDir "klaxon.db").Replace('\', '/')
    $discFile = $discordPath.Replace('\', '/')
    $secFile = $tokenSecretPath.Replace('\', '/')

    $brokerYml = @"
ntfy_enabled: $ntfyEnabledYaml
ntfy_url: "$NtfyUrl"
ntfy_topic: "$NtfyTopic"
${ntfyTokenLine}discord_webhook_file: "$discFile"
db_path: "$dbFile"
public_ack_base: ""
token_secret_file: "$secFile"
allow_legacy_keys: false
allowed_schemes: []
action_routes: []
$callYaml
"@
    Write-Utf8NoBom (Join-Path $DataDir "broker.yml") ($brokerYml + "`n")

    $rulesPath = Join-Path $DataDir "rules.yml"
    if (-not (Test-Path $rulesPath)) {
        Write-Utf8NoBom $rulesPath "dedupe_window_minutes: 30`nrules: []`n"
    }

    $keysYml = @"
keys:
  - {key: "$Key", source: "workstation", max_tier: 5, roles: ["publisher", "renderer"]}
"@
    Write-Utf8NoBom (Join-Path $DataDir "keys.yml") ($keysYml + "`n")
}

# 2. Write workstation client files (pc.key, broker.url, renderer.yml, alert.ps1)
$pcKeyPath = Join-Path $DataDir "pc.key"
Write-Utf8NoBom $pcKeyPath ($Key + "`n")
Write-Utf8NoBom (Join-Path $DataDir "broker.url") ($BrokerUrl + "`n")

$rendererYml = @"
broker_base_url: "$BrokerUrl"
broker_key_file: "$($pcKeyPath.Replace('\', '/'))"
allowed_schemes: []
siren_timeout_seconds: 60
"@
Write-Utf8NoBom (Join-Path $DataDir "renderer.yml") ($rendererYml + "`n")

$destHelper = Join-Path $UserHome ".local\bin\alert.ps1"
Copy-Item -Force (Join-Path $RepoRoot "helpers\alert.ps1") $destHelper

# 3. Install bundled agent skill into ~/.claude/skills, ~/.agents/skills, or -SkillDir
$skillSrc = Join-Path $RepoRoot "skills\klaxon-alert\SKILL.md"
if (-not $NoSkill -and (Test-Path $skillSrc)) {
    foreach ($agentDir in @(".claude", ".agents")) {
        $root = Join-Path $UserHome $agentDir
        if (Test-Path $root) {
            $targetDir = Join-Path $root "skills\klaxon-alert"
            New-Item -ItemType Directory -Force -Path $targetDir | Out-Null
            Copy-Item -Force $skillSrc (Join-Path $targetDir "SKILL.md")
        }
    }
    if ($SkillDir) {
        $customTarget = Join-Path $SkillDir "klaxon-alert"
        New-Item -ItemType Directory -Force -Path $customTarget | Out-Null
        Copy-Item -Force $skillSrc (Join-Path $customTarget "SKILL.md")
    }
}

if ($StageDir) {
    Write-Host "Staged setup complete in $StageDir (mode=$Mode, broker=$BrokerUrl)."
    exit 0
}

# 4. Ensure ~/.local/bin is on user PATH on Windows
$localBin = Join-Path $UserHome ".local\bin"
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not $userPath) { $userPath = "" }
if (($userPath -split ';') -notcontains $localBin) {
    $newPath = if ($userPath) { "$userPath;$localBin" } else { $localBin }
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    $env:Path = "$env:Path;$localBin"
}

# 5. Build Python virtualenv
$venvDir = Join-Path $RendererDir ".venv"
$venvPy = Join-Path $venvDir "Scripts\python.exe"
$venvPyw = Join-Path $venvDir "Scripts\pythonw.exe"
if (-not (Test-Path $venvPy)) {
    Write-Host "Creating Python environment in $venvDir ..."
    $pyCmd = if (Get-Command python -ErrorAction SilentlyContinue) { "python" } elseif (Get-Command py -ErrorAction SilentlyContinue) { "py" } else { throw "Python 3.11+ is required on PATH. Install Python from python.org or winget install Python.Python.3.12." }
    & $pyCmd -m venv $venvDir
}
Write-Host "Installing desktop renderer dependencies ..."
& $venvPy -m pip install -q -r (Join-Path $RendererDir "requirements.txt")
if ($Mode -eq "local") {
    Write-Host "Installing local broker dependencies ..."
    & $venvPy -m pip install -q -r (Join-Path $BrokerDir "requirements.txt")
}

# 6. Register & start background Scheduled Tasks
if (-not $SkipTasks) {
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME

    if ($Mode -eq "local") {
        $brokerAct = New-ScheduledTaskAction -Execute $venvPyw -Argument "-m uvicorn klaxon_broker:app --app-dir `"$BrokerDir`" --host 127.0.0.1 --port 8590" -WorkingDirectory $BrokerDir
        Register-ScheduledTask -TaskName "KlaxonBroker" -Action $brokerAct -Trigger $trigger -Settings $settings -Force | Out-Null
        Get-CimInstance Win32_Process | Where-Object { $_.Name -like 'python*' -and $_.CommandLine -like '*klaxon_broker:app*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        Start-ScheduledTask -TaskName "KlaxonBroker"

        $ok = $false
        for ($i = 0; $i -lt 15; $i++) {
            Start-Sleep -Seconds 1
            try {
                $h = Invoke-RestMethod -Method Get -Uri "http://127.0.0.1:8590/v1/health" -TimeoutSec 3
                if ($h.healthy) { $ok = $true; break }
            } catch {}
        }
        if (-not $ok) {
            throw "Local KlaxonBroker started, but http://127.0.0.1:8590/v1/health did not become healthy."
        }
    }

    $rendAct = New-ScheduledTaskAction -Execute $venvPyw -Argument "renderer.py" -WorkingDirectory $RendererDir
    Register-ScheduledTask -TaskName "KlaxonRenderer" -Action $rendAct -Trigger $trigger -Settings $settings -Force | Out-Null
    Get-CimInstance Win32_Process | Where-Object { $_.Name -like 'python*' -and $_.CommandLine -like '*renderer.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-ScheduledTask -TaskName "KlaxonRenderer"
    Start-Sleep -Seconds 2
}

# 7. Send live verification alert
if (-not $SkipTestAlert) {
    Write-Host "Sending live verification alert ..."
    & $destHelper -Severity 3 -Title "Klaxon ready: desktop alerts connected" -Body "Your workstation is paired with $BrokerUrl." | Out-Null
}

Write-Host ""
Write-Host "======================================================================" -ForegroundColor Green
Write-Host "  Klaxon Workstation Ready ($Mode mode)" -ForegroundColor Green
Write-Host "======================================================================" -ForegroundColor Green
Write-Host "  Broker:      $BrokerUrl"
Write-Host "  Config dir:  $DataDir"
Write-Host "  Test command: alert.ps1 -Severity 4 -Title 'Deploy check: action needed' -Body 'Click Dismiss to clear.'"
if ($Mode -eq "local" -and $Mobile -eq "ntfy-sh") {
    Write-Host ""
    Write-Host "  Mobile phone setup (15 seconds):"
    Write-Host "    1. Install the free 'ntfy' app on iOS or Android"
    Write-Host "    2. Subscribe to topic:  $NtfyTopic"
}
Write-Host "======================================================================" -ForegroundColor Green
