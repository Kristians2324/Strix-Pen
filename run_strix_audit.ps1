<#
.SYNOPSIS
    End-to-end launcher for Strix AI Security Assessment.
    Never caches or reuses saved API keys on disk (~/.strix/cli-config.json is wiped before and after each run).
    Automatically serves "Drone Sim - Lights On" locally (with verified HTTP 200 check),
    stages a lightweight source copy (without large .zip builds) for combined SAST + DAST testing,
    runs Strix with live interactive UI by default, and cleans up on exit.
#>
param(
    [string]$Target = "",
    [string]$Model = "",
    [string]$ApiBase = "",
    [string]$SiteDir = (Join-Path ([Environment]::GetFolderPath("MyDocuments")) "Drone Sim website"),
    [int]$Port = 8080,
    [ValidateSet("quick", "standard", "deep")]
    [string]$Mode = "quick",
    [double]$MaxBudgetUsd = 2.50,
    [int]$MaxTurns = 150,
    [string]$Instruction = "",
    [switch]$SkipNmap,
    [switch]$NonInteractive
)

$ErrorActionPreference = "Stop"

# 1. Ensure ~/.local/bin (where strix.exe lives) is on PATH
$LocalBin = Join-Path $env:USERPROFILE ".local\bin"
if (Test-Path $LocalBin) {
    $env:PATH = "$LocalBin;$env:PATH"
}

# Always wipe any previously cached Strix CLI config so old models/keys are NEVER reused
$cfgPath = Join-Path $env:USERPROFILE ".strix\cli-config.json"
if (Test-Path $cfgPath) {
    Remove-Item $cfgPath -Force -ErrorAction SilentlyContinue
}

Write-Host "=======================================================" -ForegroundColor Cyan
Write-Host "  Strix Security Assessment Launcher" -ForegroundColor Cyan
Write-Host "=======================================================" -ForegroundColor Cyan

$strixCmd = Get-Command strix -ErrorAction SilentlyContinue
if (-not $strixCmd) {
    Write-Error "strix CLI not found. Run: uv tool install strix-agent"
}
Write-Host "[OK] Found $(strix --version)" -ForegroundColor Green

# 2. Check Docker Desktop
Write-Host "`nChecking Docker Desktop..." -ForegroundColor Cyan
$dockerVer = docker info --format "{{.ServerVersion}}" 2>$null
if ($LASTEXITCODE -ne 0 -or -not $dockerVer) {
    Write-Host "`n[STOP] Docker Desktop is not running yet!" -ForegroundColor Yellow
    Write-Host "  1. Press the Windows key, open 'Docker Desktop'."
    Write-Host "  2. Wait ~15-25 seconds until the bottom-left says 'Engine running'."
    Write-Host "  3. Run this launcher again."
    Read-Host "`nPress Enter to close"
    exit 1
}
Write-Host "[OK] Docker Engine $dockerVer is running." -ForegroundColor Green

# 3. Prompt for Model, optional API Base, and API Key (no Gemini default, never persisted)
if (-not [string]::IsNullOrWhiteSpace($Model)) {
    $env:STRIX_LLM = $Model.Trim()
}
if (-not [string]::IsNullOrWhiteSpace($ApiBase)) {
    $env:LLM_API_BASE = $ApiBase.Trim()
    $env:STRIX_API_TYPE = "chat_completions"
}

if ([string]::IsNullOrWhiteSpace($env:STRIX_LLM)) {
    Write-Host "`nSelect which AI model to run for this scan:" -ForegroundColor Cyan
    Write-Host "  [1] Mammouth AI - Qwen (https://api.mammouth.ai/v1)"
    Write-Host "  [2] Local Qwen (LM Studio - http://127.0.0.1:1234/v1)"
    Write-Host "  [3] OpenRouter - Qwen3-Coder"
    Write-Host "  [4] Anthropic Claude Sonnet 4.5"
    Write-Host "  [5] OpenAI GPT-5.4"
    Write-Host "  [6] Google Gemini 2.5 Flash"
    Write-Host "  [7] Enter a custom model / API base URL"
    $pick = (Read-Host "Choice (1-7)").Trim()

    switch ($pick) {
        "1" {
            Write-Host "  Available Mammouth Qwen IDs: qwen3-coder | qwen3.8-2.4t-a95b | qwen3.8-27b | qwen3.5-397b-a17b" -ForegroundColor DarkGray
            $mId = Read-Host "Mammouth Qwen model [press Enter for qwen3-coder]"
            if ([string]::IsNullOrWhiteSpace($mId)) { $mId = "qwen3-coder" }
            $mId = $mId.Trim() -replace "^openai/", ""
            $env:STRIX_LLM = "openai/$mId"
            $env:LLM_API_BASE = "https://api.mammouth.ai/v1"
            $env:STRIX_API_TYPE = "chat_completions"
        }
        "2" {
            $lmId = Read-Host "LM Studio model identifier [press Enter for qwen3.5-9b]"
            if ([string]::IsNullOrWhiteSpace($lmId)) { $lmId = "qwen3.5-9b" }
            $lmId = $lmId.Trim() -replace "^openai/", ""
            $env:STRIX_LLM = "openai/$lmId"
            $env:LLM_API_BASE = "http://127.0.0.1:1234/v1"
            $env:STRIX_API_TYPE = "chat_completions"
            $env:LLM_API_KEY = "lm-studio"
        }
        "3" { $env:STRIX_LLM = "openrouter/qwen/qwen3-coder" }
        "4" { $env:STRIX_LLM = "anthropic/claude-sonnet-4-5" }
        "5" { $env:STRIX_LLM = "openai/gpt-5.4" }
        "6" { $env:STRIX_LLM = "gemini/gemini-2.5-flash" }
        "7" {
            $customModel = Read-Host "Enter LiteLLM model string (for OpenAI-compatible gateways, prefix with openai/)"
            if ([string]::IsNullOrWhiteSpace($customModel)) {
                Write-Host "[STOP] Model name cannot be empty." -ForegroundColor Yellow
                exit 1
            }
            $env:STRIX_LLM = $customModel.Trim()
            $inputBase = Read-Host "Optional custom API Base URL (e.g. https://api.mammouth.ai/v1, or press Enter to skip)"
            if (-not [string]::IsNullOrWhiteSpace($inputBase)) {
                $env:LLM_API_BASE = $inputBase.Trim()
                $env:STRIX_API_TYPE = "chat_completions"
            }
        }
        default {
            Write-Host "[STOP] Invalid selection '$pick'." -ForegroundColor Yellow
            exit 1
        }
    }
}

if ([string]::IsNullOrWhiteSpace($env:LLM_API_KEY)) {
    if (-not [string]::IsNullOrWhiteSpace($env:LLM_API_BASE) -and $env:LLM_API_BASE -match "127\.0\.0\.1|localhost") {
        $env:LLM_API_KEY = "local-no-key-needed"
    }
    else {
        $inputKey = Read-Host "Paste API Key for $($env:STRIX_LLM) (this run only, never saved)"
        if ([string]::IsNullOrWhiteSpace($inputKey)) {
            Write-Host "[STOP] An API key is required for cloud providers." -ForegroundColor Yellow
            exit 1
        }
        $env:LLM_API_KEY = $inputKey.Trim()
    }
}

# 4. Start Local Web Server for "Lights On" & Verify HTTP 200 OK
$serverProc = $null
$extraTargets = @()
try {
    if ([string]::IsNullOrWhiteSpace($Target)) {
        if (-not (Test-Path $SiteDir)) {
            Write-Error "Website folder not found at '$SiteDir'. Pass -SiteDir or -Target explicitly."
        }

        Write-Host "`nStarting local server for 'Lights On' ($SiteDir) on port $Port..." -ForegroundColor Cyan
        $argString = "-m http.server $Port --bind 0.0.0.0 --directory `"$SiteDir`""
        $serverProc = Start-Process -FilePath "python" `
            -ArgumentList $argString `
            -PassThru -WindowStyle Hidden

        Start-Sleep -Seconds 2
        if ($serverProc.HasExited) {
            Write-Error "Local HTTP server exited unexpectedly (port $Port may already be in use)."
        }

        $probe = Invoke-WebRequest -Uri "http://127.0.0.1:$Port" -UseBasicParsing -TimeoutSec 5
        if ($probe.StatusCode -ne 200) {
            Write-Error "Expected HTTP 200 from local server, got $($probe.StatusCode)."
        }

        # Stage lightweight web source files (excluding huge .zip game builds) for White-Box + Live HTTP scan
        $stageDir = Join-Path $PSScriptRoot ".lights_on_source"
        if (Test-Path $stageDir) { Remove-Item $stageDir -Recurse -Force }
        New-Item -ItemType Directory -Path $stageDir | Out-Null
        foreach ($item in @("index.html", "CNAME", "images")) {
            $srcPath = Join-Path $SiteDir $item
            if (Test-Path $srcPath) {
                Copy-Item -Path $srcPath -Destination $stageDir -Recurse -Force
            }
        }

        $Target = "http://host.docker.internal:$Port"
        $extraTargets += @("--target", $stageDir)
        Write-Host "[OK] Verified HTTP 200 OK on http://localhost:$Port (Docker URL: $Target)" -ForegroundColor Green
        Write-Host "[OK] Staged web source files in $stageDir for combined code + live testing" -ForegroundColor Green
    }

    $argsList = @(
        "--target", $Target
    ) + $extraTargets + @(
        "--scan-mode", $Mode,
        "--max-budget", "$MaxBudgetUsd",
        "--max-turns", "$MaxTurns",
        "--scope-mode", "full"
    )

    $effectiveInstruction = $Instruction.Trim()
    if (-not $SkipNmap) {
        $strixSkillsDir = Join-Path $PSScriptRoot "strix_skills"
        $scannerPath = Join-Path $PSScriptRoot ".agents\skills\nmap\scripts\scanner.py"
        if (-not (Test-Path $scannerPath)) {
            $scannerPath = Join-Path $PSScriptRoot "strix\skills\Nmapping\scripts\scanner.py"
        }

        if ((Test-Path $strixSkillsDir) -and (Test-Path $scannerPath)) {
            $argsList += @(
                "--skills-dir", $strixSkillsDir,
                "--skills", "custom/nmapping,tooling/nmap",
                "--workspace-file", "${scannerPath}:scripts/scanner.py"
            )
            $nmapDirective = "Run the Nmapping port and service discovery scan first using exec_command with tty=true and yield_time_ms=15000: 'python3 /workspace/scripts/scanner.py $Target -sV -oJ /tmp/nmap_scan.json -oM /tmp/nmap_scan.md' (always pass tty=true on terminal commands so output is captured on the first call). Inspect any discovered open services within scope, and include the Nmapping port/service/banner/TLS findings in your final report."
            if ([string]::IsNullOrWhiteSpace($effectiveInstruction)) {
                $effectiveInstruction = $nmapDirective
            }
            else {
                $effectiveInstruction = "$nmapDirective`n`n$effectiveInstruction"
            }
            Write-Host "[OK] Enabled Nmapping skill (custom/nmapping) + /workspace/scripts/scanner.py" -ForegroundColor Green
        }
        else {
            Write-Warning "Nmapping skill files not found; continuing without custom Nmapping skill."
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($effectiveInstruction)) {
        $argsList += @("--instruction", $effectiveInstruction)
    }

    if ($NonInteractive) {
        $argsList += "-n"
    }

    Write-Host "`nLaunching Strix with model: $($env:STRIX_LLM)" -ForegroundColor Green
    Write-Host "Command: strix $($argsList -join ' ')`n" -ForegroundColor DarkGray
    & strix @argsList
}
finally {
    if ($null -ne $serverProc -and -not $serverProc.HasExited) {
        Write-Host "`nStopping temporary local 'Lights On' web server..." -ForegroundColor Cyan
        Stop-Process -Id $serverProc.Id -Force -ErrorAction SilentlyContinue
    }
    # Wipe Strix's auto-saved cli-config.json AND clear session env vars so keys/models never stick!
    if (Test-Path $cfgPath) {
        Remove-Item $cfgPath -Force -ErrorAction SilentlyContinue
    }
    Remove-Item Env:\STRIX_LLM -ErrorAction SilentlyContinue
    Remove-Item Env:\LLM_API_KEY -ErrorAction SilentlyContinue
    Remove-Item Env:\LLM_API_BASE -ErrorAction SilentlyContinue
    Remove-Item Env:\STRIX_API_TYPE -ErrorAction SilentlyContinue
}

Write-Host "`nDone! (Model & API key cleared from disk.) Run '.\view_strix_results.bat' anytime to view reports." -ForegroundColor Green
