# Strix AI Security Assessment — Lights On Evaluation

Automated workflow and orchestration scripts for running **Strix (`strix-agent`)** — an open-source multi-agent AI application security testing framework — against the local **Drone Sim — Lights On** web application inside an isolated Docker sandbox.

---

## Features

- **Combined SAST + DAST Workflow:** Automatically hosts the target site locally (`http://localhost:8080`), verifies `HTTP 200 OK` reachability, and stages lightweight web source files (`index.html`, `CNAME`, `images/`) so Strix evaluates both static source code and live HTTP behavior simultaneously.
- **Sandboxed Container Execution:** All scanning, proxying (`Caido`), headless browser verification (`Chromium`), and static checks (`opengrep`, `gitleaks`, `trivy`) execute inside an isolated Kali Linux Docker container.
- **Built-In Cost & Turn Guardrails:** Enforces configurable `--max-budget` (USD) and `--max-turns` circuit breakers alongside `--scope-mode full`.
- **Interactive Local Report Viewer:** Launches Strix's local `127.0.0.1` web dashboard (`strix view`) to inspect the agent execution tree, threat model, coverage ledger, and SARIF/Markdown reports.

---

## Quick Start

### Prerequisites
- **Python 3.12+**
- **Strix CLI:**
  ```powershell
  uv tool install strix-agent
  ```
- **Docker Desktop** *(required when running a live scan; not needed to view saved reports)*
- **LLM API Key** *(e.g., Gemini, OpenAI, Anthropic, or OpenRouter — prompted automatically on first run)*

### 1. Run an Assessment
```powershell
powershell -ExecutionPolicy Bypass -File .\run_strix_audit.ps1 -NonInteractive
```
*(On Windows, you can also double-click `run_strix_lights_on.bat`.)*

You can also override target, scan intensity, or caps:
```powershell
powershell -ExecutionPolicy Bypass -File .\run_strix_audit.ps1 -Mode standard -MaxBudgetUsd 3.00 -MaxTurns 150 -NonInteractive
```

### 2. Open the Local Report Viewer
```powershell
.\view_strix_results.bat
```

---

## Project Structure

```text
├── .vscode/
│   └── tasks.json              # VS Code tasks for launching scans & opening the viewer
├── run_strix_audit.ps1         # End-to-end local server staging, health check & Strix launcher
├── run_strix_lights_on.bat     # One-click scan launcher
├── view_strix_results.bat      # Opens the local `strix view` browser dashboard
└── .gitignore                  # Excludes cloned Strix source, runtime logs/DBs, and secrets
```
