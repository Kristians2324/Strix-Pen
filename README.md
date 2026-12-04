# Strix AI Security Assessment — Lights On Evaluation

Automated workflow and scan artifacts evaluating **Strix (`strix-agent`)** — an open-source multi-agent AI application security testing framework — against the local **Drone Sim — Lights On** web application inside an isolated Docker sandbox.

---

## Quick Start

### Prerequisites
- **Python 3.12+**
- **Strix CLI:** `uv tool install strix-agent`
- **Docker Desktop** *(required only when running a new live scan; not needed to view saved reports)*

### Run a New Scan
```powershell
powershell -ExecutionPolicy Bypass -File .\run_strix_audit.ps1 -NonInteractive
```
*(Or double-click `run_strix_lights_on.bat`.)*

### View Saved Report Dashboard
```powershell
.\view_strix_results.bat
```
