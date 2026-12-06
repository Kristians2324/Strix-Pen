---
name: nmapping
description: Mandatory pure-Python Nmap-style TCP port discovery, firewall state verification, and service/banner/HTTP/TLS fingerprinting workflow using /workspace/scripts/scanner.py inside the Strix sandbox.
---

# Nmapping — Port, Service & TLS Reconnaissance Playbook

When this skill is loaded, always execute an Nmapping network & service discovery pass against the in-scope target host(s) early in the assessment and include the port/service/banner/TLS findings in your final report.

## 1. Sandbox Scanner Location

Strix stages the zero-dependency Python 3 scanner into the container workspace at:
- `/workspace/scripts/scanner.py`

*(Native `nmap` is also available in the sandbox if secondary NSE/version confirmation is needed, but always run `/workspace/scripts/scanner.py` so structured JSON/Markdown Nmapping telemetry is captured consistently across targets.)*

## 2. Standard Execution Sequence

> **Important (`exec_command` settings):** Always pass `tty=true` and `yield_time_ms=15000` when calling `exec_command` for `scanner.py` (and other CLI tools) so output is returned on the first call without non-TTY polling failures, and write output files to `/tmp/`.

### Step 1 — Fast Top-Port & Service Discovery (`-sV`)
Run the curated ~95 common infrastructure/web/database/dev port sweep with service, banner, HTTP header/`<title>`, and TLS protocol/cipher inspection against the in-scope target (with `tty=true`, `yield_time_ms=15000`):

```bash
python3 /workspace/scripts/scanner.py <target> -sV -oJ /tmp/nmap_scan.json -oM /tmp/nmap_scan.md
```

- `<target>` can be a URL (e.g. `http://host.docker.internal:8080`), hostname, IP, or explicitly authorized CIDR block. Any non-standard port in a target URL is automatically included in the scan.
- Keep `--concurrency` bounded (`-c 150` to `-c 200` locally, `-c 50` to `-c 100` on remote hosts) so targets are never flooded.

### Step 2 — Targeted Range or Firewall State Check (When Relevant)
- **Custom port range** (e.g., checking adjacent local dev/API ports):
  ```bash
  python3 /workspace/scripts/scanner.py <target> -p 22,80,443,3000-3010,5000,8000-8090,8443 -sV
  ```
- **Firewall state classification (`open` vs `closed` vs `filtered`)**:
  ```bash
  python3 /workspace/scripts/scanner.py <target> -p 22,80,443,3389,8080,8443 --show-all -Pn
  ```

### Step 3 — Feed Discovered Attack Surface Into Testing & Reporting
1. Read the stdout table directly (or `/tmp/nmap_scan.md`) and record a findings note.
2. Investigate any unexpected exposed HTTP/API/admin/database services discovered on the in-scope target within authorized scope rules.
3. Summarize the Nmapping port table (**Port**, **State**, **Reason**, **Latency**, **Service**, **Banner / TLS Details**) in the `Methodology` / `Technical Analysis` section of the final penetration test report.
