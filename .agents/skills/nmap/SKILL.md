---
name: nmap
description: >-
  Use this skill when the user asks for Nmap-style network scanning, host
  discovery, TCP port auditing, service/banner/TLS fingerprinting, or firewall
  rule verification using Python directly inside the project (no external
  nmap.exe binary required).
---

# Python Network Discovery & Port Scanning Skill

This skill performs Nmap-style host discovery, port scanning, firewall state checks, and service/HTTP/TLS fingerprinting **purely in Python** inside the project—no external `nmap` / `.exe` binary or third-party `pip` packages are required.

## Bundled Python Scanner

Always run the bundled standard-library scanner script from the project root:
- Script: [scanner.py](./scripts/scanner.py)
- Runtime: Python 3 (`asyncio`, `socket`, `ssl`, `ipaddress`, `json`)

```powershell
python .agents/skills/nmap/scripts/scanner.py --help
```

## 1. Scope & Authorization Guardrails

1. **Confirm target scope**: Verify the exact hostname, IP, or CIDR range with the user before scanning anything outside `localhost` (`127.0.0.1` / `::1`) or explicitly specified lab/LAN addresses.
2. **Stay non-destructive**: Only perform TCP connect checks, banner reads, and standard HTTP `GET /` or TLS handshake metadata inspection. Keep `--concurrency` reasonable (`100`–`400` locally, `50`–`150` over WAN/VPN) so targets are never flooded.

## 2. Progressive Scanning Workflow

Run scans in fast, targeted stages from the project working directory rather than scanning all 65,535 ports with heavy probes upfront:

### Stage 1: Subnet Host Discovery (`-sn`)
When given a CIDR subnet (e.g., `192.168.1.0/24`), identify live hosts first via unprivileged concurrent TCP reachability probes (`open` and `conn-refused` both confirm a live host):
```powershell
python .agents/skills/nmap/scripts/scanner.py 192.168.1.0/24 -sn -oJ hosts.json
```

### Stage 2: Fast Open-Port Discovery
Scan curated common ports (~95 infrastructure, database, Windows/Linux, and dev ports) or a custom range first:
```powershell
# Default curated top ports (fast, ~1-2s)
python .agents/skills/nmap/scripts/scanner.py <target>

# Specific ports or ranges
python .agents/skills/nmap/scripts/scanner.py <target> -p 22,80,443,3000-3010,5432,8000-8100

# Full 1-65535 TCP sweep on a local/LAN host
python .agents/skills/nmap/scripts/scanner.py <target> -p - -c 400 -t 0.8 -oJ open_ports.json
```

### Stage 3: Service, Banner, HTTP & TLS Fingerprinting (`-sV`)
Pass the discovered open ports into `-sV` to grab spontaneous banners (SSH, SMTP, FTP, Redis, etc.), HTTP status/Server headers/page `<title>`, and TLS protocol/cipher details, saving reports directly into the project:
```powershell
python .agents/skills/nmap/scripts/scanner.py <target> -p <open_ports> -sV -oJ scan_results.json -oM scan_report.md
```

### Stage 4: Firewall Rule Verification (`--show-all`)
When verifying whether specific ports are `open` (`syn-ack`), `closed` (`conn-refused` / host reachable, no listener), or `filtered` (`no-response` / dropped by firewall):
```powershell
python .agents/skills/nmap/scripts/scanner.py <target> -p 22,80,443,3389,8080 --show-all -Pn
```

## 3. Programmatic Python Usage in the Project

If another Python module in the project needs scan data directly instead of CLI execution, import the coroutine helpers from [scanner.py](./scripts/scanner.py) or read the JSON output (`-oJ scan_results.json`):

```python
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(".agents/skills/nmap/scripts").resolve()))
import scanner  # noqa: E402

async def run() -> None:
    sem = asyncio.Semaphore(200)
    # Note: on Windows, pass timeout>=2.5 if show_all=True or ping_only=True so TCP RST is captured.
    result = await scanner.scan_host(
        target="localhost",
        ports=scanner.parse_ports("80,443,3000,5000,8000,8080"),
        sem=sem,
        timeout=1.2,
        ping_only=False,
        skip_discovery=True,
        service_detection=True,
        show_all=False,
    )
    for port in result.ports:
        print(port.port, port.state, port.service, port.banner)

asyncio.run(run())
```

## 4. Validation & Reporting

1. **Check command exit status (`0`)**: Ensure `Scan done:` appears in output and no DNS/input errors occurred before reporting port states.
2. **Summarize clearly**: Present findings in a Markdown table showing **Host/IP**, **Port**, **State**, **Reason** (`syn-ack`, `conn-refused`, `no-response`), **Latency**, **Service**, and **Banner / TLS Details**.
