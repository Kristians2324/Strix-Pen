#!/usr/bin/env python3
"""Pure-Python asynchronous TCP port, host discovery, and service scanner.

Runs directly with the Python 3 standard library (no nmap.exe or third-party
packages required). Designed for authorized network diagnostics, local dev
auditing, firewall verification, and service/TLS inspection.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import ipaddress
import json
import re
import socket
import ssl
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable
from urllib.parse import urlsplit

# Curated common TCP ports (infrastructure, databases, Windows/Linux services, local dev)
TOP_PORTS: list[int] = [
    20, 21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 179, 389,
    443, 445, 465, 514, 515, 548, 587, 631, 636, 873, 990, 993, 995, 1080,
    1433, 1434, 1521, 1723, 1883, 2049, 2082, 2083, 2181, 2375, 2376, 3000,
    3001, 3128, 3268, 3306, 3389, 3690, 4000, 4200, 4369, 4443, 5000, 5001,
    5173, 5432, 5601, 5672, 5900, 5985, 5986, 6379, 6443, 6667, 7001, 7474,
    8000, 8008, 8080, 8081, 8088, 8181, 8443, 8500, 8883, 8888, 9000, 9042,
    9090, 9092, 9100, 9200, 9300, 9418, 9443, 10000, 11211, 15672, 27017,
    27018, 50000, 50051,
]

DISCOVERY_PORTS: list[int] = [80, 443, 22, 445, 3389, 135, 8080, 8443]

TLS_PORTS: set[int] = {443, 465, 636, 990, 993, 995, 2083, 2376, 4443, 5986, 6443, 8443, 8883, 9443}
HTTP_PORTS: set[int] = {
    80, 81, 3000, 3001, 4000, 4200, 5000, 5001, 5173, 5601, 5985, 7474,
    8000, 8008, 8080, 8081, 8088, 8181, 8500, 8888, 9000, 9090, 9200, 15672,
}

COMMON_SERVICES: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain",
    80: "http", 88: "kerberos", 110: "pop3", 111: "rpcbind", 135: "msrpc",
    139: "netbios-ssn", 143: "imap", 389: "ldap", 443: "https",
    445: "microsoft-ds", 465: "smtps", 587: "submission", 631: "ipp",
    636: "ldaps", 993: "imaps", 995: "pop3s", 1433: "ms-sql-s",
    1521: "oracle", 1883: "mqtt", 2049: "nfs", 2181: "zookeeper",
    2375: "docker", 2376: "docker-tls", 3000: "http-dev", 3306: "mysql",
    3389: "ms-wbt-server", 5000: "http-alt", 5173: "vite-dev",
    5432: "postgresql", 5672: "amqp", 5900: "vnc", 5985: "wsman",
    5986: "wsmans", 6379: "redis", 6443: "kubernetes-api", 8000: "http-alt",
    8080: "http-proxy", 8443: "https-alt", 8888: "http-alt", 9000: "http-alt",
    9090: "prometheus", 9092: "kafka", 9200: "elasticsearch", 11211: "memcached",
    27017: "mongodb", 50051: "grpc",
}

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
MAX_HOSTS_DEFAULT = 1024
DEFAULT_OPEN_TIMEOUT = 1.2
# Windows TCP stack retries SYN twice (~2.05s) before raising ConnectionRefusedError.
WINDOWS_RST_TIMEOUT = 2.5


@dataclass
class PortResult:
    port: int
    protocol: str = "tcp"
    state: str = "closed"
    reason: str = ""
    latency_ms: float | None = None
    service: str = ""
    banner: str = ""
    tls_info: dict[str, str] = field(default_factory=dict)


@dataclass
class HostResult:
    target: str
    ip: str
    hostname: str = ""
    alive: bool = False
    discovery_reason: str = ""
    scan_duration_s: float = 0.0
    ports: list[PortResult] = field(default_factory=list)


def parse_ports(port_spec: str | None) -> list[int]:
    """Parse an Nmap-style port specification (e.g. '22,80,443,8000-8010' or '-')."""
    if not port_spec:
        return list(TOP_PORTS)
    spec = port_spec.strip()
    if spec == "-":
        return list(range(1, 65536))

    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if part.upper().startswith("T:"):
            part = part[2:].strip()
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start = int(start_s) if start_s.strip() else 1
            end = int(end_s) if end_s.strip() else 65535
            if start < 1 or end > 65535 or start > end:
                raise ValueError(f"Invalid port range: {part}")
            ports.update(range(start, end + 1))
        else:
            port = int(part)
            if port < 1 or port > 65535:
                raise ValueError(f"Port out of range (1-65535): {port}")
            ports.add(port)
    return sorted(ports)


def _normalize_target_token(token: str) -> str:
    """Normalize URL or host:port inputs into a clean host, IP, or CIDR string."""
    if "://" in token:
        parsed = urlsplit(token)
        if not parsed.hostname:
            raise ValueError(f"Invalid URL target: {token}")
        return parsed.hostname

    if token.startswith("[") and "]" in token:
        return token[1 : token.index("]")]

    # Strip accidental ':port' on hostnames/IPv4 while leaving IPv6 literals intact
    if token.count(":") == 1 and "/" not in token:
        host_part, port_part = token.rsplit(":", 1)
        if host_part and port_part.isdigit():
            return host_part

    return token


def _extract_explicit_ports(raw_targets: Iterable[str]) -> set[int]:
    """Extract explicit ':port' values from URL or host:port targets."""
    explicit: set[int] = set()
    for item in raw_targets:
        for raw_token in item.split(","):
            token = raw_token.strip()
            if not token:
                continue
            if "://" in token:
                parsed = urlsplit(token)
                if parsed.port and 1 <= parsed.port <= 65535:
                    explicit.add(parsed.port)
            elif token.startswith("[") and "]:" in token:
                _, _, port_s = token.rpartition("]:")
                if port_s.isdigit() and 1 <= int(port_s) <= 65535:
                    explicit.add(int(port_s))
            elif token.count(":") == 1 and "/" not in token:
                _, port_s = token.rsplit(":", 1)
                if port_s.isdigit() and 1 <= int(port_s) <= 65535:
                    explicit.add(int(port_s))
    return explicit


def expand_targets(raw_targets: Iterable[str], max_hosts: int = MAX_HOSTS_DEFAULT) -> list[str]:
    """Expand hostnames, IPs, URLs, comma-separated targets, and CIDR blocks."""
    expanded: list[str] = []
    for item in raw_targets:
        for raw_token in item.split(","):
            raw_token = raw_token.strip()
            if not raw_token:
                continue
            token = _normalize_target_token(raw_token)
            if "/" in token:
                net = ipaddress.ip_network(token, strict=False)
                hosts = list(net.hosts()) if net.num_addresses > 2 else list(net)
                if len(expanded) + len(hosts) > max_hosts:
                    raise ValueError(
                        f"Target count exceeds limit ({max_hosts}). Narrow CIDR scope or pass --max-hosts."
                    )
                expanded.extend(str(ip) for ip in hosts)
            else:
                if len(expanded) + 1 > max_hosts:
                    raise ValueError(f"Target count exceeds limit ({max_hosts}).")
                expanded.append(token)
    return expanded


def resolve_target_ips(target: str) -> tuple[list[str], str]:
    """Resolve hostname/IP into ordered candidate IPs (IPv4 preferred) and reverse/DNS hostname."""
    infos = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)

    # Check if caller explicitly supplied an IP literal
    is_ip_literal = False
    try:
        ipaddress.ip_address(target)
        is_ip_literal = True
    except ValueError:
        pass

    v4_ips: list[str] = []
    v6_ips: list[str] = []
    for family, _, _, _, sockaddr in infos:
        addr = sockaddr[0]
        if family == socket.AF_INET and addr not in v4_ips:
            v4_ips.append(addr)
        elif family == socket.AF_INET6 and addr not in v6_ips:
            v6_ips.append(addr)

    ordered = (v6_ips + v4_ips) if (is_ip_literal and ":" in target) else (v4_ips + v6_ips)
    if not ordered:
        raise OSError(f"No address records found for {target}")

    primary_ip = ordered[0]
    hostname = target
    if is_ip_literal:
        try:
            hostname = socket.gethostbyaddr(primary_ip)[0]
        except OSError:
            hostname = ""

    # On dual-stack loopback ('localhost' -> 127.0.0.1 and ::1), keep both so
    # IPv4-only (Python/Docker) and IPv6-only (Node/Vite) local listeners are both detected.
    try:
        if len(ordered) > 1 and all(ipaddress.ip_address(a).is_loopback for a in ordered):
            return ordered, hostname
    except ValueError:
        pass

    return [primary_ip], hostname


def resolve_target(target: str) -> tuple[str, str]:
    """Resolve hostname/IP and optional reverse DNS (returns primary IP and hostname)."""
    ips, hostname = resolve_target_ips(target)
    return ips[0], hostname


def infer_service_name(port: int) -> str:
    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def clean_banner(raw: bytes, max_len: int = 120) -> str:
    text = raw.decode("utf-8", errors="replace").strip()
    text = re.sub(r"\s+", " ", text)
    return text[:max_len]


def _format_http_host(host_header: str, port: int) -> str:
    bare = host_header.strip("[]")
    if ":" in bare:
        formatted = f"[{bare}]"
    else:
        formatted = bare
    if port not in (80, 443):
        return f"{formatted}:{port}"
    return formatted


def _sni_hostname(host_header: str) -> str | None:
    """Return valid DNS SNI hostname, or None if host_header is an IP literal (RFC 6066)."""
    bare = host_header.strip("[]")
    try:
        ipaddress.ip_address(bare)
        return None
    except ValueError:
        return bare or None


async def probe_http(
    host_header: str,
    ip: str,
    port: int,
    use_tls: bool,
    timeout: float,
) -> tuple[str, dict[str, str]]:
    """Send a lightweight HTTP GET request and optionally inspect TLS metadata."""
    tls_meta: dict[str, str] = {}
    ssl_ctx: ssl.SSLContext | None = None
    if use_tls:
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(
            ip,
            port,
            ssl=ssl_ctx,
            server_hostname=_sni_hostname(host_header) if use_tls else None,
        ),
        timeout=timeout,
    )
    try:
        if use_tls:
            ssl_obj = writer.get_extra_info("ssl_object")
            if ssl_obj is not None:
                tls_meta["version"] = ssl_obj.version() or ""
                cipher = ssl_obj.cipher()
                if cipher:
                    tls_meta["cipher"] = cipher[0]
                der = ssl_obj.getpeercert(binary_form=True)
                if der:
                    tls_meta["cert_bytes"] = str(len(der))

        req = (
            f"GET / HTTP/1.1\r\n"
            f"Host: {_format_http_host(host_header, port)}\r\n"
            f"User-Agent: Python-Project-Scanner/1.0\r\n"
            f"Connection: close\r\n\r\n"
        )
        writer.write(req.encode("ascii", errors="ignore"))
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        chunks: list[bytes] = []
        first = await asyncio.wait_for(reader.read(4096), timeout=timeout)
        if first:
            chunks.append(first)
            total = len(first)
            while total < 8192 and b"</title>" not in b"".join(chunks).lower():
                try:
                    more = await asyncio.wait_for(reader.read(8192 - total), timeout=min(0.4, timeout))
                except asyncio.TimeoutError:
                    break
                if not more:
                    break
                chunks.append(more)
                total += len(more)
        data = b"".join(chunks)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

    if not data:
        return "", tls_meta

    text = data.decode("utf-8", errors="replace")
    lines = text.splitlines()
    status_line = lines[0].strip() if lines else ""
    server_hdr = ""
    for line in lines[1:25]:
        if not line.strip():
            break
        if line.lower().startswith("server:"):
            server_hdr = line.split(":", 1)[1].strip()
            break
    title_match = TITLE_RE.search(text)
    title = re.sub(r"\s+", " ", title_match.group(1)).strip()[:60] if title_match else ""

    parts = [
        p
        for p in (
            status_line,
            f"Server: {server_hdr}" if server_hdr else "",
            f"Title: {title}" if title else "",
        )
        if p
    ]
    return " | ".join(parts)[:140], tls_meta


async def inspect_open_port(
    host_label: str,
    ip: str,
    port: int,
    timeout: float,
) -> tuple[str, dict[str, str]]:
    """Grab service banner or HTTP/TLS metadata on a confirmed open port."""
    use_tls = port in TLS_PORTS
    if use_tls or port in HTTP_PORTS:
        try:
            banner, tls_meta = await probe_http(host_label, ip, port, use_tls=use_tls, timeout=timeout)
            if banner or tls_meta:
                return banner, tls_meta
        except Exception:
            pass

    # Try reading a spontaneous banner first (SSH, SMTP, FTP, Redis, etc.)
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
        try:
            try:
                raw = await asyncio.wait_for(reader.read(512), timeout=min(0.8, timeout))
                if raw:
                    return clean_banner(raw), {}
            except asyncio.TimeoutError:
                pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
    except Exception:
        return "", {}

    # Fallback: try plain HTTP probe on custom web ports
    try:
        banner, _ = await probe_http(host_label, ip, port, use_tls=False, timeout=timeout)
        if banner.startswith("HTTP/"):
            return banner, {}
    except Exception:
        pass

    return "", {}


async def _try_connect_once(
    sem: asyncio.Semaphore,
    ip: str,
    port: int,
    timeout: float,
) -> tuple[str, str, float | None, str]:
    """Attempt a single TCP connection, returning (state, reason, latency_ms, ip)."""
    async with sem:
        t0 = time.perf_counter()
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return "open", "syn-ack", latency_ms, ip
        except asyncio.TimeoutError:
            return "filtered", "no-response", None, ip
        except ConnectionRefusedError:
            return "closed", "conn-refused", None, ip
        except OSError as exc:
            return "filtered", exc.__class__.__name__, None, ip


async def scan_single_port(
    sem: asyncio.Semaphore,
    host_label: str,
    ip: str | list[str],
    port: int,
    timeout: float,
    service_detection: bool,
) -> PortResult:
    """Attempt TCP connect to one port (across dual-stack loopback if applicable) and classify state."""
    service = infer_service_name(port)
    candidate_ips = [ip] if isinstance(ip, str) else list(ip)

    if len(candidate_ips) == 1:
        state, reason, latency_ms, winning_ip = await _try_connect_once(
            sem, candidate_ips[0], port, timeout
        )
    else:
        tasks = [
            asyncio.create_task(_try_connect_once(sem, cand_ip, port, timeout))
            for cand_ip in candidate_ips
        ]
        state, reason, latency_ms, winning_ip = "filtered", "no-response", None, candidate_ips[0]
        try:
            for fut in asyncio.as_completed(tasks):
                cand_state, cand_reason, cand_lat, cand_ip = await fut
                if cand_state == "open":
                    state, reason, latency_ms, winning_ip = cand_state, cand_reason, cand_lat, cand_ip
                    break
                if cand_state == "closed" and state != "open":
                    state, reason, latency_ms, winning_ip = cand_state, cand_reason, cand_lat, cand_ip
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    if state != "open":
        return PortResult(port=port, state=state, reason=reason, service=service)

    banner = ""
    tls_info: dict[str, str] = {}
    if service_detection:
        banner, tls_info = await inspect_open_port(
            host_label, winning_ip, port, timeout=max(timeout, 2.0)
        )
        if banner.startswith("HTTP/") and service == "unknown":
            service = "https" if (port in TLS_PORTS or tls_info) else "http"
        elif banner.startswith("SSH-") and service == "unknown":
            service = "ssh"

    return PortResult(
        port=port,
        state="open",
        reason="syn-ack",
        latency_ms=latency_ms,
        service=service,
        banner=banner,
        tls_info=tls_info,
    )


async def _probe_discovery_port(
    sem: asyncio.Semaphore,
    ip: str,
    port: int,
    timeout: float,
) -> tuple[bool, str]:
    async with sem:
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return True, f"tcp-open:{port}"
        except ConnectionRefusedError:
            return True, f"tcp-rst:{port}"
        except (asyncio.TimeoutError, OSError):
            return False, "no-response"


async def discover_host_tcp(
    sem: asyncio.Semaphore,
    ip: str | list[str],
    timeout: float,
) -> tuple[bool, str]:
    """Unprivileged concurrent TCP reachability probe: both open and conn-refused prove a host is alive."""
    candidate_ips = [ip] if isinstance(ip, str) else list(ip)
    tasks = [
        asyncio.create_task(_probe_discovery_port(sem, cand_ip, port, timeout))
        for port in DISCOVERY_PORTS
        for cand_ip in candidate_ips
    ]
    try:
        for fut in asyncio.as_completed(tasks):
            alive, reason = await fut
            if alive:
                return True, reason
        return False, "no-response"
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def scan_host(
    target: str,
    ports: list[int],
    sem: asyncio.Semaphore,
    timeout: float,
    ping_only: bool,
    skip_discovery: bool,
    service_detection: bool,
    show_all: bool,
) -> HostResult:
    t0 = time.perf_counter()
    try:
        ips, hostname = await asyncio.to_thread(resolve_target_ips, target)
    except OSError as exc:
        return HostResult(
            target=target,
            ip="unresolved",
            alive=False,
            discovery_reason=f"dns-error ({exc})",
            scan_duration_s=round(time.perf_counter() - t0, 3),
        )

    display_ip = "/".join(ips) if len(ips) > 1 else ips[0]
    host_res = HostResult(target=target, ip=display_ip, hostname=hostname)

    if ping_only:
        alive, reason = await discover_host_tcp(sem, ips, timeout)
        host_res.alive = alive
        host_res.discovery_reason = reason
        host_res.scan_duration_s = round(time.perf_counter() - t0, 3)
        return host_res

    if not skip_discovery:
        alive, reason = await discover_host_tcp(sem, ips, timeout)
        host_res.alive = alive
        host_res.discovery_reason = reason
        if not alive:
            host_res.scan_duration_s = round(time.perf_counter() - t0, 3)
            return host_res
    else:
        host_res.alive = True
        host_res.discovery_reason = "user-set (-Pn)"

    host_label = hostname or target
    ip_arg: str | list[str] = ips if len(ips) > 1 else ips[0]
    tasks = [
        scan_single_port(sem, host_label, ip_arg, port, timeout, service_detection)
        for port in ports
    ]
    results = await asyncio.gather(*tasks)

    if any(r.state in ("open", "closed") for r in results):
        host_res.alive = True

    host_res.ports = [r for r in results if show_all or r.state == "open"]
    host_res.scan_duration_s = round(time.perf_counter() - t0, 3)
    return host_res


def format_report(results: list[HostResult], ping_only: bool, total_ports: int, elapsed_s: float) -> str:
    lines: list[str] = []
    timestamp = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines.append(f"Python Network Scan started at {timestamp}")
    lines.append("-" * 78)

    up_count = 0
    for host in results:
        label = f"{host.target} ({host.ip})" if host.target != host.ip else host.ip
        if host.hostname and host.hostname not in label:
            label += f" [{host.hostname}]"

        if not host.alive:
            if len(results) <= 10:
                lines.append(f"Host: {label} is DOWN ({host.discovery_reason})")
            continue

        up_count += 1
        lines.append(
            f"Scan report for {label} [UP via {host.discovery_reason}, {host.scan_duration_s:.2f}s]"
        )
        if ping_only:
            continue

        if not host.ports:
            lines.append(f"  No open TCP ports shown (scanned {total_ports} ports).")
            lines.append("")
            continue

        lines.append(f"  {'PORT':<10} {'STATE':<10} {'REASON':<14} {'LATENCY':<10} {'SERVICE':<15} DETAILS")
        for p in host.ports:
            port_col = f"{p.port}/{p.protocol}"
            lat_col = f"{p.latency_ms:.1f}ms" if p.latency_ms is not None else "-"
            details_parts: list[str] = []
            if p.tls_info.get("version"):
                cipher = p.tls_info.get("cipher", "")
                details_parts.append(f"TLS:{p.tls_info['version']}" + (f" ({cipher})" if cipher else ""))
            if p.banner:
                details_parts.append(p.banner)
            details = " | ".join(details_parts)
            lines.append(
                f"  {port_col:<10} {p.state:<10} {p.reason:<14} {lat_col:<10} {p.service:<15} {details}"
            )
        lines.append("")

    lines.append("-" * 78)
    lines.append(
        f"Scan done: {len(results)} target(s) ({up_count} host(s) up) scanned in {elapsed_s:.2f} seconds"
    )
    return "\n".join(lines)


def format_markdown(results: list[HostResult], total_ports: int, elapsed_s: float) -> str:
    md: list[str] = [
        "# Network Scan Report",
        "",
        f"- **Generated**: {dt.datetime.now().isoformat(timespec='seconds')}",
        f"- **Targets Scanned**: {len(results)} ({sum(1 for h in results if h.alive)} up)",
        f"- **Ports Checked per Host**: {total_ports}",
        f"- **Elapsed Time**: {elapsed_s:.2f}s",
        "",
    ]
    for host in results:
        if not host.alive:
            continue
        md.append(f"## Host: `{host.target}` (`{host.ip}`)")
        md.append(f"- **Status**: Up (`{host.discovery_reason}`) in {host.scan_duration_s:.2f}s")
        if not host.ports:
            md.append("- **Open Ports**: None detected in scanned range.\n")
            continue
        md.append("")
        md.append("| Port | State | Reason | Latency | Service | Banner / TLS Details |")
        md.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for p in host.ports:
            lat = f"{p.latency_ms:.1f} ms" if p.latency_ms is not None else "-"
            tls_str = f"{p.tls_info.get('version', '')} {p.tls_info.get('cipher', '')}".strip()
            detail = " — ".join(x for x in (tls_str, p.banner) if x).replace("|", "\\|")
            md.append(
                f"| `{p.port}/{p.protocol}` | `{p.state}` | `{p.reason}` | {lat} | `{p.service}` | {detail or '-'} |"
            )
        md.append("")
    return "\n".join(md)


def _effective_timeout(args: argparse.Namespace, target_count: int) -> float:
    if args.timeout is not None:
        return args.timeout
    needs_rst_classification = args.show_all or args.ping_only or (target_count > 1 and not args.skip_discovery)
    if sys.platform == "win32" and needs_rst_classification:
        return WINDOWS_RST_TIMEOUT
    return DEFAULT_OPEN_TIMEOUT


async def async_main(args: argparse.Namespace) -> int:
    try:
        targets = expand_targets(args.targets, max_hosts=args.max_hosts)
        ports = [] if args.ping_only else parse_ports(args.ports)
        if not args.ping_only and not args.ports:
            extra_ports = _extract_explicit_ports(args.targets)
            if extra_ports:
                ports = sorted(set(ports) | extra_ports)
    except ValueError as exc:
        print(f"[!] Invalid input: {exc}", file=sys.stderr)
        return 2

    if not targets:
        print("[!] No targets specified.", file=sys.stderr)
        return 2

    # Automatically skip pre-discovery when scanning a single target (matches common developer expectations)
    skip_discovery = args.skip_discovery or (len(targets) == 1 and not args.ping_only)
    timeout = _effective_timeout(args, len(targets))
    concurrency = max(1, args.concurrency)
    sem = asyncio.Semaphore(concurrency)
    host_sem = asyncio.Semaphore(max(1, min(64, concurrency)))

    async def _scan_target(target: str) -> HostResult:
        async with host_sem:
            return await scan_host(
                target=target,
                ports=ports,
                sem=sem,
                timeout=timeout,
                ping_only=args.ping_only,
                skip_discovery=skip_discovery,
                service_detection=args.service_info,
                show_all=args.show_all,
            )

    t_start = time.perf_counter()
    results = list(await asyncio.gather(*(_scan_target(t) for t in targets)))
    elapsed_s = round(time.perf_counter() - t_start, 3)

    report_text = format_report(
        results, ping_only=args.ping_only, total_ports=len(ports), elapsed_s=elapsed_s
    )
    print(report_text)

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "timestamp": dt.datetime.now().isoformat(timespec="seconds"),
            "elapsed_seconds": elapsed_s,
            "ports_scanned_count": len(ports),
            "hosts": [asdict(h) for h in results],
        }
        out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"[+] Saved JSON report to {out_path}")

    if args.markdown_out:
        md_path = Path(args.markdown_out)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(format_markdown(results, len(ports), elapsed_s), encoding="utf-8")
        print(f"[+] Saved Markdown report to {md_path}")

    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Pure-Python asynchronous network & port scanner (no external nmap binary required)."
    )
    parser.add_argument(
        "targets",
        nargs="+",
        help="Target hostname(s), IP(s), URL(s), comma-separated hosts, or CIDR range (e.g. 127.0.0.1, 192.168.1.0/24).",
    )
    parser.add_argument(
        "-p",
        "--ports",
        default=None,
        help="Port list/ranges (e.g. '22,80,443,8000-8100', '-' for 1-65535). Defaults to curated top ~95 TCP ports.",
    )
    parser.add_argument(
        "-sn",
        "--ping-only",
        action="store_true",
        help="Host discovery only (TCP reachability sweep, no port scan).",
    )
    parser.add_argument(
        "-Pn",
        "--skip-discovery",
        action="store_true",
        help="Treat all targets as online and scan ports directly.",
    )
    parser.add_argument(
        "-sV",
        "--service-info",
        action="store_true",
        help="Probe open ports for banners, HTTP headers/titles, and TLS version/cipher details.",
    )
    parser.add_argument(
        "--show-all",
        action="store_true",
        help="Show closed and filtered ports in addition to open ports (useful for firewall rule checks).",
    )
    parser.add_argument(
        "-c",
        "--concurrency",
        type=int,
        default=200,
        help="Max concurrent socket connections (default: 200).",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=None,
        help="Per-port connection timeout in seconds (default: 1.2s; 2.5s on Windows for --show-all/-sn).",
    )
    parser.add_argument(
        "--max-hosts",
        type=int,
        default=MAX_HOSTS_DEFAULT,
        help=f"Safety cap on expanded CIDR host count (default: {MAX_HOSTS_DEFAULT}).",
    )
    parser.add_argument(
        "-oJ",
        "--json",
        dest="json_out",
        default=None,
        help="Write structured JSON scan output to this path.",
    )
    parser.add_argument(
        "-oM",
        "--markdown",
        dest="markdown_out",
        default=None,
        help="Write a Markdown table report to this path.",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return asyncio.run(async_main(args))


if __name__ == "__main__":
    raise SystemExit(main())
