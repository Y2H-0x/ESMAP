"""Validate the target, build Nmap arguments, and convert results into a report."""

from __future__ import annotations

import re
import ipaddress
import shlex
import time
from typing import Any
from urllib.parse import urlsplit

import nmap


DEFAULT_SCAN_ARGUMENTS = ("-sV", "-T3", "--top-ports", "1000")
ALLOWED_SIMPLE_FLAGS = {
    "-A",
    "-F",
    "-n",
    "-O",
    "-Pn",
    "-sn",
    "-v",
    "-vv",
    "--open",
    "--reason",
    "--version-light",
    "--version-all",
}


def normalize_target(raw_target: str) -> str:
    """Normalize a target and restrict scans to localhost or a loopback IP."""
    value = raw_target.strip()
    if not value:
        raise ValueError("Target cannot be empty.")

    if value.startswith(("http://", "https://")):
        parsed = urlsplit(value)
        if parsed.username or parsed.password:
            raise ValueError("Credentials are not allowed in a target URL.")
        hostname = (parsed.hostname or "").strip().rstrip(".")
        if not hostname:
            raise ValueError("Invalid target URL: missing hostname.")
    else:
        candidate = re.split(r"[;?#]", value, maxsplit=1)[0].strip()
        if not candidate:
            raise ValueError("Target cannot be empty.")
        host_part, separator, _ = candidate.partition("/")
        try:
            address = ipaddress.ip_address(host_part)
        except ValueError:
            hostname = host_part.strip().rstrip(".")
        else:
            if separator:
                try:
                    network = ipaddress.ip_network(candidate, strict=False)
                except ValueError as error:
                    raise ValueError("Invalid IP CIDR target.") from error
                if network.num_addresses != 1 or not network.network_address.is_loopback:
                    raise ValueError("Only a single loopback IP address is allowed; network ranges are not.")
                return str(network.network_address)
            if not address.is_loopback:
                raise ValueError("This version only accepts localhost or a loopback IP address.")
            return str(address)

    if not hostname:
        raise ValueError("Invalid target.")
    if hostname.lower() == "localhost":
        return "localhost"
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError as error:
        raise ValueError("This version only accepts localhost or a loopback IP address.") from error
    if not address.is_loopback:
        raise ValueError("This version only accepts localhost or a loopback IP address.")
    return str(address)

def normalize_ports(raw_ports: str) -> str:
    """Validate ports and ranges, converting spaces and commas to Nmap syntax."""
    value = re.sub(r"\s*-\s*", "-", raw_ports.strip())
    if not value:
        raise ValueError("Enter at least one port.")

    tokens = re.split(r"[,\s]+", value)
    normalized: list[str] = []
    seen: set[str] = set()
    for token in tokens:
        if not re.fullmatch(r"\d+(?:-\d+)?", token):
            raise ValueError("Use only port numbers and ranges, such as 80,443 or 1-1024.")
        bounds = token.split("-", maxsplit=1)
        start = int(bounds[0])
        end = int(bounds[-1])
        if not 1 <= start <= 65535 or not 1 <= end <= 65535 or start > end:
            raise ValueError("Ports must be between 1 and 65535, and ranges must be ascending.")
        if token not in seen:
            normalized.append(token)
            seen.add(token)
    return ",".join(normalized)


def normalize_scan_arguments(raw_arguments: str) -> list[str]:
    """Parse user-entered scan options, allowing a limited safe set of Nmap flags."""
    if not raw_arguments.strip():
        return list(DEFAULT_SCAN_ARGUMENTS)

    try:
        tokens = shlex.split(raw_arguments)
    except ValueError as error:
        raise ValueError("Could not parse scan options. Check your quotes.") from error
    if not tokens:
        return list(DEFAULT_SCAN_ARGUMENTS)

    normalized: list[str] = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token == "-p":
            if index + 1 >= len(tokens):
                raise ValueError("The -p option requires ports, for example: -p 80,443")
            normalized.extend(("-p", normalize_ports(tokens[index + 1])))
            index += 2
            continue
        if token.startswith("-p") and token != "-p":
            port_value = token[2:]
            if port_value == "-":
                normalized.append("-p-")
            else:
                normalized.append(f"-p{normalize_ports(port_value)}")
            index += 1
            continue
        if token == "--top-ports":
            if index + 1 >= len(tokens) or not tokens[index + 1].isdigit():
                raise ValueError("--top-ports requires a positive port count.")
            count = int(tokens[index + 1])
            if not 1 <= count <= 65535:
                raise ValueError("--top-ports must be between 1 and 65535.")
            normalized.extend((token, str(count)))
            index += 2
            continue
        if token.startswith("--top-ports="):
            count_value = token.partition("=")[2]
            if not count_value.isdigit() or not 1 <= int(count_value) <= 65535:
                raise ValueError("--top-ports must be between 1 and 65535.")
            normalized.append(f"--top-ports={int(count_value)}")
            index += 1
            continue
        if token in ALLOWED_SIMPLE_FLAGS or re.fullmatch(r"-T[1-5]", token):
            normalized.append(token)
            index += 1
            continue
        if re.fullmatch(r"-s[STUVC]+", token):
            normalized.append(token)
            index += 1
            continue
        raise ValueError(f"Unsupported or unsafe Nmap option: {token}")

    return normalized


def run_scan(arguments: list[str], target: str) -> tuple[dict[str, Any], float]:
    """Run python-nmap against a validated loopback target and return elapsed seconds."""
    validated_target = normalize_target(target)
    started_at = time.monotonic()
    scanner = nmap.PortScanner()
    result = scanner.scan(hosts=validated_target, arguments=" ".join(arguments))
    duration = round(time.monotonic() - started_at, 2)
    return result, duration


def _script_text(script_data: Any) -> str:
    """Convert NSE data to readable text while handling unexpected data shapes."""
    if not isinstance(script_data, dict):
        return ""
    return "\n".join(f"{name}: {output}" for name, output in script_data.items())


def build_report(
    scan_result: dict[str, Any], target: str, command: str, duration: float
) -> dict[str, Any]:
    """Extract host, port, and script data using get to avoid KeyError."""
    scan_data = scan_result.get("scan", {})
    if not isinstance(scan_data, dict):
        scan_data = {}
    host_data = scan_data.get(target, {})
    if not host_data and scan_data:
        host_data = next(iter(scan_data.values()), {})
    if not isinstance(host_data, dict):
        host_data = {}

    status_data = host_data.get("status", {})
    host_status = status_data.get("state", "unknown") if isinstance(status_data, dict) else str(status_data)
    counts = {"open": 0, "filtered": 0, "closed": 0}
    ports: list[dict[str, Any]] = []

    for protocol in ("tcp", "udp"):
        protocol_data = host_data.get(protocol, {})
        if not isinstance(protocol_data, dict):
            continue
        for port_number, port_info in protocol_data.items():
            if not isinstance(port_info, dict):
                continue
            state = str(port_info.get("state", "unknown"))
            if state == "open":
                counts["open"] += 1
            elif "filtered" in state:
                counts["filtered"] += 1
            elif state == "closed":
                counts["closed"] += 1
            product_parts = [
                str(port_info.get("product", "")),
                str(port_info.get("version", "")),
                str(port_info.get("extrainfo", "")),
            ]
            product_version = " ".join(part for part in product_parts if part) or "-"
            ports.append(
                {
                    "port": int(port_number),
                    "protocol": protocol,
                    "state": state,
                    "service": port_info.get("name", "-"),
                    "product_version": product_version,
                    "scripts": _script_text(port_info.get("script", {})) or "-",
                }
            )

    host_script_data = host_data.get("hostscript", [])
    host_scripts = ""
    if isinstance(host_script_data, list):
        host_scripts = "\n".join(
            f"{item.get('id', 'script')}: {item.get('output', '')}"
            for item in host_script_data
            if isinstance(item, dict)
        )

    ports.sort(key=lambda item: (item.get("protocol", ""), item.get("port", 0)))
    return {
        "target": target,
        "command": command,
        "host_status": host_status,
        "duration_seconds": duration,
        "counts": counts,
        "ports": ports,
        "host_scripts": host_scripts,
    }