"""Export scan summaries as TXT or JSON."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any


REPORT_DIRECTORY = Path("reports")


def save_report(report: dict[str, Any], file_format: str) -> Path:
    """Save a timestamped TXT or JSON report in the reports directory."""
    if file_format not in {"txt", "json"}:
        raise ValueError("Supported formats are txt and json only.")

    REPORT_DIRECTORY.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    path = REPORT_DIRECTORY / f"ezmap_{timestamp}.{file_format}"
    if file_format == "json":
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        return path

    counts = report.get("counts", {})
    lines = [
        "EZMAP local scan report",
        f"Target: {report.get('target', '-')}",
        f"Command: {report.get('command', '-')}",
        f"Host status: {report.get('host_status', 'unknown')}",
        f"Duration: {report.get('duration_seconds', 0)} seconds",
        f"Open: {counts.get('open', 0)} | Filtered: {counts.get('filtered', 0)} | Closed: {counts.get('closed', 0)}",
        "",
        "Port/Protocol | State | Service | Product & Version | NSE Scripts",
    ]
    for port in report.get("ports", []):
        lines.append(
            f"{port.get('port', '?')}/{port.get('protocol', '?')} | {port.get('state', '?')} | "
            f"{port.get('service', '-')} | {port.get('product_version', '-')} | {port.get('scripts', '-')}"
        )
    if report.get("host_scripts"):
        lines.extend(["", "Host NSE scripts:", str(report.get("host_scripts", ""))])
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path