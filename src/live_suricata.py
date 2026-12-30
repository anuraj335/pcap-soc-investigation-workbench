"""Bounded reader for Suricata EVE JSON event logs."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

MAX_LOG_BYTES = 5 * 1024 * 1024
MAX_EVENTS = 10_000


def read_eve_events(path: str | Path, max_bytes: int = MAX_LOG_BYTES,
                    max_events: int = MAX_EVENTS) -> list[dict[str, Any]]:
    """Read the newest complete JSONL records from an EVE log within fixed bounds."""
    eve_path = Path(path)
    if not eve_path.is_file():
        return []
    with eve_path.open("rb") as stream:
        stream.seek(0, 2)
        size = stream.tell()
        stream.seek(max(0, size - max_bytes))
        chunk = stream.read(max_bytes)
    if size > max_bytes:
        first_newline = chunk.find(b"\n")
        chunk = chunk[first_newline + 1:] if first_newline >= 0 else b""

    events = []
    for line in chunk.splitlines()[-max_events:]:
        try:
            value = json.loads(line)
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        if isinstance(value, dict) and value.get("event_type"):
            events.append(value)
    return events


def summarize_event(event: dict[str, Any]) -> dict[str, Any]:
    """Normalize common EVE event fields for display while retaining the raw record."""
    kind = str(event.get("event_type", "unknown"))
    alert = event.get("alert") if isinstance(event.get("alert"), dict) else {}
    proto = event.get("proto", "")
    details = ""
    if kind == "alert":
        details = str(alert.get("signature", "Suricata alert"))
    elif kind == "dns":
        dns = event.get("dns") or {}
        rrname = dns.get("rrname", "") if isinstance(dns, dict) else ""
        details = f"DNS {dns.get('type', '')} {rrname}".strip()
    elif kind == "http":
        http = event.get("http") or {}
        details = f"HTTP {http.get('http_method', '')} {http.get('hostname', '')}{http.get('url', '')}".strip()
    elif kind == "tls":
        tls = event.get("tls") or {}
        details = f"TLS {tls.get('sni', '')}".strip()
    else:
        flow = event.get("flow") or {}
        details = f"{kind} {flow.get('state', '')}".strip()

    return {
        "timestamp": event.get("timestamp", ""),
        "event_type": kind,
        "source": event.get("src_ip", ""),
        "source_port": event.get("src_port", ""),
        "destination": event.get("dest_ip", ""),
        "destination_port": event.get("dest_port", ""),
        "protocol": proto,
        "severity": alert.get("severity", "") if kind == "alert" else "",
        "signature": alert.get("signature", "") if kind == "alert" else "",
        "category": alert.get("category", "") if kind == "alert" else "",
        "summary": details,
        "flow_id": str(event.get("flow_id", "")),
        "raw": event,
    }
