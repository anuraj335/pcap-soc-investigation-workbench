"""Extract a small set of network metadata from PCAP files for analyst review."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
from io import BytesIO
from typing import Any

import pandas as pd
from scapy.all import DNS, DNSQR, IP, IPv6, TCP, UDP, rdpcap

MAX_PACKETS = 100_000


def _decode_name(value: Any) -> str:
    if isinstance(value, bytes):
        return value.rstrip(b".\x00").decode("utf-8", errors="replace")
    return str(value).rstrip(".") if value else ""


def analyze_pcap(uploaded_file: bytes) -> dict[str, Any]:
    """Parse uploaded PCAP bytes and return JSON-friendly tables and summaries."""
    packets = rdpcap(BytesIO(uploaded_file), count=MAX_PACKETS + 1)
    if len(packets) > MAX_PACKETS:
        raise ValueError(f"Capture exceeds the {MAX_PACKETS:,}-packet demo limit.")
    if not packets:
        raise ValueError("The capture contains no packets.")

    rows = []
    dns_rows = []
    protocol_counts: Counter[str] = Counter()
    conversations: dict[tuple, dict[str, Any]] = {}
    source_counts: Counter[str] = Counter()

    for packet in packets:
        timestamp = datetime.fromtimestamp(float(packet.time), tz=timezone.utc)
        ip_layer = packet.getlayer(IP) or packet.getlayer(IPv6)
        src = ip_layer.src if ip_layer else "unknown"
        dst = ip_layer.dst if ip_layer else "unknown"
        sport = dport = None
        protocol = "Other"
        if packet.haslayer(TCP):
            layer = packet[TCP]
            sport, dport, protocol = int(layer.sport), int(layer.dport), "TCP"
        elif packet.haslayer(UDP):
            layer = packet[UDP]
            sport, dport, protocol = int(layer.sport), int(layer.dport), "UDP"
        elif packet.haslayer(IP):
            protocol = str(packet[IP].proto)
        elif packet.haslayer(IPv6):
            protocol = f"IPv6 next-header {packet[IPv6].nh}"
        if packet.haslayer(DNS):
            protocol = "DNS"
        elif packet.haslayer(TCP) and (sport in (80, 8080) or dport in (80, 8080)):
            protocol = "HTTP (port-based)"

        protocol_counts[protocol] += 1
        source_counts[src] += 1
        rows.append({
            "time": timestamp,
            "source": src,
            "destination": dst,
            "source_port": sport,
            "destination_port": dport,
            "protocol": protocol,
            "bytes": len(packet),
            "tcp_flags": str(packet[TCP].flags) if packet.haslayer(TCP) else "",
        })

        left = (src, sport)
        right = (dst, dport)
        key = tuple(sorted((left, right), key=str))
        conv = conversations.setdefault(key, {
            "endpoint_a": f"{left[0]}:{left[1] if left[1] is not None else '-'}",
            "endpoint_b": f"{right[0]}:{right[1] if right[1] is not None else '-'}",
            "packets": 0,
            "bytes": 0,
            "protocol": protocol,
        })
        conv["packets"] += 1
        conv["bytes"] += len(packet)

        if packet.haslayer(DNS) and packet[DNS].qd and packet[DNS].qr == 0:
            query = packet[DNS].qd
            domain = _decode_name(query.qname)
            dns_rows.append({"time": timestamp, "source": src, "domain": domain,
                             "query_type": int(query.qtype)})

    events = pd.DataFrame(rows)
    dns = pd.DataFrame(dns_rows, columns=["time", "source", "domain", "query_type"])
    conv_df = pd.DataFrame(conversations.values()).sort_values(
        ["packets", "bytes"], ascending=False, ignore_index=True
    )
    top_sources = pd.DataFrame(source_counts.most_common(), columns=["source", "packets"])
    protocol_df = pd.DataFrame(protocol_counts.items(), columns=["protocol", "packets"])
    protocol_df = protocol_df.sort_values("packets", ascending=False, ignore_index=True)

    findings = []
    for source, count in source_counts.items():
        if count >= 20:
            findings.append({
                "severity": "Review",
                "title": "High packet volume from one source",
                "detail": f"{source} appears in {count} packets. Volume alone does not establish malicious activity.",
                "source": source,
            })
    if len(dns) >= 10:
        repeated = dns.groupby("domain").size().sort_values(ascending=False)
        for domain, count in repeated[repeated >= 5].items():
            findings.append({"severity": "Info", "title": "Repeated DNS query",
                             "detail": f"{domain} was queried {int(count)} times.", "source": "DNS"})

    return {
        "events": events,
        "dns": dns,
        "conversations": conv_df,
        "protocols": protocol_df,
        "top_sources": top_sources,
        "findings": findings,
        "packet_count": len(packets),
        "start_time": events["time"].min(),
        "end_time": events["time"].max(),
    }
