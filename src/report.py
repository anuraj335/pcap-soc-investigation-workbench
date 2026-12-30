"""Build a Markdown investigation report from capture and local case data."""
from datetime import datetime, timezone
from hashlib import sha256


def make_report(
    result: dict,
    filename: str,
    analyst_notes: str = "",
    case: dict | None = None,
    file_bytes: bytes | None = None,
) -> str:
    protocols = result["protocols"].to_markdown(index=False)
    conversations = result["conversations"].head(10).to_markdown(index=False)
    findings = result["findings"]
    finding_text = "\n".join(
        f"- **{item['severity']} — {item['title']}**: {item['detail']}" for item in findings
    ) or "- No heuristic findings were raised by this demo. Review the packet summaries manually."
    notes = analyst_notes.strip() or "No analyst notes added."
    if case:
        case_section = f"""## Case

- **Case ID:** {case.get('case_id', 'Unsaved')}
- **Finding:** {case.get('title', 'Not selected')}
- **Category:** {case.get('category', 'Not set')}
- **Severity:** {case.get('severity', 'Not set')}
- **Status:** {case.get('status', 'New')}
- **Case notes:** {case.get('notes', '') or 'No case notes added.'}
"""
    else:
        case_section = ""
    capture_hash = sha256(file_bytes).hexdigest() if file_bytes is not None else "Not provided"
    return f"""# PCAP Investigation Report

- **Capture:** `{filename}`
- **SHA-256:** `{capture_hash}`
- **Generated (UTC):** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')}
- **Packets analyzed:** {result['packet_count']:,}
- **Capture window (UTC):** {result['start_time']} to {result['end_time']}

{case_section}
## Protocol summary

{protocols}

## Largest conversations

{conversations}

## Items for analyst review

{finding_text}

## Analyst notes and conclusion

{notes}

> This report summarizes packet metadata and simple heuristics. It does not establish that activity is malicious. Validate findings in context.
"""
