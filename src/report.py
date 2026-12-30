"""Build a concise Markdown investigation report from analyzer output."""
from datetime import datetime, timezone


def make_report(result: dict, filename: str, analyst_notes: str = "") -> str:
    protocols = result["protocols"].to_markdown(index=False)
    conversations = result["conversations"].head(10).to_markdown(index=False)
    findings = result["findings"]
    finding_text = "\n".join(
        f"- **{item['severity']} — {item['title']}**: {item['detail']}" for item in findings
    ) or "- No heuristic findings were raised by this demo. Review the packet summaries manually."
    notes = analyst_notes.strip() or "No analyst notes added."
    return f"""# PCAP Investigation Report

- **Capture:** `{filename}`
- **Generated (UTC):** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')}
- **Packets analyzed:** {result['packet_count']:,}
- **Capture window (UTC):** {result['start_time']} to {result['end_time']}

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
