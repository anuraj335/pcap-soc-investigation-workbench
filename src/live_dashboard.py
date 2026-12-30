"""Private-lab dashboard for local Suricata EVE JSON logs."""
from __future__ import annotations

from hashlib import sha256
import os
from pathlib import Path

import pandas as pd
import streamlit as st

from case_store import get_case, list_cases, save_case
from live_suricata import read_eve_events, summarize_event

ROOT = Path(__file__).resolve().parents[1]
CASE_DB = Path(os.environ.get("SOC_CASE_DB", ROOT / ".case_state" / "soc_cases.sqlite3"))
EVE_PATH = Path(os.environ.get("SURICATA_EVE_PATH", "/var/log/suricata/eve.json"))


def _event_finding(event: dict) -> dict:
    summary = summarize_event(event)
    identity = "|".join((summary["timestamp"], summary["flow_id"], summary["signature"],
                        summary["source"], summary["destination"]))
    event_id = sha256(identity.encode("utf-8", errors="replace")).hexdigest()[:16]
    return {
        "finding_id": f"suricata:{event_id}",
        "severity": str(summary["severity"] or "Review"),
        "title": summary["signature"] or "Suricata rule alert",
        "category": summary["category"] or "Suricata alert",
        "detail": (f"{summary['timestamp']} | {summary['source']}:{summary['source_port']} → "
                   f"{summary['destination']}:{summary['destination_port']} | "
                   f"{summary['protocol']} | flow {summary['flow_id']}"),
        "source": summary["source"],
        "event_count": 1,
    }


def render_live_dashboard() -> None:
    st.title("🛡️ Private Lab SOC Workbench")
    st.caption("Live Suricata EVE events from a sensor you operate in an authorized lab.")
    st.warning("Rule alerts are leads for analyst review. They are not confirmed incidents or automatic threat verdicts.")
    st.info(f"Reading local sensor log at `{EVE_PATH}`. This dashboard is intended for localhost or a trusted private network.")

    @st.fragment(run_every=5)
    def live_view() -> None:
        if not EVE_PATH.is_file():
            st.error("The EVE log is not available yet. Check the sensor and the shared log path.")
            st.caption("Expected a newline-delimited JSON log written by Suricata.")
            return

        raw_events = read_eve_events(EVE_PATH)
        rows = [summarize_event(event) for event in raw_events]
        frame = pd.DataFrame(rows)
        if frame.empty:
            st.metric("Events in recent log window", "0")
            st.caption("Waiting for Suricata events. The page checks the log every five seconds.")
            return

        alert_rows = [row for row in rows if row["event_type"] == "alert"]
        latest = rows[-1]["timestamp"] if rows else ""
        a, b, c = st.columns(3)
        a.metric("Events in recent log window", f"{len(rows):,}")
        b.metric("Rule alerts", f"{len(alert_rows):,}")
        c.metric("Latest event (UTC)", latest or "Unknown")

        event_types = sorted(frame["event_type"].dropna().unique().tolist())
        selected_types = st.multiselect("Event types", event_types, default=event_types, key="live-event-types")
        filtered = frame[frame["event_type"].isin(selected_types)]
        st.subheader("Recent network events")
        display_cols = ["timestamp", "event_type", "source", "source_port", "destination",
                        "destination_port", "protocol", "severity", "summary"]
        st.dataframe(filtered[display_cols].tail(1_000), width="stretch", hide_index=True)

        st.subheader("Analyst alert review")
        if not alert_rows:
            st.caption("No Suricata rule alerts are present in the current log window. This does not establish that traffic is benign.")
        else:
            labels = [f"{row['timestamp']} · {row['signature']} · {row['source']} → {row['destination']}" for row in alert_rows]
            chosen_index = st.selectbox("Select an alert", range(len(alert_rows)),
                                        format_func=lambda index: labels[index], key="live-alert-selection")
            event = alert_rows[chosen_index]["raw"]
            finding = _event_finding(event)
            alert_hash = "suricata-live"
            existing = get_case(CASE_DB, alert_hash, finding["finding_id"])
            with st.expander("Selected alert details", expanded=True):
                st.json(event)
            with st.form(f"live-case-{finding['finding_id']}"):
                statuses = ["New", "Investigating", "Escalated", "Closed"]
                prior_status = existing["status"] if existing else "New"
                status = st.selectbox("Case status", statuses, index=statuses.index(prior_status),
                                      key=f"live-status-{finding['finding_id']}")
                notes = st.text_area("Analyst notes", value=existing["notes"] if existing else "",
                                     placeholder="Record what was checked and what evidence supports the assessment.",
                                     key=f"live-notes-{finding['finding_id']}")
                if st.form_submit_button("Save analyst review"):
                    saved = save_case(CASE_DB, alert_hash, finding, status, notes)
                    st.success(f"Saved case {saved['case_id']} as {saved['status']}.")

        st.subheader("Saved live cases")
        cases = list_cases(CASE_DB, "suricata-live")
        if cases:
            case_frame = pd.DataFrame(cases)
            st.dataframe(case_frame[["case_id", "title", "severity", "status", "updated_at", "notes"]],
                         width="stretch", hide_index=True)
        else:
            st.caption("No analyst cases saved yet.")

    live_view()
