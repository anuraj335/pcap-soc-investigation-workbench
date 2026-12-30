"""PCAP SOC Investigation Workbench — local, read-only traffic triage demo."""
from hashlib import sha256
import os
from pathlib import Path
import sys

import pandas as pd
import plotly.express as px
import streamlit as st

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT / "src"))
from analyzer import analyze_pcap, events_for_finding
from case_store import get_case, list_cases, save_case
from report import make_report

SOC_MODE = os.environ.get("SOC_MODE", "pcap").strip().lower()
CASE_DB = ROOT / ".case_state" / "soc_cases.sqlite3"
PUBLIC_DEMO_MODE = os.environ.get("PUBLIC_DEMO_MODE", "true").lower() in {"1", "true", "yes"}
st.set_page_config(page_title="PCAP SOC Investigation Workbench", page_icon="🛡️", layout="wide")

if not PUBLIC_DEMO_MODE and SOC_MODE == "live":
    from live_dashboard import render_live_dashboard
    render_live_dashboard()
    st.stop()


@st.cache_data(show_spinner=False, max_entries=4)
def cached_analysis(capture_bytes: bytes):
    return analyze_pcap(capture_bytes)


st.title("🛡️ PCAP SOC Investigation Workbench")
st.caption("A local workflow for exploring packet evidence and documenting analyst-reviewed cases.")
st.info("This demo does not use Wazuh or make automatic threat verdicts. Use only captures you are authorized to analyze.")

if PUBLIC_DEMO_MODE:
    st.caption("Public demo mode is read-only. Choose a bundled capture to explore.")
    sample_choice = st.selectbox(
        "Bundled capture",
        ["Public SYN-flood lab capture", "Synthetic example"],
        help="The public capture is a 5,000-packet excerpt from a published Mininet lab exercise.",
    )
    if sample_choice == "Public SYN-flood lab capture":
        demo_path = ROOT / "data" / "tcp_syn_lab_attack_sample.pcap"
        filename = "tcp_syn_lab_attack_sample.pcap (published lab PCAP excerpt)"
    else:
        demo_path = ROOT / "data" / "demo.pcap"
        filename = "demo.pcap (synthetic)"
    data = demo_path.read_bytes() if demo_path.exists() else b""
else:
    uploaded = st.file_uploader("Upload a PCAP or PCAPNG file", type=["pcap", "pcapng", "cap"])
    use_demo = st.checkbox("Use a bundled sample capture", value=uploaded is None)
    if uploaded is not None:
        data = uploaded.getvalue()
        filename = uploaded.name
    elif use_demo:
        sample_choice = st.selectbox(
            "Bundled capture",
            ["Public SYN-flood lab capture", "Synthetic example"],
        )
        if sample_choice == "Public SYN-flood lab capture":
            demo_path = ROOT / "data" / "tcp_syn_lab_attack_sample.pcap"
            filename = "tcp_syn_lab_attack_sample.pcap (published lab PCAP excerpt)"
        else:
            demo_path = ROOT / "data" / "demo.pcap"
            filename = "demo.pcap (synthetic)"
        data = demo_path.read_bytes() if demo_path.exists() else b""
    else:
        data = b""
        filename = ""

if not data:
    st.warning("Choose a capture or select the synthetic demo capture to begin.")
    st.stop()

try:
    with st.spinner("Parsing capture metadata…"):
        result = cached_analysis(data)
except ValueError as exc:
    st.error(str(exc))
    st.stop()
except Exception:
    st.error("The capture could not be analyzed. Try a smaller PCAP/PCAPNG file and check the console for details.")
    st.stop()

capture_hash = sha256(data).hexdigest()

if filename.startswith("tcp_syn_lab_attack_sample"):
    with st.expander("Real capture source and context", expanded=True):
        st.markdown(
            "This is the first 5,000 packets from the **TCP-SYN attack 3_17-3_25.pcap** "
            "in the [SDN-TCP-SYN ATTACK-DDOS DATASET on Mendeley Data](https://data.mendeley.com/datasets/236bd4cjmk/2). "
            "The dataset authors describe a SYN-flood exercise generated in a Mininet lab, alongside a separate normal-traffic capture. "
            "It is a real packet capture from a controlled lab exercise, not a live production incident. "
            "The dataset is licensed CC BY 4.0. See [data/ATTRIBUTION.md](https://github.com/anuraj335/pcap-soc-investigation-workbench/blob/main/data/ATTRIBUTION.md) for attribution and modification details."
        )
        st.caption("The prompts below are basic review cues. They do not label the capture as malicious or replace analyst validation.")

with st.sidebar:
    st.header("Evidence filters")
    protocols = sorted(result["events"]["protocol"].dropna().unique().tolist())
    selected_protocols = st.multiselect("Protocols", protocols, default=protocols)
    sources = sorted(result["events"]["source"].dropna().unique().tolist())
    selected_sources = st.multiselect("Sources", sources, default=sources)
    destinations = sorted(result["events"]["destination"].dropna().unique().tolist())
    selected_destinations = st.multiselect("Destinations", destinations, default=destinations)
    search_text = st.text_input("Search packet fields", placeholder="IP, protocol, or TCP flags")
    min_bytes = st.number_input("Minimum packet size", min_value=0, value=0, step=1)

filtered = result["events"]
filtered = filtered[filtered["protocol"].isin(selected_protocols)]
filtered = filtered[filtered["source"].isin(selected_sources)]
filtered = filtered[filtered["destination"].isin(selected_destinations)]
filtered = filtered[filtered["bytes"] >= min_bytes]
if search_text.strip():
    needle = search_text.strip().lower()
    searchable = filtered[["source", "destination", "protocol", "tcp_flags"]].fillna("").astype(str)
    mask = searchable.apply(lambda column: column.str.lower().str.contains(needle, regex=False)).any(axis=1)
    filtered = filtered[mask]

c1, c2, c3, c4 = st.columns(4)
c1.metric("Packets in capture", f"{result['packet_count']:,}")
c2.metric("Visible packets", f"{len(filtered):,}")
c3.metric("Protocols", f"{result['protocols'].shape[0]}")
c4.metric("Review prompts", f"{len(result['findings'])}")

overview_tab, case_tab, evidence_tab, report_tab = st.tabs(
    ["Overview", "Incidents & cases", "Packet evidence", "Export report"]
)

with overview_tab:
    left, right = st.columns(2)
    with left:
        st.subheader("Protocol breakdown")
        st.plotly_chart(px.bar(result["protocols"], x="protocol", y="packets", color="protocol"),
                        width="stretch")
    with right:
        st.subheader("Packet timeline")
        timeline = filtered.set_index("time").resample("1min").size().rename("packets").reset_index()
        if timeline.empty:
            st.caption("No packets match the current filters.")
        else:
            st.plotly_chart(px.line(timeline, x="time", y="packets", markers=True), width="stretch")
    st.subheader("DNS questions")
    if result["dns"].empty:
        st.caption("No DNS questions were decoded in this capture.")
    else:
        dns = result["dns"]
        if selected_sources:
            dns = dns[dns["source"].isin(selected_sources)]
        st.dataframe(dns, width="stretch", hide_index=True)
    st.caption(f"Capture window is {result['start_time']} through {result['end_time']} (UTC).")

with case_tab:
    st.subheader("Review prompts")
    if not result["findings"]:
        st.write("No heuristic prompts were raised. The analyst should still inspect the evidence.")
        finding_labels = {}
    else:
        findings_df = pd.DataFrame(result["findings"])
        st.dataframe(findings_df[["severity", "category", "title", "event_count", "detail"]],
                     width="stretch", hide_index=True)
        finding_labels = {item["finding_id"]: f"{item['severity']} · {item['title']} · {item['source']}"
                          for item in result["findings"]}
        selected_id = st.selectbox("Select a finding to investigate", list(finding_labels),
                                   format_func=lambda value: finding_labels[value])
        selected_finding = next(item for item in result["findings"] if item["finding_id"] == selected_id)
        related_events = events_for_finding(result, selected_finding)
        st.markdown(f"**Evidence summary**  \n{selected_finding['detail']}")
        st.dataframe(related_events, width="stretch", hide_index=True)

        if PUBLIC_DEMO_MODE:
            st.caption("Case saving is disabled in the public demo. Run locally to create and save cases.")
        else:
            existing = get_case(CASE_DB, capture_hash, selected_id)
            widget_key = sha256(f"{capture_hash}:{selected_id}".encode()).hexdigest()[:12]
            with st.form(f"case-form-{widget_key}"):
                status_options = ["New", "Investigating", "Escalated", "Closed"]
                saved_status = existing["status"] if existing else "New"
                saved_notes = existing["notes"] if existing else ""
                case_status = st.selectbox("Case status", status_options,
                                           index=status_options.index(saved_status), key=f"status-{widget_key}")
                case_notes = st.text_area("Analyst notes", value=saved_notes,
                                          placeholder="Record evidence, interpretation, and next steps…",
                                          key=f"notes-{widget_key}")
                submitted = st.form_submit_button("Save case")
            if submitted:
                saved = save_case(CASE_DB, capture_hash, selected_finding, case_status, case_notes)
                st.success(f"Saved case {saved['case_id']} with status {saved['status']}.")

    if not PUBLIC_DEMO_MODE:
        st.subheader("Saved case queue for this capture")
        current_cases = list_cases(CASE_DB, capture_hash)
        if current_cases:
            queue = pd.DataFrame(current_cases)
            st.dataframe(queue[["case_id", "title", "severity", "status", "updated_at"]],
                         width="stretch", hide_index=True)
        else:
            st.caption("Save a review prompt as a case to start the queue. Cases are stored locally on this computer.")

with evidence_tab:
    st.subheader("Network conversations")
    st.dataframe(result["conversations"].head(250), width="stretch", hide_index=True)
    st.subheader("Filtered packet records")
    st.dataframe(filtered.head(2_000), width="stretch", hide_index=True)
    st.download_button("Download filtered packet records (CSV)",
                       data=filtered.to_csv(index=False).encode("utf-8"),
                       file_name="filtered-packet-records.csv", mime="text/csv")

with report_tab:
    st.subheader("Investigation report")
    report_notes = st.text_area("Overall analyst conclusion", placeholder="Summarize evidence and limitations…",
                                key="overall-report-notes")
    if result["findings"]:
        selected_report_id = st.selectbox(
            "Include a case in the report", [item["finding_id"] for item in result["findings"]],
            format_func=lambda value: finding_labels[value], key="report-finding",
        )
        case_for_report = None if PUBLIC_DEMO_MODE else get_case(CASE_DB, capture_hash, selected_report_id)
        if case_for_report is None:
            selected_report_finding = next(item for item in result["findings"] if item["finding_id"] == selected_report_id)
            case_for_report = {**selected_report_finding, "status": "Not saved", "notes": ""}
    else:
        case_for_report = None
    report = make_report(result, filename, report_notes, case_for_report, data)
    st.download_button("Download investigation report (Markdown)", data=report,
                       file_name="pcap-investigation-report.md", mime="text/markdown")
    st.markdown("#### Report preview")
    st.markdown(report)
