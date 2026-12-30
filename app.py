"""PCAP SOC Investigation Workbench — local, read-only traffic triage demo."""
from pathlib import Path
import sys

import pandas as pd
import plotly.express as px
import streamlit as st

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT / "src"))
from analyzer import analyze_pcap
from report import make_report

st.set_page_config(page_title="PCAP SOC Investigation Workbench", page_icon="🛡️", layout="wide")
st.title("🛡️ PCAP SOC Investigation Workbench")
st.caption("Explore packet metadata, review simple findings, and export an analyst report.")
st.info("This is a local demo. Findings are review prompts, not automatic threat verdicts. Use only captures you are authorized to analyze.")

uploaded = st.file_uploader("Upload a PCAP or PCAPNG file", type=["pcap", "pcapng", "cap"])
use_demo = st.checkbox("Use the included synthetic demo capture", value=uploaded is None)

if uploaded is not None:
    data = uploaded.getvalue()
    filename = uploaded.name
elif use_demo:
    demo_path = ROOT / "data" / "demo.pcap"
    data = demo_path.read_bytes() if demo_path.exists() else b""
    filename = "demo.pcap (synthetic)"
else:
    data = b""
    filename = ""

if not data:
    st.warning("Choose a capture or select the synthetic demo capture to begin.")
    st.stop()

try:
    with st.spinner("Parsing capture metadata…"):
        result = analyze_pcap(data)
except Exception as exc:
    st.error(f"Could not read this capture: {exc}")
    st.stop()

c1, c2, c3 = st.columns(3)
c1.metric("Packets", f"{result['packet_count']:,}")
c2.metric("Protocols", f"{result['protocols'].shape[0]}")
c3.metric("Conversations", f"{result['conversations'].shape[0]}")

left, right = st.columns(2)
with left:
    st.subheader("Protocol breakdown")
    st.plotly_chart(px.bar(result["protocols"], x="protocol", y="packets", color="protocol"), use_container_width=True)
with right:
    st.subheader("Packet timeline")
    timeline = result["events"].set_index("time").resample("1min").size().rename("packets").reset_index()
    st.plotly_chart(px.line(timeline, x="time", y="packets", markers=True), use_container_width=True)

st.subheader("Review prompts")
if result["findings"]:
    st.dataframe(pd.DataFrame(result["findings"]), use_container_width=True, hide_index=True)
else:
    st.write("No heuristic prompts were raised. The analyst should still inspect the evidence.")

st.subheader("DNS queries")
if result["dns"].empty:
    st.write("No DNS questions were decoded in this capture.")
else:
    st.dataframe(result["dns"], use_container_width=True, hide_index=True)

st.subheader("Network conversations")
st.dataframe(result["conversations"].head(100), use_container_width=True, hide_index=True)

st.subheader("Packet records")
protocol_options = ["All"] + sorted(result["events"]["protocol"].unique().tolist())
selected = st.selectbox("Filter protocol", protocol_options)
events = result["events"] if selected == "All" else result["events"].query("protocol == @selected")
st.dataframe(events.head(500), use_container_width=True, hide_index=True)

st.subheader("Case notes and report")
notes = st.text_area("Analyst notes", placeholder="Record evidence, interpretation, and limitations…")
report = make_report(result, filename, notes)
st.download_button("Download Markdown report", data=report, file_name="pcap-investigation-report.md", mime="text/markdown")
