# PCAP SOC Investigation Workbench

A local Streamlit app for exploring packet-capture metadata and documenting analyst-reviewed cases. It uses Python, Scapy, pandas, Plotly, and SQLite. It does not use Wazuh or make automatic threat verdicts.

## Live demo

[Open the public app](https://pcap-soc-investigation-workbench.onrender.com/)

The hosted version runs in read-only public demo mode. It opens with a 100,000-packet excerpt from a published TCP SYN-flood lab capture, with a generated synthetic example available as a fallback. Visitors can inspect review prompts and export a report. PCAP uploads and persistent case saving are disabled.

## What it does

1. Loads a `.pcap`, `.pcapng`, or `.cap` capture, with a 100,000-packet parsing cap. The public demo includes an attributed excerpt from a published lab SYN-flood capture.
2. Summarizes protocols, packet volume over time, DNS questions, and network conversations.
3. Filters packet records by protocol, source, destination, text, and minimum packet size.
4. Creates review prompts for high packet volume and repeated DNS queries. Each prompt links to the packet evidence that generated it.
5. Lets the analyst save a local case with a status and notes. Cases are stored in a local SQLite database under `.case_state/` and are not uploaded.
6. Exports filtered packet records as CSV and case investigation reports as Markdown, including the capture SHA-256.

## Run locally

Python 3.10+ is recommended.

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```

The app opens in your browser. Public demo mode is on by default and offers the public lab capture plus the synthetic example. To enable local PCAP upload and local SQLite case saving, start the app with `PUBLIC_DEMO_MODE=false`:

```bash
PUBLIC_DEMO_MODE=false streamlit run app.py
```

In PowerShell, use `$env:PUBLIC_DEMO_MODE="false"` before running Streamlit. Local uploads are limited to 20 MiB and 100,000 packets.

## Hosting details

The app is deployed as a free Render web service from the public Git repository. Render’s public-repository connection does not automatically deploy later repository changes, so redeploy from the Render dashboard after pushing updates. Free instances sleep after idle periods and may take around a minute to wake.

The included public capture is an excerpt. It contains the first 100,000 packets from the dataset file `TCP-SYN attack 3_17-3_25.pcap`. Dataset authors describe the traffic as a Mininet lab SYN-flood exercise. The sample and required attribution are documented in [`data/ATTRIBUTION.md`](data/ATTRIBUTION.md).

To regenerate the synthetic demo capture:

```bash
python scripts/create_demo_pcap.py
```

The generator writes a small capture offline and sends no traffic. Demo addresses use documentation ranges and the `.test` domain is reserved for testing.

## Tests

```bash
python -m unittest discover -s tests -v
python -m compileall -q app.py src tests scripts
```

GitHub Actions runs both checks on pushes and pull requests.

## Architecture

```text
PCAP/PCAPNG upload
        |
        v
src/analyzer.py ----> event tables, DNS, conversations, review prompts
        |                                |
        +----------------------> app.py -+----> dashboard and filters
                                         +----> src/case_store.py (local SQLite)
                                         +----> src/report.py (Markdown export)
```

## Safety and limitations

- Analyze only captures you own or have permission to inspect.
- Treat captures as untrusted input. This demo parses locally and caps the packet count. Do not expose it as a public upload service.
- The hosted public demo runs with `PUBLIC_DEMO_MODE=true`, which hides uploads and disables persistent case saving. Its included attack traffic comes from a controlled lab exercise and should not be described as a real-world compromise.
- Findings are basic review prompts. Packet volume and repeated DNS requests can be normal, and these checks can miss activity.
- The app displays metadata. It does not prove intent, identify malware, or provide production-grade detection.
- Encrypted application payloads are not decrypted. HTTP is labeled based on port and may not be HTTP.
- Do not commit captures containing personal, confidential, or otherwise sensitive data. Check source terms before redistributing third-party captures.

## Project status

Working portfolio prototype. Planned next improvements include large-file streaming, more protocol-aware parsing, case evidence snapshots, and a short recorded walkthrough.
