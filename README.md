# PCAP SOC Investigation Workbench

A local Streamlit app for exploring packet-capture metadata and documenting analyst-reviewed cases. It uses Python, Scapy, pandas, Plotly, and SQLite. It does not use Wazuh or make automatic threat verdicts.

## What it does

1. Loads a `.pcap`, `.pcapng`, or `.cap` capture, with a 100,000 packet parsing cap.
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

The app opens in your browser. Public demo mode is on by default. To enable local PCAP upload and local SQLite case saving, start the app with `PUBLIC_DEMO_MODE=false`:

```bash
PUBLIC_DEMO_MODE=false streamlit run app.py
```

In PowerShell, use `$env:PUBLIC_DEMO_MODE="false"` before running Streamlit. Local uploads are limited to 20 MiB and 100,000 packets.

## Deploy to Streamlit Community Cloud

The hosted app defaults to public demo mode. Visitors can explore the generated capture and export reports. Uploads and persistent case saving stay disabled, which prevents visitor captures and case notes from being written to shared app storage.

1. Sign in to [Streamlit Community Cloud](https://share.streamlit.io/) with the GitHub account that owns this repository.
2. Choose **Create app**, select this repository, branch `main`, and entrypoint `app.py`.
3. Choose an available app subdomain and deploy.

Community Cloud deploys apps from GitHub and refreshes them after repository updates. See the [official deployment guide](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/deploy) for account setup and deployment details.

To regenerate the demo capture:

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
- The hosted public demo runs with `PUBLIC_DEMO_MODE=true`, which hides uploads and disables persistent case saving.
- Findings are basic review prompts. Packet volume and repeated DNS requests can be normal, and these checks can miss activity.
- The app displays metadata. It does not prove intent, identify malware, or provide production-grade detection.
- Encrypted application payloads are not decrypted. HTTP is labeled based on port and may not be HTTP.
- Do not commit captures containing personal, confidential, or otherwise sensitive data. Check source terms before redistributing third-party captures.

## Project status

Working portfolio prototype. Planned next improvements include large-file streaming, more protocol-aware parsing, case evidence snapshots, and a short recorded walkthrough.
