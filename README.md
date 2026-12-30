# PCAP SOC Investigation Workbench

A local Streamlit app for exploring packet-capture metadata and documenting analyst-reviewed cases. It uses Python, Scapy, pandas, Plotly, and SQLite. It does not use Wazuh or make automatic threat verdicts.

The repo has two separate paths. The public Render app remains a read-only PCAP demo. A Docker Compose stack can run a private lab sensor and live dashboard on a Linux host you control.

## Live demo

[Open the public app](https://pcap-soc-investigation-workbench.onrender.com/)

The hosted version runs in read-only public demo mode. It opens with a 5,000-packet excerpt from a published TCP SYN-flood lab capture, with a generated synthetic example available as a fallback. Visitors can inspect review prompts and export a report. PCAP uploads and persistent case saving are disabled.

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

## Private lab live mode

This path tails local Suricata EVE JSON events. Suricata supplies rule alerts and protocol events. The dashboard refreshes every five seconds, shows recent event details, and lets an analyst save notes and a case status to local SQLite. Rule alerts remain unverified leads for analyst review.

Use a Linux lab host and an interface connected only to a network you are authorized to monitor. Host-interface packet capture can expose other users' traffic. Do not point this at a company or home production interface without written authorization and an approved collection plan. This is a learning deployment, not a hardened multi-user enterprise SOC service.

1. Install Docker Engine and the Docker Compose plugin on the lab host.
2. Check interface names with `ip -br link` and copy `.env.example` to `.env`.
3. Set `CAPTURE_INTERFACE` in `.env` to the authorized lab interface. Compose intentionally refuses to start until you choose one.
4. Start the private stack with `docker compose up --build -d`.
5. Install the default ET Open ruleset and restart the sensor with `docker compose exec --user suricata suricata suricata-update -f && docker compose restart suricata`.
6. Open `http://127.0.0.1:8501`. View service output with `docker compose logs -f suricata dashboard`.
7. Stop it with `docker compose down`.

The dashboard port is bound to loopback only. The sensor uses host networking plus `NET_ADMIN`, `NET_RAW`, and `SYS_NICE` capabilities to capture on the selected interface. Event logs and case data are stored under ignored `lab-state/`. Protect and periodically rotate those files. Do not expose this Streamlit port directly to the internet or a shared network. For a company environment, add an approved identity-aware access layer, TLS, retention controls, audit logging, alert tuning, and a supported data store before inviting other analysts.

The live reader reads up to the last 5 MiB and 10,000 complete EVE records on each refresh. It ignores malformed lines. It does not execute Suricata response actions or block traffic. Existing case records are local to this host.

## Hosting details

The app is deployed as a free Render web service from the public Git repository. Render’s public-repository connection does not automatically deploy later repository changes, so redeploy from the Render dashboard after pushing updates. Free instances sleep after idle periods and may take around a minute to wake.

The included public capture is an excerpt. It contains the first 5,000 packets from the dataset file `TCP-SYN attack 3_17-3_25.pcap`. Dataset authors describe the traffic as a Mininet lab SYN-flood exercise. The sample and required attribution are documented in [`data/ATTRIBUTION.md`](data/ATTRIBUTION.md).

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

Private lab live path:

```text
Authorized lab interface
        |
        v
Suricata sensor (Docker host network) -> local EVE JSON log
                                               |
                                               v
                                   Streamlit live dashboard
                                      |              |
                                  event review   local SQLite cases
```

## Safety and limitations

- Analyze only captures you own or have permission to inspect.
- Treat captures as untrusted input. This demo parses locally and caps the packet count. Do not expose it as a public upload service.
- The hosted public demo runs with `PUBLIC_DEMO_MODE=true`, which hides uploads and disables persistent case saving. Its included attack traffic comes from a controlled lab exercise and should not be described as a real-world compromise.
- The private live stack is a single-host lab prototype. It has no authentication, role separation, multi-user database, high availability, or company production support. It binds the web UI to localhost and should remain on a trusted lab host.
- Suricata alerts depend on the installed and enabled ruleset. No alert does not mean traffic is safe. Validate signatures against packet evidence and your environment.
- Findings are basic review prompts. Packet volume and repeated DNS requests can be normal, and these checks can miss activity.
- The app displays metadata. It does not prove intent, identify malware, or provide production-grade detection.
- Encrypted application payloads are not decrypted. HTTP is labeled based on port and may not be HTTP.
- Do not commit captures containing personal, confidential, or otherwise sensitive data. Check source terms before redistributing third-party captures.

## Project status

Working portfolio prototype. Planned next improvements include large-file streaming, more protocol-aware parsing, case evidence snapshots, and a short recorded walkthrough.
