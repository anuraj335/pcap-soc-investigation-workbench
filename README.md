# PCAP SOC Investigation Workbench

A small, local Streamlit app for exploring packet-capture metadata and writing an analyst-reviewed investigation summary. It does not use Wazuh or make automatic malware verdicts.

## Features

- Load a `.pcap`, `.pcapng`, or `.cap` file
- Review packet and protocol counts, a timeline, DNS questions, and top conversations
- See simple review prompts, with their limits explained
- Add analyst notes and export a Markdown report
- Use a generated synthetic capture for the demo

## Run locally

Python 3.10+ is recommended.

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```

The app opens in your browser. Select **Use the included synthetic demo capture** or upload a capture you are authorized to analyze.

To regenerate the demo capture:

```bash
python scripts/create_demo_pcap.py
```

The generator writes a small capture offline. It sends no traffic. Demo addresses are from documentation ranges and the `.test` domain is reserved for testing.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Safety and limitations

- Analyze only captures you own or have permission to inspect.
- Treat uploads as untrusted input. This demo caps parsing at 100,000 packets and should be run locally.
- The app displays metadata. It does not prove intent, identify malware, or provide production-grade detection.
- Encrypted application payloads are not decrypted. HTTP is labeled based on port and may not be HTTP.
- The simple packet-volume and repeated-DNS checks are review prompts and can produce false positives or miss activity.
- Do not commit captures containing personal, confidential, or otherwise sensitive data. Check the source terms before redistributing third-party captures.

## Project status

Initial working prototype. Planned improvements include stronger input validation, support for large files through streaming, protocol-specific parsers, and polished case export.
