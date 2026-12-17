# Advanced Domain Scanner V2

Scans a domain for open ports, headers, TLS and technology fingerprints. It needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `web_scanning`
- **Verified:** needs_network - could not resolve the name it needs
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python advanced_domain_scanner_v2.py http://127.0.0.1:PORT/`
- **Merge state:** canonical

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
