# Advanced Scanner

Scans a host for open ports, headers, TLS, WordPress paths and CORS. It needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `web_scanning`
- **Verified:** needs_network - could not resolve the name it needs
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python advanced_scanner.py example.com`
- **Merge state:** merge_candidate

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
