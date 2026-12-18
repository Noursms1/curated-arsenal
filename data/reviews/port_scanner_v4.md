# Port Scanner V4

Scans a host for open TCP ports and service banners. It needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `network_discovery`
- **Verified:** needs_network - could not resolve the name it needs
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python port_scanner_v4.py`
- **Merge state:** deprecated (replaced by `port_scanner_v41_final`) (replaced by `port_scanner_v41_final`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
