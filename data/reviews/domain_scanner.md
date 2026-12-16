# Domain Scanner

Scans a domain for open ports, headers and TLS, with optional proxy support. It needs network access. Broken: crashes with AttributeError: module 'sys' has no attribute 'getenv' (line 126).

- **Group:** `web_scanning`
- **Verified:** broken - Traceback (most recent call last):
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python domain_scanner.py example.com`
- **Merge state:** deprecated (replaced by `advanced_domain_scanner_v2`)

## What it was checked against

Nothing outside this machine: a local test server, the sample files the verifier
writes, and the reserved documentation domain. No third party, no credential, no
program asset.
