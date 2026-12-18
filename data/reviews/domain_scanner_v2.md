# Domain Scanner V2

Scans a domain for open ports, headers and TLS, with optional proxy support. It needs network access. Verified: starts and runs against a local target.

- **Group:** `web_scanning`
- **Verified:** works - [*] جارٍ فحص النطاق: example.com
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python domain_scanner_v2.py example.com`
- **Merge state:** deprecated (replaced by `advanced_domain_scanner_v2`) (replaced by `advanced_domain_scanner_v2`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
