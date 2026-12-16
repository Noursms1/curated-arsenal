# Http Security Header Scanner

Reads an HTTP response and reports missing or weak security headers. It needs network access. Verified: starts and runs against a local target.

- **Group:** `web_scanning`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python http_security_header_scanner.py http://127.0.0.1:PORT/`
- **Merge state:** canonical

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
