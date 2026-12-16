# Cookie Security Analyzer

Reads a URL's Set-Cookie headers and reports missing HttpOnly, Secure and SameSite. It needs network access. Verified: starts and runs against a local target.

- **Group:** `web_scanning`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python cookie_security_analyzer.py http://127.0.0.1:PORT/`
- **Merge state:** canonical

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
