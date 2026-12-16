# Cookie Security Analyzer

Reads a URL's cookies and reports missing HttpOnly, Secure and SameSite flags. It needs network access. Verified: starts and runs against a local target.

- **Group:** `web_scanning`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python cookie_security_analyzer.py`
- **Merge state:** canonical

## What it was checked against

Nothing outside this machine: a local test server, the sample files the verifier
writes, and the reserved documentation domain. No third party, no credential, no
program asset.
