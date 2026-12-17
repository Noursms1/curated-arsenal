# Http Methods Tester

Sends each HTTP method to a URL and reports which ones are allowed. It needs network access. Verified: starts and runs against a local target.

- **Group:** `web_scanning`
- **Verified:** works - URL: {
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python http_methods_tester.py`
- **Merge state:** canonical

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
