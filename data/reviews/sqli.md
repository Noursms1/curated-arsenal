# Sqli

Sends SQL injection payloads to a URL's parameters and looks for error and boolean signals. It needs network access. Verified: starts and runs against a local target.

- **Group:** `web_injection_testing`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python sqli.py http://127.0.0.1:PORT/search?q=test`
- **Merge state:** deprecated (replaced by `sql_injection_error_based_time_based_boo`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
