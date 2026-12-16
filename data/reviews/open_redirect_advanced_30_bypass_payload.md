# Open Redirect Advanced 30 Bypass Payload

Tests a URL for open redirect with 30 bypass payloads and OAuth chaining. It needs network access. Verified: starts and runs against a local target.

- **Group:** `web_injection_testing`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python open_redirect_advanced_30_bypass_payload.py http://127.0.0.1:PORT/`
- **Merge state:** merge_candidate

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
