# Api Key Leak

Scans a directory, URL or GitHub repo for hardcoded API key patterns. It needs network access. Verified: starts and runs against a local target.

- **Group:** `api_security`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python api_key_leak.py --target <sandbox dir> --type dir`
- **Merge state:** deprecated (replaced by `api_key_leak_v5`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
