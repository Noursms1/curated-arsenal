# Api Key Leak V5

Scans for hardcoded API key patterns, with a GitHub code-search mode. It needs an API key and needs network access. Verified: starts and runs against a local target.

- **Group:** `api_security`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python api_key_leak_v5.py --self-test`
- **Merge state:** merge_candidate

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
