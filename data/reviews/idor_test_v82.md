# Idor Test V82

Walks object ids under an API base URL and reports ones that return other users' data. It needs network access. Verified: starts and runs against a local target.

- **Group:** `web_injection_testing`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python idor_test_v82.py --target http://127.0.0.1:PORT/ --endpoint api/users/ --ids 1,2`
- **Merge state:** deprecated (replaced by `idor_test`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
