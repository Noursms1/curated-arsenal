# Jwt Decoder

Decodes a JWT header and payload, and checks an HS256 signature when a secret is given. It runs offline. Verified: starts and runs against a local target.

- **Group:** `api_security`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python jwt_decoder.py`
- **Merge state:** canonical

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
