# Hardcoded Keys

Detect hardcoded cryptographic keys. It needs an API key and needs network access. Verified: starts and runs against a local target.

- **Group:** `crypto_tls`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python hardcoded_keys.py sample.js`
- **Merge state:** canonical

## What it was checked against

Nothing outside this machine: a local test server, the sample files the verifier
writes, and the reserved documentation domain. No third party, no credential, no
program asset.
