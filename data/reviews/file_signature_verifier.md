# File Signature Verifier

Reads a file's magic bytes and reports the file type it claims to be. It runs offline. Verified: starts and runs against a local target.

- **Group:** `malware_analysis`
- **Verified:** works - [
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python file_signature_verifier.py sample.txt`
- **Merge state:** canonical

## What it was checked against

Nothing outside this machine: a local test server, the sample files the verifier
writes, and the reserved documentation domain. No third party, no credential, no
program asset.
