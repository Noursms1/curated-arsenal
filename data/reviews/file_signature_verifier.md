# File Signature Verifier

Reads a file's magic bytes and reports the file type it claims to be. It runs offline. Verified: starts and runs against a local target.

- **Group:** `malware_analysis`
- **Verified:** works - [
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python file_signature_verifier.py sample.exe`
- **Merge state:** canonical

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
