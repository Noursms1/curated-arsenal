# Url Extractor

Pulls URLs out of a file or stdin. It runs offline. Verified: starts and runs against a local target.

- **Group:** `encoding_utilities`
- **Verified:** works - Path: {
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python url_extractor.py`
- **Merge state:** canonical

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
