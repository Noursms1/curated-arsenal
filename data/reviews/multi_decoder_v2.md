# Multi Decoder V2

Decodes base64, hex, URL and ROT13 input, recursively. It needs network access. Verified: starts and runs against a local target.

- **Group:** `encoding_utilities`
- **Verified:** works - Text: {
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python multi_decoder_v2.py`
- **Merge state:** canonical

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
