# Base64 Payload Extractor

Pulls base64 blobs out of text and decodes them. It runs offline. Verified: starts and runs against a local target.

- **Group:** `encoding_utilities`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python base64_payload_extractor.py`
- **Merge state:** deprecated (replaced by `multi_decoder_v2`) (replaced by `multi_decoder_v2`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
