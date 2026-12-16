# Ssrf V7

Sends SSRF payloads to a URL and reports internal-address responses. It needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `web_injection_testing`
- **Verified:** needs_network - could not reach 169.254.169.254
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python ssrf_v7.py --url http://127.0.0.1:PORT/`
- **Merge state:** merge_candidate

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
