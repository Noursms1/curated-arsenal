# Open Redirect

Tests a URL for open redirect through a bypass payload list. It needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `web_injection_testing`
- **Verified:** needs_network - could not reach httpbin.org
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python open_redirect.py -u http://127.0.0.1:PORT/ --self-test`
- **Merge state:** deprecated (replaced by `open_redirect_advanced_30_bypass_payload`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
