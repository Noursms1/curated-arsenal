# Oauth Misconfig

Checks an OAuth authorisation endpoint for redirect_uri and state weaknesses. It needs network access. Verified: starts and runs against a local target.

- **Group:** `api_security`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python oauth_misconfig.py http://127.0.0.1:PORT/`
- **Merge state:** deprecated (replaced by `oauth_2_0_misconfig_tester_redirect_uri`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
