# Oauth 2 0 Misconfig Tester Redirect Uri

Tests an OAuth flow's redirect_uri handling. It needs network access. Verified: starts and runs against a local target.

- **Group:** `api_security`
- **Verified:** works - ....
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python oauth_2_0_misconfig_tester_redirect_uri.py --self-test`
- **Merge state:** merge_candidate

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
