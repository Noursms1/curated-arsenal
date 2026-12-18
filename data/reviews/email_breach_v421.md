# Email Breach V421

Checks an email against public breach APIs. It needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `osint`
- **Verified:** needs_network - could not reach haveibeenpwned.com
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python email_breach_v421.py --self-test`
- **Merge state:** deprecated (replaced by `email_breach`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
