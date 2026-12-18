# Pwd Strength Analyzer

Scores a password on entropy and character classes. It runs offline. Verified: starts and runs against a local target.

- **Group:** `crypto_tls`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python pwd_strength_analyzer.py correct-horse-battery`
- **Merge state:** deprecated (replaced by `password_strength_analyzer`) (replaced by `password_strength_analyzer`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
