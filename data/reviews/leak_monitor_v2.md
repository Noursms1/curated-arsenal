# Leak Monitor V2

Checks a password, email or hash against public breach APIs. It needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `osint`
- **Verified:** needs_network - could not reach api.pwnedpasswords.com
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python leak_monitor_v2.py password`
- **Merge state:** canonical

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
