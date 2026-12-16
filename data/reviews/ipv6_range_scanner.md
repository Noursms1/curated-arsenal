# Ipv6 Range Scanner

Scans an IPv6 network for hosts that answer HTTP. It needs network access. Verified: starts and runs against a local target.

- **Group:** `network_discovery`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python ipv6_range_scanner.py ::1/128`
- **Merge state:** canonical

## What it was checked against

Nothing outside this machine: a local test server, the sample files the verifier
writes, and the reserved documentation domain. No third party, no credential, no
program asset.
