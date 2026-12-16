# Snmp Community Tester

Tries SNMP community strings against an agent. It runs offline. Verified: starts and runs against a local target.

- **Group:** `network_discovery`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python snmp_community_tester.py 127.0.0.1 public`
- **Merge state:** canonical

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
