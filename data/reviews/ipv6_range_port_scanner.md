# IPv6 Range Port Scanner

TCP-connects one port across every host in an IPv6 range (this id used to be called `ipv6_port_scanner`). It runs offline. Verified: starts and runs against a local target.

- **Group:** `network_discovery`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python ipv6_range_port_scanner.py ::1/128 PORT`
- **Merge state:** canonical (replaced by `ipv6_range_port_scanner`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
