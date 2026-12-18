# Tcp Port Scanner

TCP-connects a port across every host in an IPv4 range. It needs network access. Verified: starts and runs against a local target.

- **Group:** `network_discovery`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python tcp_port_scanner.py 127.0.0.0/30 PORT`
- **Merge state:** deprecated (replaced by `tcp_connect_scanner`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
