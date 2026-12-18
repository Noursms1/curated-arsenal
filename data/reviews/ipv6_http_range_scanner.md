# IPv6 HTTP Range Scanner

Scans an IPv6 network for hosts that answer HTTP (this id used to be called `ipv6_range_scanner`). It needs network access. Verified: starts and runs against a local target.

- **Group:** `web_scanning`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python ipv6_http_range_scanner.py ::1/128`
- **Merge state:** canonical (replaced by `ipv6_http_range_scanner`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
