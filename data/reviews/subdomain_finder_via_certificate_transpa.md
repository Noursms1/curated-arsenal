# Subdomain Finder Via Certificate Transpa

Enumerates subdomains via crt.sh, OTX and URLScan, then validates them live. It needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `subdomain_enumeration`
- **Verified:** needs_network - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python subdomain_finder_via_certificate_transpa.py example.com`
- **Merge state:** merge_candidate

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
