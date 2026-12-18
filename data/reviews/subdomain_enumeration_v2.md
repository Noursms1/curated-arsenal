# Subdomain Enumeration V2

Enumerates subdomains from certificate transparency and archive sources. It needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `subdomain_enumeration`
- **Verified:** needs_network - could not reach crt.sh
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python subdomain_enumeration_v2.py example.com`
- **Merge state:** deprecated (replaced by `subdomain_finder_via_certificate_transpa`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
