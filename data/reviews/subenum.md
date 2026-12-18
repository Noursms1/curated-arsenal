# Subenum

Enumerates subdomains from Wayback, crt.sh and HackerTarget. It needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `subdomain_enumeration`
- **Verified:** needs_network - did not finish in 25s (queries crt.sh, Wayback and HackerTarget; retries until the timeout when there is no network)
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python subenum.py example.com`
- **Merge state:** deprecated (replaced by `subenum1`) (replaced by `subenum1`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
