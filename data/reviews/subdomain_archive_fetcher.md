# Subdomain Archive Fetcher

Lists a domain's historical URLs from the Wayback CDX API and extracts hosts. It needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `subdomain_enumeration`
- **Verified:** needs_network - could not reach web.archive.org
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python subdomain_archive_fetcher.py example.com`
- **Merge state:** merge_candidate

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
