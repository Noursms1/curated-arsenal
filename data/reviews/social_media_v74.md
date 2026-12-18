# Social Media V74

Checks which social platforms have a given username. It needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `osint`
- **Verified:** needs_network - could not reach cdn.syndication.twimg.com
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python social_media_v74.py -t testuser`
- **Merge state:** deprecated (replaced by `social_media_osint_username_enumeration`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
