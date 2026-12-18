# Subdomain Enum

PCT Subdomain Enumerator v2.0. It needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `subdomain_enumeration`
- **Verified:** needs_network - could not reach crt.sh
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python subdomain_enum.py`
- **Merge state:** deprecated (replaced by `subenum1`) (replaced by `subenum1`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
