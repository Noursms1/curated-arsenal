# Crtsh Subdomain Enumerator

Asks crt.sh for the certificates of one domain and lists the names in them. It needs network access. Verified: starts and runs against a local target.

- **Group:** `subdomain_enumeration`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python crtsh_subdomain_enumerator.py example.com`
- **Merge state:** deprecated (replaced by `subenum1`) (replaced by `subenum1`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
