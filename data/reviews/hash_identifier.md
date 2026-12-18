# Hash Identifier

Identifies a hex hash by length. It runs offline. Verified: starts and runs against a local target.

- **Group:** `crypto_tls`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python hash_identifier.py 5d41402abc4b2a76b9719d911017c592`
- **Merge state:** deprecated (replaced by `password_hash_identifier_hashcat_hash_mo`) (replaced by `password_hash_identifier_hashcat_hash_mo`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
