# Password Hash Identifier Hashcat Hash Mo

Identifies a hash format and names the matching Hashcat mode. It runs offline. Verified: starts and runs against a local target.

- **Group:** `crypto_tls`
- **Verified:** works - Target: 5d41402abc4b2a76b9719d911017c592
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python password_hash_identifier_hashcat_hash_mo.py 5d41402abc4b2a76b9719d911017c592`
- **Merge state:** canonical

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
