# Token Allowance Checker

Reads an ERC-20 allowance over JSON-RPC (currently dies on keccak256). It runs offline. Broken: dies on 'unsupported hash type keccak256': no keccak backend is installed.

- **Group:** `smart_contract_security`
- **Verified:** broken - error: unsupported hash type keccak256
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python token_allowance_checker.py 0x52908400098527886E0F7030069857D2E4169EE7 0x52908400098527886E0F7030069857D2E4169EE7 0x52908400098527886E0F7030069857D2E4169EE7`
- **Merge state:** merge_candidate

## What it was checked against

Nothing outside this machine: a local test server, the sample files the verifier
writes, and the reserved documentation domain. No third party, no credential, no
program asset.
