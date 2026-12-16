# Wallte (ERC-20)

Reads an ERC-20 allowance through eth_call (not a wallet validator, despite the name). It needs network access. Verified: starts and runs against a local target.

- **Group:** `smart_contract_security`
- **Verified:** works - [OK] selector = 0xdd62ed3e
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python wallte.py --self-test`
- **Merge state:** canonical

## What it was checked against

Nothing outside this machine: a local test server, the sample files the verifier
writes, and the reserved documentation domain. No third party, no credential, no
program asset.
