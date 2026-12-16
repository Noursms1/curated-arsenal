# Eth Address Validator

Checks an EVM address and EIP-55 checksum, but hashes with sha3_256, so checksum verdicts are wrong. It runs offline. Broken: EIP-55 check hashes with sha3_256 instead of keccak256, so checksum verdicts are wrong.

- **Group:** `smart_contract_security`
- **Verified:** broken - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python eth_address_validator.py ethereum 0x52908400098527886E0F7030069857D2E4169EE7`
- **Merge state:** deprecated (replaced by `wallet_address_validator`)

## What it was checked against

Nothing outside this machine: a local test server, the sample files the verifier
writes, and the reserved documentation domain. No third party, no credential, no
program asset.
