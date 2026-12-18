# Eth Address Validator

Checks an EVM address and its EIP-55 checksum using keccak256. It runs offline. Verified: starts and runs against a local target.

- **Group:** `smart_contract_security`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python eth_address_validator.py ethereum 0x52908400098527886E0F7030069857D2E4169EE7`
- **Merge state:** deprecated (replaced by `wallet_address_validator`) (replaced by `wallet_address_validator`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
