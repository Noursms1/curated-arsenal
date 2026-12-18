# Reentrancy Scanner

Fetches a contract from Etherscan and scans its source for reentrancy. It needs network access. Verified: stops asking for a credential.

- **Group:** `smart_contract_security`
- **Verified:** needs_credential - استخدام: python reentrancy_scanner.py <contract_address> <etherscan_api_key>
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python reentrancy_scanner.py`
- **Merge state:** deprecated (replaced by `smart_contract_scanner_reentrancy_intege`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
