# Reentrancy

Scans Solidity source for reentrancy patterns. It needs an API key and needs network access. Verified: starts and runs against a local target.

- **Group:** `smart_contract_security`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python reentrancy.py --self-test`
- **Merge state:** deprecated (replaced by `smart_contract_scanner_reentrancy_intege`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
