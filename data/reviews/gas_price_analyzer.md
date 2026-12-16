# Gas Price Analyzer

Reports current gas prices from a public gas API. It needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `smart_contract_security`
- **Verified:** needs_network - could not reach ethgasstation.info
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python gas_price_analyzer.py`
- **Merge state:** canonical

## What it was checked against

Nothing outside this machine: a local test server, the sample files the verifier
writes, and the reserved documentation domain. No third party, no credential, no
program asset.
