# Wallet Activity Tracker Transactions Tok

Lists a wallet's transactions and token transfers through Etherscan. It needs an API key and needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `smart_contract_security`
- **Verified:** needs_network - could not reach api.etherscan.io
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python wallet_activity_tracker_transactions_tok.py --self-test`
- **Merge state:** canonical

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
