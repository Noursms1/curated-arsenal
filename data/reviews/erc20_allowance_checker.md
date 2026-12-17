# Erc20 Allowance Checker

Reads an ERC-20 allowance over JSON-RPC for a token, owner and spender. It needs network access. Verified: starts and runs against a local target.

- **Group:** `smart_contract_security`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python erc20_allowance_checker.py http://127.0.0.1:PORT/ 0x52908400098527886E0F7030069857D2E4169EE7 0x52908400098527886E0F7030069857D2E4169EE7 0x52908400098527886E0F7030069857D2E4169EE7`
- **Merge state:** merge_candidate

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
