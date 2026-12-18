# Erc20 Approval Checker

Checks an ERC-20 approval through a public RPC endpoint. It needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `smart_contract_security`
- **Verified:** needs_network - could not reach cloudflare-eth.com
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python erc20_approval_checker.py 0x52908400098527886E0F7030069857D2E4169EE7 0x52908400098527886E0F7030069857D2E4169EE7 0x52908400098527886E0F7030069857D2E4169EE7`
- **Merge state:** deprecated (replaced by `erc20_allowance_checker`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
