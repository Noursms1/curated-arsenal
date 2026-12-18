# ERC20 Allowance Reader

Reads an ERC-20 allowance through eth_call; refuses loopback and plain-http RPC endpoints. It needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `smart_contract_security`
- **Verified:** needs_network - error: كل RPCs فشلت. آخر خطأ: عنوان محجوب: 127.0.0.1 (refuses loopback and plain-http RPC endpoints by design; it needs a real TLS JSON-RPC node)
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python erc20_allowance_reader.py 0x52908400098527886E0F7030069857D2E4169EE7 0x52908400098527886E0F7030069857D2E4169EE7 0x52908400098527886E0F7030069857D2E4169EE7 --rpc https://127.0.0.1:PORT/`
- **Merge state:** deprecated (replaced by `erc20_allowance_reader`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
