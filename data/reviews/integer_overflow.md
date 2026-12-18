# Integer Overflow

Reads a contract's source from a chain explorer and looks for unchecked arithmetic. It needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `smart_contract_security`
- **Verified:** needs_network - Error: contract address required. (reads contract source from a public chain explorer)
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python integer_overflow.py`
- **Merge state:** deprecated (replaced by `integer_overflow_v62`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
