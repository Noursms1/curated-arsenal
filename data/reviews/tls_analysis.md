# Tls Analysis

Reads a TLS endpoint's certificate, protocol versions and cipher suites. It needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `crypto_tls`
- **Verified:** needs_network - could not resolve the name it needs
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python tls_analysis.py --self-test`
- **Merge state:** deprecated (replaced by `tls_ssl_analyzer_cert_chain_cipher_suite`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
