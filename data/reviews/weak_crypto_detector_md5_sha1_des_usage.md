# Weak Crypto Detector Md5 Sha1 Des Usage

Flags MD5, SHA-1, DES and hardcoded keys in a JavaScript bundle. It needs network access. Verified: starts and runs against a local target.

- **Group:** `crypto_tls`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python weak_crypto_detector_md5_sha1_des_usage.py sample.js`
- **Merge state:** merge_candidate

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
