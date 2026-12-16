# Github Secrets

Scans a GitHub user or org's repos for secrets. It needs network access. Broken: crashes with TypeError: requests.request() got multiple values for the 'headers' argument.

- **Group:** `osint`
- **Verified:** broken - Traceback (most recent call last):
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python github_secrets.py --self-test`
- **Merge state:** merge_candidate

## What it was checked against

Nothing outside this machine: a local test server, the sample files the verifier
writes, and the reserved documentation domain. No third party, no credential, no
program asset.
