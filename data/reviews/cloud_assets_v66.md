# Cloud Assets V66

Looks for a domain's cloud storage buckets by name. It needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `cloud_security`
- **Verified:** needs_network - could not reach example.com.s3.amazonaws.com
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python cloud_assets_v66.py --self-test`
- **Merge state:** merge_candidate

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
