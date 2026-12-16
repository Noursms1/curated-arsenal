# Pe Analysis V17

Parses a PE file: sections, imports, exports, entropy and signatures. It needs network access. Untested: needs a real PE binary; none can be built offline.

- **Group:** `malware_analysis`
- **Verified:** untested - needs a real PE binary; none can be built offline
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python pe_analysis_v17.py`
- **Merge state:** merge_candidate

## What it was checked against

Nothing outside this machine: a local test server, the sample files the verifier
writes, and the reserved documentation domain. No third party, no credential, no
program asset.
