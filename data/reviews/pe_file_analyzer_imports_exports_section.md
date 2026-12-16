# Pe File Analyzer Imports Exports Section

Parses a PE file's imports, exports and section table. It runs offline. Untested: needs a real PE binary; the repo has no sample and one cannot be built offline.

- **Group:** `malware_analysis`
- **Verified:** untested - needs a real PE binary; the repo has no sample and one cannot be built offline
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python pe_file_analyzer_imports_exports_section.py`
- **Merge state:** merge_candidate

## What it was checked against

Nothing outside this machine: a local test server, the sample files the verifier
writes, and the reserved documentation domain. No third party, no credential, no
program asset.
