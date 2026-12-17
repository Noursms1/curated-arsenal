# Pe File Analyzer Imports Exports Section

Parses a PE file's imports, exports and section table. It runs offline. Verified: starts and runs against a local target.

- **Group:** `malware_analysis`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python pe_file_analyzer_imports_exports_section.py sample.exe`
- **Merge state:** merge_candidate

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
