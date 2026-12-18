# Pe Analysis V96

Parses a PE file: sections, imports, exports, entropy and signatures. It needs network access. Verified: starts and runs against a local target.

- **Group:** `malware_analysis`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python pe_analysis_v96.py sample.exe`
- **Merge state:** deprecated (replaced by `pe_file_analyzer_imports_exports_section`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
