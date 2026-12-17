# Yara Rule Tester Validate Rules Against

Validates YARA rules and scans sample files with them. It needs network access. Verified: starts and runs against a local target.

- **Group:** `malware_analysis`
- **Verified:** works - Report written to yara_report.json
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python yara_rule_tester_validate_rules_against.py --rules rule.yar --samples sample.bin`
- **Merge state:** merge_candidate

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
