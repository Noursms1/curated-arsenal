# Yara Matching V108

Matches YARA rules against a file or directory. It needs network access. Verified: starts and runs against a local target.

- **Group:** `malware_analysis`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python yara_matching_v108.py --self-test`
- **Merge state:** deprecated (replaced by `yara_rule_tester_validate_rules_against`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
