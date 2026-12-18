# Github Secrets

Scans a GitHub user or organisation's repositories for secrets. It needs network access. Verified: starts and runs against a local target.

- **Group:** `osint`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python github_secrets.py --self-test`
- **Merge state:** deprecated (replaced by `github_secret_scanner_search_org_repos_f`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
