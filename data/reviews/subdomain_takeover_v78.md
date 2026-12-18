# Subdomain Takeover V78

Resolves a domain's CNAME and matches it against takeover-prone services. It needs network access. Verified: starts and runs against a local target.

- **Group:** `cloud_security`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python subdomain_takeover_v78.py --self-test`
- **Merge state:** deprecated (replaced by `subdomain_takeover_dangling_cname_s3_her`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
