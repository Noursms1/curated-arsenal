# Cloud Metadata V104

Probes the cloud metadata endpoints for AWS, Azure and GCP. It needs network access. Verified: starts and runs against a local target.

- **Group:** `cloud_security`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python cloud_metadata_v104.py --self-test`
- **Merge state:** deprecated (replaced by `cloud_metadata_ssrf_tester_aws_gcp_azure`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
