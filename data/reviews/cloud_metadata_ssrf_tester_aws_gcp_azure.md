# Cloud Metadata Ssrf Tester Aws Gcp Azure

Tests a URL for SSRF into the AWS, GCP and Azure metadata endpoints. It needs network access. Verified: starts and runs against a local target.

- **Group:** `cloud_security`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python cloud_metadata_ssrf_tester_aws_gcp_azure.py http://127.0.0.1:PORT/`
- **Merge state:** merge_candidate

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
