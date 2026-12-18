# Cloud Metadata V4

Probes the cloud metadata endpoints for AWS, Azure and GCP. It needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `cloud_security`
- **Verified:** needs_network - could not reach 169.254.169.254
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python cloud_metadata_v4.py --self-test`
- **Merge state:** deprecated (replaced by `cloud_metadata_ssrf_tester_aws_gcp_azure`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
