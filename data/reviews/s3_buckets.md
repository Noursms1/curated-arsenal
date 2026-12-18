# S3 Buckets

Lists S3 buckets and checks public access, encryption and object listing through boto3. It needs network access. Verified: stops asking for a credential.

- **Group:** `cloud_security`
- **Verified:** needs_credential - error:  (boto3 has no AWS credentials here; it lists buckets through the AWS API)
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python s3_buckets.py --bucket arsenal-test-bucket`
- **Merge state:** deprecated (replaced by `s3_buckets_v84`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
