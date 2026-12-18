# Dns Records

Queries A, AAAA, MX, TXT and NS records for a domain. It needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `dns_reconnaissance`
- **Verified:** needs_network - error:  (needs a DNS resolver; there is none offline)
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python dns_records.py example.com`
- **Merge state:** deprecated (replaced by `dns_records_enumerator_a_aaaa_mx_txt_ns`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
