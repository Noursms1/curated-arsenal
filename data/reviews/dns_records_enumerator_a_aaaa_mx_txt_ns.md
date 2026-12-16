# Dns Records Enumerator A Aaaa Mx Txt Ns

Enumerates DNS records with wildcard detection and a zone-transfer attempt. It needs network access. Verified: starts and runs against a local target.

- **Group:** `dns_reconnaissance`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python dns_records_enumerator_a_aaaa_mx_txt_ns.py --self-test`
- **Merge state:** merge_candidate

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
