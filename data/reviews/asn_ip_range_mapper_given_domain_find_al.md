# Asn Ip Range Mapper Given Domain Find Al

Resolves a domain, then maps its address to an ASN and the ASN's ranges. It needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `dns_reconnaissance`
- **Verified:** needs_network - could not resolve the name it needs
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python asn_ip_range_mapper_given_domain_find_al.py example.com`
- **Merge state:** canonical

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
