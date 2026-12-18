# Cidr Subnet Calc

CIDR Subnet Calculator. It runs offline. Verified: starts and runs against a local target.

- **Group:** `dns_reconnaissance`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python cidr_subnet_calc.py 127.0.0.0/30`
- **Merge state:** deprecated (replaced by `cidr_subnet_calculator`) (replaced by `cidr_subnet_calculator`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
