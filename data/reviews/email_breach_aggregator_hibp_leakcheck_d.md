# Email Breach Aggregator Hibp Leakcheck D

Email Breach Aggregator Hibp Leakcheck D. It needs network access. Untested: queries HIBP, LeakCheck and DeHashed, all of which need API keys this project does not hold.

- **Group:** `osint`
- **Verified:** untested - queries HIBP, LeakCheck and DeHashed, all of which need API keys this project does not hold
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python email_breach_aggregator_hibp_leakcheck_d.py --self-test`
- **Merge state:** deprecated (replaced by `email_breach`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
