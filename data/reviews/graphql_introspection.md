# Graphql Introspection

Runs GraphQL introspection and reports schema depth and sensitive fields. It needs network access. Verified: starts and runs against a local target.

- **Group:** `api_security`
- **Verified:** works - ran and printed a JSON report
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python graphql_introspection.py http://127.0.0.1:PORT/graphql`
- **Merge state:** deprecated (replaced by `graphql_security_scanner_introspection_f`) (replaced by `graphql_introspection_v92`)

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.
