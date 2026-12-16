# Graphql Introspection

Runs a GraphQL introspection query and reports the schema. It needs network access. Broken: crashes formatting its own deep-query template (KeyError, line 119).

- **Group:** `api_security`
- **Verified:** broken - Traceback (most recent call last):
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python graphql_introspection.py http://127.0.0.1:PORT/graphql`
- **Merge state:** merge_candidate

## What it was checked against

Nothing outside this machine: a local test server, the sample files the verifier
writes, and the reserved documentation domain. No third party, no credential, no
program asset.
