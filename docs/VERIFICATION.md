# How each tool was verified

The catalogue used to describe tools nobody had run. This is how that changed, and
how to check it again.

## What the verifier does

`scripts/verify_tools.py` starts two servers on this machine and nothing else:

* an HTTP server with a form, a reflected search page, a redirect, a 403 admin page,
  a GraphQL endpoint, a static JS file, an IDOR-ish JSON API and the usual header
  gaps;
* an HTTPS server with a throwaway self-signed certificate, for the tools that speak
  TLS.

Each tool is then started the way `data/tool_tests.json` says, through
`engine.runner` (the same sandbox the app uses), with `http_proxy` pointed at a
closed port and `no_proxy` covering loopback. A tool that tries to reach a third
party fails at connect time. No credential, no real host, no program asset is
involved anywhere.

## The statuses

| status | meaning |
| --- | --- |
| `works` | exited cleanly and produced a report against the local target |
| `needs_credential` | stopped because it wants an API key or account credential |
| `needs_network` | stopped because it could not reach the service it reads from |
| `broken` | crashed, hung, or answered with nothing usable |
| `untested` | cannot be exercised without a real external artefact (a PE binary, an
  Office document, a paid breach API) |

`untested` is a result, not a gap: those tools are recorded with the reason they
could not be run.

## Current result

| status | tools |
| --- | --- |
| `works` | 86 |
| `needs_network` | 43 |
| `needs_credential` | 3 |
| `untested` | 7 |
| `broken` | 5 |
| **total** | **144** |

### Broken, with the reason

- `graphql_introspection`: Traceback (most recent call last):
- `github_secrets`: Traceback (most recent call last):
- `eth_address_validator`: ran and printed a JSON report
- `token_allowance_checker`: error: unsupported hash type keccak256
- `domain_scanner`: Traceback (most recent call last):

### Untested, with the reason

- `macro_extraction`: needs a real Office document; none can be built offline
- `macro_extraction_v533`: needs a real Office document; none can be built offline
- `pe_analysis`: needs a real PE binary; none can be built offline
- `pe_analysis_v17`: needs a real PE binary; none can be built offline
- `pe_analysis_v96`: needs a real PE binary; none can be built offline
- `pe_file_analyzer_imports_exports_section`: needs a real PE binary; the repo has no sample and one cannot be built offline
- `email_breach_aggregator_hibp_leakcheck_d`: queries HIBP, LeakCheck and DeHashed, all of which need API keys this project does not hold

## Running it again

```bash
python scripts/verify_tools.py                     # every tool, printed table
python scripts/verify_tools.py --only sqli ssrf    # two tools
python scripts/verify_tools.py --json data/tool_verification.json --write
```

`--write` puts the result back into `data/tools.json`. `--check` compares a fresh
run with `data/tool_verification.json` and exits non-zero on drift.

For a hard guarantee that nothing leaves the machine, run it inside a network
namespace:

```bash
unshare -rn bash -c 'ip link set lo up; python scripts/verify_tools.py'
```

## What CI runs

CI runs the smoke suite (`tests/test_smoke_tools.py`): every tool is started the
way the catalogue says, hermetically, and must not hang or miss a dependency. It
also runs `tests/test_catalogue.py`, which fails when a tool has no description, no
status, no spec, no review, or a spec that points anywhere other than loopback and
the reserved documentation domain. The status refresh itself is a manual step: a
runner with working DNS would answer differently, so re-running `--check` in CI
would report drift that is really just the network coming back.

