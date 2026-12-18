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

The sample files the verifier writes are synthetic and generated in code: text, JS,
JSON, a YARA rule, a Solidity snippet with a reentrancy pattern, a minimal PE32+
image built header by header (`synthetic_pe()`), a minimal OpenXML document
(`synthetic_docx()`), a minimal APK whose AndroidManifest.xml is compiled binary
XML the way a real build carries it (`synthetic_android_apk()`), a minimal IPA
with one app bundle (`synthetic_ipa()`), and a source tree holding one placeholder
credential, one `eval` and two dependency pins (`synthetic_source_tree()`). No
real-world sample is in the repository.

Each tool is then started the way `data/tool_tests.json` says, through
`engine.runner` (the same sandbox the app uses), with `http_proxy` pointed at a
closed port and `no_proxy` covering loopback. No credential, no real host, no
program asset is involved anywhere.

## What hermetic covers, and what it does not

The dead proxy contains any tool that reaches the network through `requests` or
`urllib`: the request goes to a closed port on this machine and dies there. It
does not contain three other ways out, and the test specs are written around
them:

- **A raw socket.** `socket.connect` never reads `http_proxy`. `port_scanner`
  and `advanced_scanner` open their own connections, so their spec points them
  at the loopback address and they scan this machine. Until 2026-12-18 both were
  pointed at `example.com` and both connected: the verification run was sending
  real traffic to a third party while this document said it sent none.
- **A TLS session the tool opens itself.** `ssl` and `http.client` do not read
  `http_proxy` either. `tls_ssl_analyzer` used to run its `--self-test` against
  `www.google.com`; it now takes `--self-test-target` and is given the loopback
  HTTPS target, whose throwaway self-signed certificate is the thing it
  observes.
- **A name the tool resolves.** A DNS lookup happens through the system
  resolver, not the proxy. A spec that names a public domain still causes one
  query even when the connection afterwards fails. Host-based tools are given
  the loopback address for that reason.

A tool that reads a public source on purpose, such as a certificate-transparency
reader, cannot be exercised at all without leaving the machine; those are the
`needs_network` entries, and the status says so rather than pretending the run
was contained.

## A status is a measurement under a budget

Every status above was earned inside a wall-clock budget: `TOOL_TIMEOUT` in
`scripts/verify_tools.py`, 40 seconds, with four tools running at once. A budget
is a real part of the measurement, and a budget tight enough to flake makes a
green run untrustworthy in the same way a false clean result does. That is not
theoretical: at 25 seconds and a pool of eight, a tool that waits on its own
retry loop missed the budget on one run and passed in isolation and on the next
two.

So the harness now distinguishes the two things a miss can mean. A tool that
exceeds the budget under the pool is re-run once with the machine to itself. If it
finishes alone, the isolated run is the one recorded and the evidence line says
the earlier miss was contention. If it does not, it is recorded `broken` with
"did not finish in 40s with the machine to itself: a genuine hang".

The smoke suite in `tests/test_smoke_tools.py` runs each tool's recorded spec the
same way, with its own budget (`SPEC_TIMEOUT`, 30 seconds) and the same isolated
re-run; a contention miss there is a warning that names the tool and both
durations rather than a red suite, because a harness artifact should not read as
a tool defect.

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

### What each status was measured on

A status says what one run did, and for 18 of the 73 canonical tools that run is
a `--self-test` rather than the job the tool exists for. The status is not wrong
about what it measured; it is measuring something narrower than the word `works`
suggests. The two are separated here rather than relabelled, because a status
that changes meaning is worse than one with a stated scope.

| earned by | canonical tools | of which `works` | of which `needs_network` |
| --- | --- | --- | --- |
| a run that does the tool's job | 55 | 39 | 16 |
| a `--self-test` | 18 | 14 | 4 |

The 18, so a reader can judge them: `api_key_leak_v5`, `azure_blob_v100`,
`cloud_assets_v66`, `dns_records_enumerator_a_aaaa_mx_txt_ns`, `email_breach`,
`github_secret_scanner_search_org_repos_f`, `idor_test`, `integer_overflow_v62`,
`jwt_forge`, `jwt_tester`, `oauth_2_0_misconfig_tester_redirect_uri`,
`rest_api_fuzzer_endpoint_discovery_metho`, `s3_buckets_v84`,
`smart_contract_scanner_reentrancy_intege`,
`subdomain_takeover_dangling_cname_s3_her`,
`tls_ssl_analyzer_cert_chain_cipher_suite`,
`wallet_activity_tracker_transactions_tok`,
`wayback_machine_url_extractor_js_files_f`.

A `--self-test` that fails is not a pass, and reading a green status off one
without reading the self-test is how that gets missed: `api_key_leak_v5` was
recorded `works` while two of its three tests failed. The cause there was two
wrong fixtures rather than broken detection, which is the other reason a
self-test is a weaker measurement than the job.

## Current result

| status | tools |
| --- | --- |
| `works` | 100 |
| `needs_network` | 46 |
| `needs_credential` | 3 |
| `untested` | 1 |
| `broken` | 0 |
| **total** | **150** |

### Broken, with the reason

None. All five tools that were broken now run.


### Untested, with the reason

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

