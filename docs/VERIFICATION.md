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


## A check whose doubt is about DNS, not HTTP

Most checks here prove themselves against a page served from this process: the
control contains the flaw, the check must find it, and only then does its silence
on a real target mean anything. Subdomain takeover cannot be proven that way - its
question is what a name resolves to, not what a page says.

Its proof is a resolver whose answers a test can replace. The tool resolves
through `dns.resolver.resolve`; `tests/test_takeover_resolver.py` swaps that
function for one returning an answer we chose and requires the check to fire on a
dangling CNAME into a claimable service and to stay silent on a name that is not
one. `engine.controls.RESOLVER_CONTROLS` records the proof, the function it swaps
and the test that carries it, so a run can say a DNS-shaped check is proven at
the resolver rather than quietly treating it as proven the HTTP way.

Two rules follow from the same reasoning, and both are absolute:

- a takeover finding is a live liability - a dangling CNAME means someone can
  claim the name - so the run reports the DNS answer and the fingerprint and
  stops. Nothing is claimed, no service is registered, no resource is created.
- a tool whose lookup does not go through something a test can replace is
  unproven at the resolver, and it does not go near a live host.

### The host-level takeover check

`engine/takeover.py` applies the resolver proof above to the hostnames the scope
API returns. Its tests (`tests/test_takeover.py`) swap both the resolver and the
page read, so the check is shown to fire on a dangling CNAME into a known
claimable service and to stay silent on a name whose target is alive.

Each record carries the CNAME targets, whether the target resolves, the HTTP
status, the fingerprint that matched and a verdict: `candidate`, `clean`,
`unproven` (a CNAME to a service the check does not know) or `no_cname` (not a
pass - the name may be an A record, which this check does not judge). The claim
word covers the answers a server gave. The one thing a record may never say is
that the name is claimable.

### CORS, exposure and headers: three checks, one proof shape

`engine/exposure.py` holds the three no-account checks that only read a response.

| Check | Fires when | Proved by |
| --- | --- | --- |
| `cors_misconfiguration` | the response reflects the caller's `Origin`, with or without credentials | a stubbed response whose `Access-Control-Allow-Origin` echoes the probe origin |
| `exposed_file` | `/.git/HEAD`, `/.svn/entries`, `/.env`, `/.DS_Store` or `/server-status` answers 200 *and* the body carries that file's marker | a stubbed `/.git/HEAD` that really is a git ref, and a soft-404 page that must not count |
| `missing_security_header` | never a finding - it reports which of six headers are present and which are absent | the report itself is the evidence; absence alone is not a vulnerability |

The record keeps the distinction the pipeline requires. The header, the status and
the bytes are `observed`. What the flaw would let an attacker do is `inferred`,
written as such: a reflected origin says a page on that origin could read the
response, and nothing here exercises that. A request that did not complete is
`unproven`, never clean. The header check reports absence and claims nothing
more, because a missing `Content-Security-Policy` on a static page is not a bug.

A soft 404 is the failure mode these checks are built to avoid: a site that
answers 200 with "the page you are looking for doesn't exist" would otherwise
produce a finding on every path. The stub tests keep that case.

#### The marker has to be the file, not a character in the file

`/.env` was first matched by any body containing an `=`, and four live hosts came
back "exposed" because a single-page app's `index.html` is full of them. The
marker is now a line that starts `KEY=` at the beginning of a line with no markup
in the body at all. The lesson generalises: a marker is only a control if a page
that is not the file cannot satisfy it, and the stub tests will not tell you -
they are written by the same hand as the marker. A live false positive is the
cheapest way to find out, and it has to be reported as one.

### Open redirect: the header, not the destination

`engine/redirects.py` asks a host to send a link's recipient to
`arsenal-redirect-probe.example`, once per common destination parameter (`url`,
`next`, `redirect`, `redirect_uri`, `return`, `continue` and more). It reads the
status and the `Location` header and stops there: the redirect is never followed,
nothing is fetched from the probe host, and no browser is involved.

The false positive this check is built against is a `Location` that merely
contains the probe string - `notarsenal-redirect-probe.example.evil.test` or a
domain that has it as a prefix. The comparison parses the URL and compares hosts,
so a substring is not a match, and a real subdomain of the probe is. A stub
response that redirects where we say must fire the check; a stub that redirects
home must not.

## The Evidence-First Finding Contract

`engine/evidence_contract.py` refuses a finding unless it carries all seven of
these, and names the one that refused it:

| field | what it must be |
| --- | --- |
| evidence | items that can be re-examined, each with a location and a sha256 of its bytes |
| control | `fired: true` plus a reference to the test that carries it |
| context | the asset, method and path the problem appeared in, and whether a session was involved |
| reproducibility | the exact input stored - a request and response, or a file with its hash. "It could be regenerated" is not reproducibility |
| confidence | derived from the control: `firm` when one fired, `tentative` otherwise. A self-claimed confidence is ignored |
| scope | a valid authorization and a valid scope when the target is external |
| provenance | the build that produced it and where the result came from |

Two lines from the user's standard are enforced rather than described: confidence
is not a number the system assigns itself, and reproducibility means the input is
stored, not that it could be regenerated. A tentative record is refused as a
finding.

The arsenal proves exploitability within the authorization. A product that proves
an inference from source is sound does not share this definition of "proven", and
nothing here borrows it.

## Acceptance: candidate, validated, accepted

`engine/acceptance.py` holds the three states and the transitions between them,
each with its condition and nothing promoted by hand:

- `candidate -> validated`: the control fired and the evidence is stored and hashed.
- `validated -> accepted`: the Evidence-First Finding Contract passes with nothing missing.
- `candidate|validated -> false_positive`: a check against the live answer showed the record was wrong.

The KPI is computed from the records and cannot be adjusted:

    Acceptance Rate = accepted / validated

with `false_positive` and `undecided` counted separately, so a low rate cannot be
hidden by folding rejections into the denominator. A run with no validated records
reports the rate as n/a, not as zero and not as one.

## A door is not an authorisation: the test contract

`engine/test_governance.py` requires ten fields before any test starts, and
`can_start()` refuses while any is empty:

program id, authorization source, access method, objective, positive control,
negative control, expected evidence, interpretation, stop condition, acceptance
criteria.

A positive control is a case that must be detected; a negative control is one that
must be ignored. A test with only the first cannot tell a detection from a check
that fires on everything, which is the mistake `docs/ANTI-PATTERNS.md` records six
times.

## The lifecycle, and why INCONCLUSIVE is its own state

    REGISTERED -> ACCESS_DOCUMENTED -> TEST_CONTRACT_READY -> AUTHORIZED ->
    TESTED -> EVIDENCE_CAPTURED -> VALIDATED -> ACCEPTED | REJECTED | INCONCLUSIVE

Each edge carries its condition and nothing is promoted by hand. `INCONCLUSIVE` is
separate from `REJECTED` because absence of evidence is not evidence of absence:
a test that never got its answer is not a test that found nothing, and collapsing
the two would corrupt the acceptance rate. The counters keep `accepted`,
`rejected`, `inconclusive` and `undecided` apart, and the rate is
`accepted / (accepted + rejected)` - n/a when nothing has been decided.

## The evidence chain a finding keeps

program and scope; the version of the policy the test relied on; the test account
identity with no passwords or secrets stored; the time of the test; the request and
response, redacted of secrets; the control results; and the reason for the accept,
reject or inconclusive decision. `CAPTURE_FIELDS` are required when the test
finishes running; `decision_reason` is required at the decision.

## The three conditions that are checked at the edge, not assumed

The lifecycle is only worth having if the transitions check the thing they claim:

- `REGISTERED -> AUTHORIZED` only with a complete ten-field contract. A test can be
  authorized in one step, and only when every field is written.
- `TESTED -> VALIDATED` only with evidence *and* controls that passed: the positive
  control must read `fired` and the negative control must read `silent`. Recorded is
  not the same as passed.
- `VALIDATED -> ACCEPTED` only after reproducibility and scope are verified at that
  gate: the stored request and response carry a sha256 and a redaction record, and
  the scope carries the asset with its authorization.

## A fixed false positive is not a finding

Fixing a detector is evidence that the detection improved. It is counted on its own
line - `detection_improvements` - and never as an accepted finding, because a run
that stops crying wolf has not found a wolf.

## Where a test contract lives

`data/tests/<program>.json`, validated by `engine.test_governance.contract_missing`
and `can_start` before anything runs. `data/tests/creditkarma.json` is the first:
written, complete, and deliberately not `AUTHORIZED`, so nothing starts until the
contract has been read by the user.
