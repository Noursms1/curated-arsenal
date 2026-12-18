# Recon

`engine/recon.py` runs one chain against one target and returns one report.
`POST /api/recon` is the only route that calls it. It reads public sources and
the target's own public pages; it starts no registered tool and grants no
permission.

```bash
curl -sS -X POST http://127.0.0.1:5000/api/recon \
  -H "X-Arsenal-Key: $ARSENAL_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"program": "slack", "target": "api.slack.com"}'
```

## The four states

Every source in `engine/sources/` returns a `SourceOutcome` whose state is one
of four values:

| state | means |
| --- | --- |
| `answered` | the provider answered, and the answer held something |
| `empty` | the provider answered, and there was nothing for this target |
| `blocked` | the provider answered with a refusal: a 401/403/429, a WAF or challenge page, or a body of the wrong shape |
| `could_not_ask` | the question never reached a provider that could answer: DNS, connection, TLS, timeout, a 5xx, or a credential this deployment does not hold |

Only `empty` is a fact about the target. The other two are facts about us or
about the provider, and a step assembled from them says so instead of showing a
clean zero.

The split between `blocked` and `could_not_ask` is deliberate. A 403 or a
challenge page means the provider said no. A 502 or a timeout means nothing
arrived and the provider decided nothing. crt.sh does both in different minutes,
so a run that collapsed them would report the same thing for two different
problems.

A step's state is the roll-up of its sources: `answered` if any answered,
otherwise `empty` if any answered and had nothing, otherwise `blocked` if any
refused, otherwise `could_not_ask`. `partial` is true when some source answered
and another did not, and the step sentence says the result is incomplete.

## The steps

1. **subdomains** - certificate transparency (crt.sh, Cert Spotter) plus the
   host indexes that answer from a cloud egress (HackerTarget, RapidDNS,
   urlscan, Wayback CDX). Every source is asked whatever the others said, so one
   refusal never zeroes the step. Hosts are filtered to the apex.
2. **dns** - A, AAAA, CNAME, MX, TXT and NS for the apex and for the ranked
   hosts, each record type carrying its own state. A host whose MX query timed
   out is not a host with no MX.
3. **endpoints** - the HTML and the JavaScript bundles it loads, read for
   paths, hosts and API-shaped endpoints. Every entry carries the file it came
   from. A path in a minified bundle is a reference, not a live route, and the
   report calls them candidates.
4. **fingerprint** - technology from headers, cookies, HTML and script paths,
   with the version only when the site states it. A cookie name proves a family,
   never a version.
5. **asn** - ASN, prefix and holder per address, from HackerTarget, RIPEstat and
   ipinfo, in that order, none of which needs a key. iptoasn is not used: it
   serves a multi-megabyte full-table dump per lookup.

## From endpoints to a test plan

`report["test_plan"]` turns the endpoints step into an ordered list of tests
somebody could run, rather than a list of URLs. Each entry is one endpoint plus
one parameter:

```
{rank, endpoint, method, parameter, parameter_in, parameter_confidence,
 endpoint_state, shape, tool, check, reason}
```

`parameter_in` is where the parameter lives: `query`, `path`, `form`, `json` or
`none`. `parameter_confidence` is `observed` when the site itself showed the
name (a query string it linked, a form field it rendered, a body key in a
bundle) and `inferred` when the name came from the path shape - a segment under
`/users/` looks like an id, so `id` is proposed, and the entry says so.
`endpoint_state` is `confirmed` only when this run fetched that exact URL, and
`referenced` for anything read out of a bundle or a link, because a path in a
minified file is a reference and not a route that answers.

The shape of the value decides the tool: a parameter whose name or sample value
is a URL is routed to the open-redirect tools, an identifier to the injection
and traversal tools, a token to the auth checks, and so on. Where no tool in
the catalogue can test a parameter, the entry is not planned as actionable - it
lands in `test_plan["untestable"]` with the reason, and the counts are in
`untestable_total`. Third-party hosts, tracking parameters (`utm_*`, `fbclid`,
`gclid`) and static assets with a query string are left out the same way, and
`third_party_endpoints` says how many were dropped.

## Asking a path whether it answers

A path read out of a bundle is a reference. `report["route_checks"]` asks the
candidate paths whether they answer, once each, so the plan can rank a route
that exists above a string that might not.

What it does is deliberately small. One `GET` per path, with no payload, no
query string, no header tricks, no variants, and no following of the redirect:
the 3xx and its `Location` are the fact, and following it would be a second
request. Only paths on the host this run was authorised for are candidates; a
path on another host under the apex is a different asset with its own scope
entry, so it stays referenced and is never asked. Only `GET` is a candidate, and
static files are skipped.

Three things gate it, in this order:

1. **The program's own rules.** The same check the run gate uses: the program's
   profile first, the live policy text when the caller has it, and the keyword
   rules when neither decides. A program that forbids automated testing gets no
   request at all, and the report quotes the rule that stopped it. A program
   that only closes unvalidated automated reports is allowed, and the plan says
   in its own words that everything in it is a lead to confirm by hand.
2. **The rate.** A program that states a request rate gets it; one that states
   nothing gets one request a second.
3. **The cap.** Ten paths per run by default, `max_route_checks` on the request
   to change it, fifty at most, and `0` turns the check off. The plan says how
   many were asked and how many were left for being over the cap.

Each answer is recorded as evidence: the status code, the `Location` and whether
it lands on a sign-in page, the final URL, and the content type. Those become
one of six facts about the path:

| state | what happened |
| --- | --- |
| `answered` | 2xx |
| `redirected` | 3xx, with the `Location` it would go to |
| `refused` | 401, 403, 407, 429, or a challenge page served with a 200 |
| `rejected` | any other 4xx: the route exists and refused this request |
| `not_found` | 404 or 410 |
| `could_not_ask` | a 5xx or a transport failure: the route was not asked, it failed |

`answered`, `redirected`, `refused` and `rejected` all mean the route is there,
and they set the endpoint's `state` to `confirmed` on the strength of it. A 404
does not: it keeps the entry referenced and ranks it below a path nobody has
asked about yet, because "this does not exist" is weaker evidence than "nobody
has looked".

None of this is a finding. It is plan evidence, and `report["findings"]` is
unchanged by it.

## Running under a test account

A target that hides its application behind a login answers a visitor with a sign
in page, and every endpoint read from that page is the login's. A run may name a
session: the cookies and headers of the researcher's own test account.

The chain does not decide whether it may use one. That happens before it starts,
in `engine.sessions`: the session must belong to this program and this host, and
the program's own rules must allow both automated and authenticated testing. A
session that fails any of those is a refusal, not a run that quietly continues as
an anonymous visitor.

When it is allowed, the material goes to the page fetch, to the bundles and to
every route check, sent as a browser would send it: its headers in place, its
cookies as one `Cookie` header. The report says the session was used by label,
and the run record keeps the label, the program, the host, that the account is
the researcher's own, and whether it was used. The material is never written to
the report, the record, the export or the response.

A scanner that does not declare it can take session headers runs without the
session, and the result says so rather than looking authenticated when half of it
was not.

## The edge

`edge.edge_only` is true only when something says so: a header the edge sets
(`cf-ray`, `x-amz-cf-id`, `x-akamai-*`, `x-vercel-id`, ...), a CNAME into a
provider, or an address in a network that is only ever an edge. An address in
Amazon's, Google's or Microsoft's network is **not** enough on its own, because
an EC2, Compute Engine or Azure VM is also in those networks; the report says
which network it saw and does not claim a CDN.

When a target is edge-only, `what_to_test` names the tools that cannot say
anything about it - a port scan reaches the edge, so every port it reports is
the edge's - and the tools that still can, which are the ones reading DNS,
certificates, archives and storage buckets, plus the application-level checks
that go through the edge to the app.

One tool per job. `subdomain_finder_via_certificate_transpa` is not in the
subdomain capability: it reads crt.sh, OTX and URLScan, all three of which
`subenum1` reads alongside Wayback and HackerTarget, so it was never a second
path - when crt.sh refuses, the keeper still has two sources the finder did not
have. Do not add it back as a fallback.

## Findings

`report["findings"]` is in the shared finding shape (`engine/findings.py`): one
finding per step that found something, carrying the count and the top of the
list in its evidence, plus one for each host that is more than a name. Recon
establishes facts, not vulnerabilities, so every finding is severity `info`.
Confidence is `certain` for something read from a record or a header and `firm`
for a string the site served.

The finding id is derived from the fingerprint, which is
`<kind>:<host>:<detail>`, so the same fact keeps the same id across runs and a
run history can compare two of them.

## Verified from this environment

Run on 2026-12-18 against `api.slack.com` (apex `slack.com`) and `x.ai`:

| source | api.slack.com | x.ai |
| --- | --- | --- |
| crt.sh | answered on one run, HTTP 502 on another | HTTP 502 |
| Cert Spotter | answered | answered |
| HackerTarget | answered | refused (rate limit) |
| RapidDNS | answered | answered |
| urlscan | answered, nothing under the apex | answered |
| Wayback CDX | answered | answered |
| the site's HTML | answered | HTTP 403 from Cloudflare |

Run on the same day against `slack.com` with the existence check on and then
off, from the same endpoint set:

| | check off | check on |
| --- | --- | --- |
| paths asked | 0 | 10 (37 to 45 more left over the cap, by run) |
| answered 200 | 0 | 7 |
| redirected | 0 | 1 (`/mweb-signin-start` -> 302 -> `/signin`) |
| refused | 0 | 1 (`/get-started`, HTTP 403) |
| 404 | 0 | 1 (`/412`, a numeric path out of a bundle) |
| endpoints confirmed | 0 | 9 |
| plan entries on a confirmed route | 0 of 16 | 12 of 16 |
| the route check's own wall time | 0s | 10.6s |

`api.slack.com` came back edge-only on Amazon CloudFront, from `x-amz-cf-id`
and `server: envoy`. `x.ai` came back edge-only on Cloudflare, from `cf-ray`,
`server: cloudflare` and AS13335, and the site refused the page, which the
endpoint and fingerprint steps report as `blocked` rather than as a site with
nothing in it.

## Tests

`tests/test_recon_sources.py`. Every test is hermetic: the one place that would
reach the network is monkeypatched, so the suite never scans anything.
