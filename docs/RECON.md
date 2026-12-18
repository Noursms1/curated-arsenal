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

`api.slack.com` came back edge-only on Amazon CloudFront, from `x-amz-cf-id`
and `server: envoy`. `x.ai` came back edge-only on Cloudflare, from `cf-ray`,
`server: cloudflare` and AS13335, and the site refused the page, which the
endpoint and fingerprint steps report as `blocked` rather than as a site with
nothing in it.

## Tests

`tests/test_recon_sources.py`. Every test is hermetic: the one place that would
reach the network is monkeypatched, so the suite never scans anything.
