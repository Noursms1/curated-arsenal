# Scope calls

Findings and classes this repository has decided are **out of scope**, with the
program's own words. The point of the file is that a class ruled out once is not
rediscovered and submitted later by a different run: an entry here is a stop, not
a note.

A class is only recorded here when the policy text that excludes it is quoted
next to it. A verdict without a quote is an opinion and belongs in a report, not
in this file.

## Superhuman (superhuman.com, docs.superhuman.com, coda.io, codacontent.io)

### A host that resolves without a CDN or WAF in front of it
**Out of scope. Must not be generated or submitted.**

Excluded by, from the program's policy:

> Open Ports Scanning and Information Disclosure

> Missing SSL/TLS, DNS, CSP, or security headers without a working exploit

> Non-production or demo environment findings without sensitive data or
> production impact

An asset that answers on a public address, or a `dev.` hostname, with no CDN in
front of it is information disclosure about DNS and infrastructure. On its own
it has no working exploit, so it falls under the first two exclusions; when the
host is a development environment it also falls under the third. Recorded
2026-12-20 after `dev.codacontent.io` was observed to resolve to `127.0.0.1` on a
public resolver.

### What would change the verdict
A fetch performed by a service that is in scope, where a URL the user supplies
causes that service to request a host of our choosing and the response shows the
request landed somewhere it should not have. Then the finding is the fetch, not
the DNS record, and it is judged on its own terms. The DNS record alone never
becomes a finding.

### The unfurl fetcher is a named exclusion
**Surface closed. Not probed.**

The link-preview path in the Superhuman Docs editor calls
`POST /api/oembedResolve` with `{Id, type, url}` (read from the app's own
shipped JavaScript, 2026-12-20). The policy excludes that endpoint by name:

> Apparent SSRF of /api/oembedResolve (uses Iframely)

The same provider also issues a GET `/api/oembed`-shaped request taking `url`,
`isMobile` and `type`. **Closed by the exclusion's intent, not by its letter.**
The exclusion names the POST path and not this one; the whole unfurl feature is
treated as closed anyway, because it is one feature and the policy's intent is
plain. A report built on that distinction would be closed as N/A and would cost
ranking, so the sibling path stays unprobed. Reopening it needs an instruction
that names this path, with this text in front of the decision.

## Technique: the bundle is the map

When a fetcher is only reachable through a gesture the browser cannot produce -
a real clipboard paste, a drag of a specific object, a menu item behind an
entitlement - the shipped JavaScript names it anyway. Read the app's own
resource list from the loaded page, fetch the bundles from cache, and search for
the call: in this case `_post("/api/oembedResolve", ...)` with `{Id, type, url}`.

The technique has a limit worth stating: the bundle proves which endpoint the
client *calls*, not that the server fetches anything, and not what it fetches.
It is a map to the place to look, never the evidence of the behaviour. The
evidence is still one request and its answer.

## Rule for this file

- One entry per class, with the quote that excludes it.
- State the observation that led to the call, dated.
- State what would change the verdict, so the next run does not re-litigate the
  same class from scratch.
- A wrong entry is corrected in place, never deleted.
