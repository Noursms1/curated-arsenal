# Passive Enumerator

Classifies a wildcard's hosts from certificate transparency, DNS, and one request to each host's root.

- **Group:** `web_surface`
- **Output class:** none of the library's classes. It produces a host inventory - which names exist,
  which resolve, what each root answers - and inventory is not a finding. The class belongs to the
  tool that reads a host this one names.
- **Verified:** needs_network - ran against a wildcard under a written permission, every name transparency returned, one root request each
- **Checked:** 2026-12-21 against a live wildcard named in `cases/sc-corp-passive-enum.json`
- **Example:** `python passive_enum.py --domain example.test --cache names.json --write`
- **Merge state:** canonical

## What it was checked against

A live wildcard, with the classification of every host recorded in
`cases/sc-corp-passive-enum.json` and the permission it ran under quoted in the
case file it belongs to.

## Declared limits

Passive sources only. One root request per resolving host. No flag adds a path, and
a test fails if one is ever added - a request to a guessed path is already an
active request. A rate-limit signal stops the run and every later host is recorded
as not tested. The estate-wide rate is computed and written into the case file
before the first request, because per-host counts are not the unit that matters.

## What this tool cost once

**73 requests across 75 hosts in about six minutes**, from one address, preceded a
temporary block on the user's own account on a program whose written answer had
asked for no tools that generate significant traffic. Per-host discipline was kept -
one root request per host - and estate-wide volume was not, and the edge sees the
estate rather than the host. The lesson is the limit: an answer that says no
significant traffic is a rate instruction, not a courtesy, so the estate-wide rate
is computed and written into the plan before the first request, and a run that
would exceed it is split across windows rather than compressed into one. The run,
its rate and the block are in `cases/sc-corp-passive-enum.json` field
`service_impact`.

## Where it can mislead

A redirect to an identity provider is a gate, not an open door. The first version
of the classifier read one as a host that answers, which is how a refusal becomes a
finding; the labels are now distinct and the stored rows were re-labelled from the
same evidence with no new request.
