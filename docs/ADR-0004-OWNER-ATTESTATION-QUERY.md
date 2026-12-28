# ADR-0004: A key may ask whether its own program's attestation ran

- Status: Accepted
- Date: 2026-12-28
- Decided by: Nour Omar, 2026-12-28
- Scope: `engine/attestations.py`, `engine/usage.py`, the route that answers the question, and their tests
- Related: [API.md](API.md), [ENGINE-ANSWER-GATE.md](ENGINE-ANSWER-GATE.md), [SECURITY.md](SECURITY.md)

This record decides that the owner of an attested program may ask, with a key and
no browser, whether that program's attestation ran, and that the answer is three
facts and nothing else. The decision is the owner's: it adds a route to a security
product and it decides what that route may say.

## Goal

An attested run should be observable by the person who started it without the admin
secret. Nothing else about the run becomes readable in the process.

## Context

Before a run, the gate asks two attestations: the code of conduct once per operator,
and a program once per operator per version of its policy, its automation rules and
its scope. They are recorded by `POST /api/intigriti/attestation` and checked by
`Attestations.check`.

Nothing answered the operator's own question afterwards. The only way to see whether
a run had gone through was the admin surface, which is behind the admin secret, and
the admin secret is fill-only in the vault. So the deployment could not be monitored
without a browser: every fact about it during the six hours before this decision came
from the owner pasting screenshots.

Nothing stored whether a run had used an attestation, so the question could not be
answered from what was already written.

## Decision

The decision is the owner's, given on 2026-12-28 at 18:15, and it is that the query
is added for the owner of the attested program only.

- **Three facts and nothing else.** `GET /api/intigriti/attestation?program=<handle>`
  answers `ran`, `version` and `since`: whether a run has been recorded that stood on
  the attestation, the version it was taken over, and when it was made. Any field
  beyond those three is a defect - no operator identity, no findings, no targets, no
  counts of what was found.
- **The scope is the key's own label.** The operator an attestation is recorded under
  is the holder of the key that attested, so the route reads that label and takes no
  parameter for it. A key never answers for another key's label, and no route reads
  another program's attestation.
- **A program the key never attested answers no.** `ran: false` with both other facts
  null, which is the same answer as an attestation no run has used.
- **`ran` is written where the run is recorded.** `Attestations.mark_run` stamps the
  record a run stood on, from `_record` for tool runs and `_record_history` for recon,
  not from the gate: a run the gate admitted and that then failed never became a run,
  and a stamp at the gate would tell its owner it had. The stamp never creates a
  record, so a run passing near a program cannot make it look attested, and the next
  attestation does not inherit it, because a new version has not been run on.
- **Every query is logged.** Each call leaves one usage entry of a new kind, `query`,
  on the surface `GET /api/admin/usage` already reads: the label, the program as the
  target, the route and the outcome. A refusal leaves the entry the key gate already
  writes. The admin secret boundary is untouched, and no new admin route is added.

## Alternatives considered

| Alternative | Why it was not chosen |
| --- | --- |
| Answer from the admin surface | It is behind the admin secret, which is fill-only in the vault, so the deployment still could not be monitored without a browser |
| Answer `ran` from the run history | The history is capped at 200 runs, so the answer would depend on whether a later run had evicted the one asked about. The stamp is one field on the record the question is about |
| Stamp at the gate | The gate admits a run; it does not record one. A run refused after the gate would read as used |
| Return the operator, the findings or a run count | The owner's ruling: the owner asking whether their run went through is not a window into what the run did |
| Let a key name the operator it asks about | That is the route this decision refuses. The label comes from the key |
| Log the query in the run log line on stderr | The owner cannot read it in the product, and a serverless deployment keeps no log the owner can query. The usage surface already answers "what did this key do", and a query is a thing a key did |

## Consequences

Positive:

- An owner can answer "did my attested run go through, and at which version" with one
  request and a key, without the admin secret and without a browser.
- The question and its answer are on the same audit surface as every other call the
  key makes.
- An attestation that has never been run on is distinguishable from one that has, in
  one field.

Negative:

- Every run writes one more thing to the attestation store: one load and one save. A
  stamp that cannot be written is swallowed, so the run is never failed by it.
- A query that names a program the key never attested cannot be told apart from one
  the key attested and has not run on, by design: the answer is the same three facts.
- The usage document now carries queries, so its entry cap is shared with them.

## Evidence

Ten tests in `tests/test_attestations.py` hold this, all new on the change that carries
this record: the answer is three facts and no more; a run stamps the attestation it
stood on; a stamp never brings an attestation into being; a new version does not
inherit the stamp; another operator's attestation is not read; the query answers for
the key's own program; a key never answers for another key's label; every query leaves
one usage entry; a query with no program is refused and logged; and the wiring, that a
recon run which went through is what the owner's own query then reports.
