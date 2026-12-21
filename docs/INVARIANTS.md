# Invariants: behaviours that are locked, and the gate that keeps them

<!-- generated from data/invariants.json by scripts/invariants_doc.py; do not edit by hand -->

A habit of withdrawing claims is not a system. This is the system: behaviours this
repository has proven, where losing one quietly would be worse than never having had it.
The registry is `data/invariants.json` and this page is generated from it, so there is one
source of truth. The gate is `tests/test_invariants.py`, which runs in the same pytest
invocation as the rest of the suite.

## The three states

- **proven** - the behaviour exists and the correct-face test passes.
- **locked** - the correct face plus a breaking control that is refused, the test passes
  when run alone, the document is generated from this single source, and CI is green.
- **pending** - not yet proven at all.

A branch proves a behaviour and writes its breaking control. Promotion to `locked` happens
only after the merge and a green CI, and only the registry owner promotes.

## The exit is a record, not a deletion

An entry leaves a state only through a recorded change carrying the reason, who decided,
the date and what replaces it. The old entry stays in the registry, marked. A change to the
bar itself is recorded as a downgrade whose reason is the tightening of the definition, so
that a later reader does not mistake it for a behaviour that broke.

## By state

| state | entries |
| --- | --- |
| locked | 0 |
| proven | 3 |
| pending | 5 |
| **total** | **8** |

## Proven

### `no-redirect-followed`

In the inventory path, a 3xx is an observation: the status and the Location are recorded and the destination is never contacted.

- **scope**: requests made by scripts/inventory_scan.py through passive_enum.root_request, and the guard that replaces that path. Not every tool: a tool that follows a redirect inside the scope as part of its own check is a different behaviour and is not covered by this lock.
- **correct-face test**: `tests/test_no_redirect_invariant.py::test_a_302_is_recorded_and_the_destination_is_never_contacted`
- **breaking control**: `tests/test_no_redirect_invariant.py::test_a_following_opener_does_reach_the_second_server` - the same two local servers opened with urllib's default opener must produce a request on the second, or 'zero requests' could be a server that does not record rather than a hop that did not happen
- **branch or commit**: 64699fc, then 6c950db
- **blocker**: green CI on the head that carries it
- **proven**: 2026-12-21
- **why it matters**: This behaviour already existed and I wrongly reported it as a defect. If a rebuilt request path loses it, requests leave the estate and nothing says so.

### `counts-come-from-rows`

A count is derived from the rows it describes. A counter kept beside a list is never a source of truth.

- **scope**: any artefact in this repository that states a count over a list of records. It does not govern numbers a generator computes from its own input at the moment it writes the file.
- **correct-face test**: `tests/test_invariants.py::test_a_clean_record_passes_the_count_check`
- **breaking control**: `tests/test_invariants.py::test_a_tampered_counter_is_refused` - the same check fed a record whose counter disagrees with its rows must report the disagreement; a check that only passes on a clean tree has not been shown to detect a dirty one
- **branch or commit**: 00a0262, then 402a462
- **blocker**: green CI on the head that carries it
- **proven**: 2026-12-21
- **why it matters**: The inventory's request counter disagreed with its own rows and could not be reconciled afterwards; the difference became a question nobody could answer.

### `no-header-claim-without-a-request`

A row that never sent an HTTP request makes no claim about the identification header: the field says none sent and not applicable, and the request-side field is named for what was built, not what was sent.

- **scope**: rows in cases/grab-inventory-rows.json and any later inventory record that carries the same two fields.
- **correct-face test**: `tests/test_invariants.py::test_a_clean_record_passes_the_header_claim_check`
- **breaking control**: `tests/test_invariants.py::test_a_pre_http_row_claiming_the_header_was_sent_is_refused` - a pre-HTTP row given a header claim must be refused, or the check only describes rows it already agrees with
- **branch or commit**: 402a462, then 4830d4f
- **blocker**: green CI on the head that carries it
- **proven**: 2026-12-21
- **why it matters**: A handshake that never completed carries no header and breaks no rule. Saying that is not the same as saying nothing was sent, and the difference is what the program reads.


## Pending

### `header-on-the-wire`

The identifying header travels on the request the tool actually makes, proven against a server that records what arrived.

- **scope**: nuclei's requests and the inventory's requests, both under the guard.
- **correct-face test**: _empty_
- **breaking control**: _empty_ - planned: the same run with the header removed must be refused by the local recording server's assertion, so the pass cannot come from a run that never sent it
- **branch or commit**: _empty_
- **blocker**: the nuclei -H work has not landed on main
- **proven**: _not yet_
- **why it matters**: This is the original mistake: the policy asked for the header and nothing proved it arrived.

### `render-refuses`

The render refuses rather than falling back: a missing handle or a surviving placeholder stops the run.

- **scope**: the template render that builds the request headers.
- **correct-face test**: _empty_
- **breaking control**: _empty_ - planned: a template with a placeholder left in must stop the run, where the control is a complete template that renders
- **branch or commit**: _empty_
- **blocker**: the header branch has not landed
- **proven**: _not yet_
- **why it matters**: A fallback that renders an empty handle produces traffic that looks identified and is not.

### `handle-validated`

The handle is validated as characters before it reaches a header value, and a value carrying CRLF is refused.

- **scope**: every place a handle becomes a header value.
- **correct-face test**: _empty_
- **breaking control**: _empty_ - planned: a handle carrying a newline must be refused, where the control is a normal handle that is accepted
- **branch or commit**: _empty_
- **blocker**: the header branch has not landed
- **proven**: _not yet_
- **why it matters**: A header value built from unvalidated input can add headers of its own.

### `header-stays-in-scope`

The identifying header does not travel outside the program's scope: an in-scope host carries it, an out-of-scope host is blocked or carries nothing.

- **scope**: every request the guard permits, and the discovery sources, which carry no program header at all.
- **correct-face test**: _empty_
- **breaking control**: _empty_ - planned: an out-of-scope host must be refused or reached with no header, where the control is the in-scope host that carries it
- **branch or commit**: _empty_
- **blocker**: the guard has not landed
- **proven**: _not yet_
- **why it matters**: A redirect or a source service that receives the header is a request the program never offered.

### `secret-recorded-not-digested`

A credential-bearing header is recorded as a name and a presence, or as an HMAC with its key held outside the record - never as a bare digest.

- **scope**: the run record and any artefact written from it.
- **correct-face test**: _empty_
- **breaking control**: _empty_ - planned: a record that carries a digest of a known secret must be refused, where the control is the same secret recorded as name and presence
- **branch or commit**: _empty_
- **blocker**: the header branch has not landed
- **proven**: _not yet_
- **why it matters**: A digest of a secret is a verifier: anyone holding the record can test a guess against it.

## Recorded changes to the bar

- **2026-12-21** - tightening the definition, decided by owner: locked -> proven for `no-redirect-followed`, `counts-come-from-rows`, `no-header-claim-without-a-request`. these three were locked under the earlier definition, which required a test that exists, is not skipped and passes alone. The tightened definition also requires a breaking control, a single generated source, and a green CI. All three now carry a breaking control, and the green CI is not yet in hand, so they are proven rather than locked. Nothing about the behaviour regressed; only the bar moved.
