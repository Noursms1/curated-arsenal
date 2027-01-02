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
| proven | 14 |
| pending | 3 |
| **total** | **17** |

## Proven

### `no-redirect-followed`

In the inventory path, a 3xx is an observation: the status and the Location are recorded and the destination is never contacted.

- **scope**: requests made by scripts/inventory_scan.py through passive_enum.root_request, and the guard that replaces that path. Not every tool: a tool that follows a redirect inside the scope as part of its own check is a different behaviour and is not covered by this lock.
- **correct-face tests**: `tests/test_no_redirect_invariant.py::test_a_302_is_recorded_and_the_destination_is_never_contacted`
- **breaking control**: `tests/test_no_redirect_invariant.py::test_a_following_opener_does_reach_the_second_server` - the same two local servers opened with urllib's default opener must produce a request on the second, or 'zero requests' could be a server that does not record rather than a hop that did not happen
- **commits**: `6c950db`, `0df2cb0`
- **blocker**: awaiting_ci - green CI on the head that carries it
- **proven**: 2026-12-21
- **why it matters**: This behaviour already existed and I wrongly reported it as a defect. If a rebuilt request path loses it, requests leave the estate and nothing says so.

### `counts-come-from-rows`

A count is derived from the rows it describes. A counter kept beside a list is never a source of truth.

- **scope**: any artefact in this repository that states a count over a list of records. It does not govern numbers a generator computes from its own input at the moment it writes the file.
- **correct-face tests**: `tests/test_invariants.py::test_a_clean_record_passes_the_count_check`
- **breaking control**: `tests/test_invariants.py::test_a_tampered_counter_is_refused` - the same check fed a record whose counter disagrees with its rows must report the disagreement; a check that only passes on a clean tree has not been shown to detect a dirty one
- **commits**: `00a0262`, `402a462`
- **blocker**: awaiting_ci - green CI on the head that carries it
- **proven**: 2026-12-21
- **why it matters**: The inventory's request counter disagreed with its own rows and could not be reconciled afterwards; the difference became a question nobody could answer.

### `no-header-claim-without-a-request`

A row that never sent an HTTP request makes no claim about the identification header: the field says none sent and not applicable, and the request-side field is named for what was built, not what was sent.

- **scope**: rows in cases/grab-inventory-rows.json and any later inventory record that carries the same two fields.
- **correct-face tests**: `tests/test_invariants.py::test_a_clean_record_passes_the_header_claim_check`
- **breaking control**: `tests/test_invariants.py::test_a_pre_http_row_claiming_the_header_was_sent_is_refused` - a pre-HTTP row given a header claim must be refused, or the check only describes rows it already agrees with
- **commits**: `402a462`, `4830d4f`
- **blocker**: awaiting_ci - green CI on the head that carries it
- **proven**: 2026-12-21
- **why it matters**: A handshake that never completed carries no header and breaks no rule. Saying that is not the same as saying nothing was sent, and the difference is what the program reads.

### `header-on-the-wire`

The identifying header travels on the request the tool actually makes, proven against a server that records what arrived.

- **scope**: nuclei's requests and the inventory's requests, both under the guard.
- **correct-face tests**: `tests/test_program_headers.py::test_the_required_header_reaches_the_wire_through_requests`
- **breaking control**: `tests/test_net_guard.py::test_a_request_with_no_program_header_arrives_without_it` - the same run with the header removed must be refused by the local recording server's assertion, so the pass cannot come from a run that never sent it
- **commits**: _empty_
- **blocker**: awaiting_merge - proven on that branch and not merged; promotion to locked needs the merge and a green run on the merge commit
- **proven**: 2026-12-21
- **why it matters**: This is the original mistake: the policy asked for the header and nothing proved it arrived.

### `render-refuses`

The render refuses rather than falling back: a missing handle or a surviving placeholder stops the run.

- **scope**: the template render that builds the request headers.
- **correct-face tests**: `tests/test_program_headers.py::test_a_script_stops_rather_than_send_a_placeholder`
- **breaking control**: `tests/test_program_headers.py::test_no_headers_means_no_patch` - a template with a placeholder left in must stop the run, where the control is a complete template that renders
- **commits**: _empty_
- **blocker**: awaiting_merge - proven on that branch and not merged; promotion to locked needs the merge and a green run on the merge commit
- **proven**: 2026-12-21
- **why it matters**: A fallback that renders an empty handle produces traffic that looks identified and is not.

### `handle-validated`

The handle is validated as characters before it reaches a header value, and a value carrying CRLF is refused.

- **scope**: every place a handle becomes a header value.
- **correct-face tests**: `tests/test_net_guard.py::test_a_header_value_carrying_a_newline_never_reaches_the_server`
- **breaking control**: `tests/test_program_headers.py::test_the_required_header_reaches_the_wire_through_requests` - a normal handle is accepted and arrives, where the newline case is refused; the earlier link pointed at the scope test, which is a mislink rather than a downgrade
- **commits**: _empty_
- **blocker**: awaiting_merge - proven on that branch and not merged; promotion to locked needs the merge and a green run on the merge commit
- **proven**: 2026-12-21
- **why it matters**: A header value built from unvalidated input can add headers of its own.

### `secret-recorded-not-digested`

A credential-bearing header is recorded as a name and a presence, or as an HMAC with its key held outside the record - never as a bare digest.

- **scope**: the run record and any artefact written from it.
- **correct-face tests**: `tests/test_program_headers.py::test_the_record_keeps_an_identifying_value_and_never_a_credential`
- **breaking control**: `tests/test_program_headers.py::test_a_credential_recorded_as_its_value_is_rejected` - a record that carries a digest of a known secret must be refused, where the control is the same secret recorded as name and presence
- **commits**: _empty_
- **blocker**: awaiting_merge - proven on that branch and not merged; promotion to locked needs the merge and a green run on the merge commit
- **proven**: 2026-12-21
- **why it matters**: A digest of a secret is a verifier: anyone holding the record can test a guess against it.

### `scope-read-is-local`

The scope reader produces its artefact with every socket refused, and an actual connection attempt under the same lock fails.

- **scope**: scripts/scope_read.py.
- **correct-face tests**: `tests/test_scope_read.py::test_it_works_with_the_network_blocked`
- **breaking control**: `tests/test_scope_read.py::test_a_connection_attempt_under_the_same_lock_fails` - reading a page with sockets refused does not prove the refusal works; a connection attempt under the same lock must fail
- **commits**: `0df2cb0`, `858770d`
- **blocker**: awaiting_ci - green CI on the head that carries it
- **proven**: 2026-12-21
- **why it matters**: Its classification as a local reader rests on this, not on its name.

### `no-connection-site-undecided`

No module in the tree opens a network connection that nobody decided about: every connection site is either behind the guard or named on a snapshot list with its policy row.

- **scope**: the whole tree, by static inspection of connection sites.
- **correct-face tests**: `tests/test_net_sites.py::test_the_tree_has_no_connection_site_nobody_decided_about`
- **breaking control**: `tests/test_net_sites.py::test_it_fires_on_a_file_that_opens_its_own_connection` - a file that opens its own connection must make the check fire, or the check is a snapshot of what it already agrees with
- **commits**: _empty_
- **blocker**: awaiting_merge - proven on that branch and not merged; promotion to locked needs the merge and a green run on the merge commit
- **requirement**: adding a name to KNOWN_UNGUARDED fails the build until a matching policy decision row exists, or the list is a permission in practice
- **proven**: 2026-12-21
- **why it matters**: This is the check that makes a new unguarded connection site visible instead of silent. The known-unguarded list is a snapshot, not a permission.

### `trap-holds-no-real-value`

A trap is planted only with a value declared worthless: a testnet, a fake processor or a token that cannot be transferred. A decoy naming a mainnet, a live rail or a real wallet is refused before it is stored.

- **scope**: engine/trap_policy.py::check, reached by every record through engine/trap.py::register. It reads what the record declares about its value; it does not read the chain or the rail.
- **correct-face tests**: `tests/test_trap_policy.py::test_a_synthetic_decoy_is_allowed`
- **breaking control**: `tests/test_trap_policy.py::test_a_decoy_pointing_at_a_real_rail_is_refused` - the same record pointed at a mainnet id, at a live rail or at a declared mainnet network must be refused by code, or the allow would pass for a record whose value nobody checked
- **commits**: _empty_
- **blocker**: awaiting_merge - proven on feat/trap-layer and not merged; promotion to locked needs the merge and a green run on the merge commit
- **proven**: 2027-01-02
- **why it matters**: This feature is one field away from a decoy that moves real money or names a real network. The difference has to be a refusal in code, not a review habit, because the record is written by whoever is in a hurry.

### `trace-chain-verifies`

Every event in a trap trace carries the hash of the event before it, so an edited or removed event is a broken link the verifier names by number rather than a suspicion.

- **scope**: engine/trap_trace.py::append and ::verify, over the trace files this repository writes. It does not cover a record kept by anything else, and a trace the host never wrote is not covered by this at all.
- **correct-face tests**: `tests/test_trap_trace.py::test_a_clean_chain_verifies`
- **breaking control**: `tests/test_trap_trace.py::test_a_tampered_event_is_named_by_the_verifier` - an editor that leaves the chain verifying has not been shown to detect an edit; the same trace with one field changed must come back broken, at that event's number
- **commits**: _empty_
- **blocker**: awaiting_merge - proven on feat/trap-layer and not merged; promotion to locked needs the merge and a green run on the merge commit
- **proven**: 2027-01-02
- **why it matters**: A trace is the only thing between a trap firing and a claim, and a trace that can be edited after the fact is a story rather than evidence.

### `unattributed-touch-never-upgrades`

A trace whose touch is attributed to nobody is recorded as a signal and never becomes upgradable, whatever else the trace carries. The same trace with a named actor is upgradable, so the actor field is what decides.

- **scope**: engine/trap_trace.py::outcome, over the traces this repository writes. It decides whether the trace may be worked on; it makes no claim about the target.
- **correct-face tests**: `tests/test_trap_trace.py::test_an_unknown_actor_trace_is_not_upgradable`
- **breaking control**: `tests/test_trap_trace.py::test_the_same_trace_with_a_named_actor_is_upgradable` - the same three events with only the actor changed must be upgradable, or the refusal could be the absence of a touch rather than the missing attribution
- **commits**: _empty_
- **blocker**: awaiting_merge - proven on feat/trap-layer and not merged; promotion to locked needs the merge and a green run on the merge commit
- **proven**: 2027-01-02
- **why it matters**: An unattributed touch is the most interesting row in a trace and the easiest one to read as an accusation. Turning it into a claim would make the instrument a machine for naming people.

### `trap-refused-outside-allowed-environments`

A trap exists only in an environment we own or are authorised in. A passive marker is allowed on an authorised scope; an active lure there is refused by name, because a lure changes what a real person meets.

- **scope**: engine/trap_policy.py::check and the environment list it holds: local container, testnet, authorised scope. It governs the record, not the host that would run the trap.
- **correct-face tests**: `tests/test_trap_policy.py::test_a_local_canary_is_allowed`
- **breaking control**: `tests/test_trap_policy.py::test_an_active_lure_on_an_authorised_scope_is_refused` - a passive marker on a scope that is not ours must stay allowed while an active lure there is refused, or the rule would be 'no traps anywhere' rather than 'no lures where people are'
- **commits**: _empty_
- **blocker**: awaiting_merge - proven on feat/trap-layer and not merged; promotion to locked needs the merge and a green run on the merge commit
- **proven**: 2027-01-02
- **why it matters**: The same object is a measurement instrument in a container and a trap for a stranger on a live scope. The environment is the difference, so it is a refusal and not a note in a plan.

### `halt-stops-acceptance-not-the-record`

A halt stops planting and stops accepting touches at once, and the system may pull it with no person present. It changes no trap's state and no recorded event: it is recorded as an event by the actor that pulled it, with its reason.

- **scope**: engine/trap.py::halt, ::resume and the two functions it guards, ::register and ::note_touch. It governs the register; it does not stop a host outside this repository from answering a canary, which is why disarming the host is a separate act.
- **correct-face tests**: `tests/test_trap_registry.py::test_the_system_can_halt_acceptance_without_a_person`
- **breaking control**: `tests/test_trap_registry.py::test_a_halt_changes_no_trap_and_no_recorded_event` - a halt that edited a row or dropped an event would be a halt that can hide what it was pulled for; the same register before and after a halt must differ by exactly one appended event
- **commits**: _empty_
- **blocker**: awaiting_merge - proven on feat/trap-layer and not merged; promotion to locked needs the merge and a green run on the merge commit
- **proven**: 2027-01-02
- **why it matters**: Disarming is a person's act because it ends a trap, and that rule is worth nothing if it also stops the system from stopping the machine. The two acts are kept apart: one ends a trap, the other ends what comes next and keeps the record.


## Pending

### `header-stays-in-scope`

The identifying header does not travel outside the program's scope: an in-scope host carries it, an out-of-scope host is blocked or carries nothing.

- **scope**: every request the guard permits, and the discovery sources, which carry no program header at all.
- **correct-face tests**: _empty_
- **breaking control**: _empty_ - written as a library matrix, not one test: urllib, requests, direct http.client, every other HTTP library in the dependencies, and raw socket.create_connection, each with two faces - out of scope refused with the recording server seeing zero, in scope passing with the header. A network subprocess is outside the matrix by nature and its claim is bounded by that; its responsibility sits with the runner and the static check
- **commits**: _empty_
- **blocker**: awaiting_matrix - the urllib3 hole: the patch covered http.client and urllib3 defines its own connect(), so every requests-based path walked past it. The row's evidence was narrower than its claim
- **requirement**: host matching tested with its ugly cases: letter case, trailing dot, punycode, an unexpected port, and an out-of-scope entry checked before a wildcard. The qms shape is written down in tests/test_grab_host_matching.py: a wildcard exclusion beats the wildcard, an exact exclusion does not, and a bare label is a host not a namespace
- **requirement**: a name in scope that resolves to a private address or loopback is refused: scope over a name is not authorization to reach an internal network
- **requirement**: install once and it never widens: re-installing wider in the same process is refused, narrowing only
- **requirement**: the scope context is isolated between concurrent runs in one process, tested with two runs against different hosts rather than assumed
- **requirement**: refusal on a missing scope distinguishes the exit categories: program target refused, named discovery source passes without the header, localhost passes with explicit authorization
- **proven**: _not yet_
- **why it matters**: A redirect or a source service that receives the header is a request the program never offered.

### `hackerone-submit-allowlisted`

The submission client reaches only its named hosts, carries its token nowhere else, refuses a redirect that leaves them, and never carries a program header.

- **scope**: the hackerone_submit tool and anything that shares its credential.
- **correct-face tests**: _empty_
- **breaking control**: _empty_ - a redirect to a host outside the named list must be refused, where the control is a request to a named host that succeeds
- **commits**: _empty_
- **blocker**: not_written - not written yet
- **requirement**: the allowlist names specific hosts by literal
- **requirement**: https and port 443 only
- **requirement**: the token travels nowhere else
- **requirement**: a redirect from it to outside is refused
- **requirement**: the program header never goes with it
- **proven**: _not yet_
- **why it matters**: It holds the account credential; a redirect or a shared client is how that credential leaves.

### `redirect-inside-scope-is-a-new-attempt`

A redirect whose destination is inside the program's scope is a new attempt, scheduled, through the same gates; the destination is recorded and never followed automatically.

- **scope**: the inventory path and the guard.
- **correct-face tests**: _empty_
- **breaking control**: _empty_ - a redirect to an in-scope host must produce a separate scheduled attempt with its own record, and the control is the same redirect to an out-of-scope host, which produces an observation and no attempt
- **commits**: _empty_
- **blocker**: not_written - not written: the policy is recorded in the case file, the mechanism is not
- **requirement**: a depth limit and loop detection, so a chain cannot walk the estate
- **requirement**: an https to http downgrade is refused
- **requirement**: an out-of-scope entry beats a wildcard when both would match, and the exclusion's shape decides what it covers: wildcard yes, exact only the literal host (tests/test_grab_host_matching.py); the test states what our matcher does and makes no claim about Grab's scope, because no committed evidence lists a qms exclusion
- **requirement**: a destination that resolves to a private or loopback address is refused
- **requirement**: the new attempt counts against the rate limit and is linked to the parent row that produced it
- **proven**: _not yet_
- **why it matters**: Following a redirect automatically is how a request reaches a host the run was never given; refusing to follow it is how the destination stays a fact instead of an action.

## Recorded changes to the bar

- **2026-12-21** - tightening the definition, decided by owner: locked -> proven for `no-redirect-followed`, `counts-come-from-rows`, `no-header-claim-without-a-request`. these three were locked under the earlier definition, which required a test that exists, is not skipped and passes alone. The tightened definition also requires a breaking control, a single generated source, and a green CI. All three now carry a breaking control, and the green CI is not yet in hand, so they are proven rather than locked. Nothing about the behaviour regressed; only the bar moved.
- **2026-12-21** - the evidence was narrower than the claim, decided by owner: proven -> pending for `header-stays-in-scope`. the urllib3 hole was found after the row was written: the patch covered http.client, and urllib3 defines its own connect(), so every requests-based path walked past it. The re-proof is a library matrix with two faces per library
