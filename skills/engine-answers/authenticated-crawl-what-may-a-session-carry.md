---
name: authenticated-crawl-what-may-a-session-carry
question: what may an authenticated crawl send, and what must never leave the session it carries?
answered_by: engine
---

# What a crawl may send, and what the session may never become

## The question

The gap this answers is that every check in this app is a point probe: a URL, an endpoint
or a token, answered about as an anonymous visitor. Most findings that matter are behind a
login. A crawl closes that gap by carrying a session the user owns and walking what is
behind it - and a crawl is therefore the one part of this app that acts as somebody's
account.

The question is what it may send, and what must never leave the session it carries.

Everything below is read from the implementation at `engine/crawl.py`. Each claim names the
code that enforces it and the test that fails if the enforcement is removed.

## The session is referenced, never carried

The plan holds `sessions.metadata_of(session)`: the label, the program, the host, whether
the account is the user's, the proof block with its level, the owner, and the time the
session was stored, named `sealed_at`. The proof level is the claim the block is allowed to
make: `identity` when a marker the page carries for this account matched, `authenticated_only`
when the page only refused an anonymous visitor, and a stored block that claims the first
without a marker is `unverified_session`. The owner is required - a session that names nobody
is `session_unattributed` - and `age.known` is false, because the capture time is not
recorded anywhere the plan can read. It holds no cookie, no header and no token, and `run`
takes the material as a separate argument, so a plan can be printed, logged or attached to a
report without it.
`test_the_plan_carries_the_session_labels_and_never_its_material` fails if a cookie value
appears in the plan.

A session that is unverified is `session_unverified`, one that does not say the account is
the user's is `session_not_owned`, one whose host is not the seed's is `seed_off_host`, and
one swapped in after the plan was made is `session_does_not_match_plan`
(`test_an_unverified_session_is_refused_by_name`,
`test_a_session_that_does_not_say_the_account_is_the_users_is_refused`,
`test_a_seed_on_another_host_is_refused_and_names_both_hosts`,
`test_a_session_that_is_not_the_plans_own_is_refused`).

## The policy gate is asked before the first request

`plan` asks, in this order and by name: is there policy text (`policy_not_held`), is the
reading current (`policy_changed`, `policy_stale`, `policy_undated`), is the program
profiled (`no_profile`), does the policy allow automated testing (`program_prohibits`,
`automation_not_stated`), does it allow authenticated testing (`authenticated_prohibited`).
Each refusal carries the sentence it stood on, and the freshness states are the ones
`engine.program_profiles.freshness` already answers for a step. Tests:
`test_no_policy_read_is_named_and_is_not_a_permission`,
`test_a_policy_that_changed_since_the_profile_was_read_refuses_the_crawl`,
`test_a_program_nobody_profiled_is_not_crawled`,
`test_a_policy_that_forbids_automation_refuses_the_crawl_with_its_sentence`,
`test_a_policy_that_does_not_state_automation_is_not_a_permission`,
`test_a_policy_that_forbids_authenticated_testing_refuses_the_crawl`.

A refusal is never listed beside a silence: once a refusal is present the silences are
dropped, because a silence read next to a prohibition looks like the reason
(`test_a_refusal_is_not_listed_beside_a_silence`).

## What it sends

`GET`, or `HEAD` when the caller asks for it, and nothing else: another verb is
`method_not_allowed` (`test_a_head_request_is_allowed_and_a_write_verb_is_not`). No form is
submitted; a form's action is recorded and the form is not posted. A path whose own words
say it changes state - logout, reset, password, delete, revoke, purchase and the rest - is
skipped as `state_changing_path`, with the word that named it
(`test_a_state_changing_link_is_skipped_by_the_word_that_named_it`).

It never signs in, never tries a second credential and never answers a challenge: a
redirect to a sign-in page stops the walk with `redirect_to_sign_in`, a challenge path with
`challenge_required`, and a 401 with `session_expired`. None of them is retried
(`test_a_redirect_to_a_sign_in_page_stops_the_walk`,
`test_a_401_is_a_named_session_expiry_and_stops_the_walk`,
`test_fixture_an_expired_session_is_a_named_stop_and_nothing_is_retried`). A 429 stops the
walk as `rate_limited` with the program's `Retry-After`, and is not retried either
(`test_a_429_stops_the_walk_and_is_not_retried`).

## What it walks

Every URL is checked before it is fetched: the normalized origin of the seed - scheme, host
and effective port - the asset list, and the state-changing words. A link to another host is recorded as `off_host` and never fetched; a redirect's
target is checked by the same rules before it is followed
(`test_a_link_to_another_host_is_named_and_never_fetched`,
`test_a_redirect_off_the_session_host_is_recorded_and_not_followed`). Nothing is guessed:
the set of requests equals the set of pages the seed linked to
(`test_a_crawl_never_requests_a_path_nobody_linked_to`).

A host seen in a link is `discovered`, with `authorised: false`. It is evidence about the
target and not a permission: it is never fetched, it does not widen the scope of the walk
that found it, and it reaches a schedule only after a person intersects it with the
program's registered scope (`test_a_link_to_another_host_is_named_and_never_fetched`).

## What it keeps, and what it refuses to keep

A page is a URL, a status, a content type, a byte count, a SHA-256 digest, a title, a count
of links and the forms' actions. The body is never kept
(`test_a_page_is_kept_as_a_digest_and_never_as_a_body`). The record is scrubbed with
`engine.sessions.scrub_document` against the session's own secret list and then searched
for those secrets; a record that still holds one is refused with `material_in_record`
rather than returned (`test_a_record_that_still_carries_the_material_is_refused_not_returned`,
and `test_a_page_that_echoes_the_session_is_recorded_redacted` for the page that prints the
cookie in its title). An address or a run of seven digits or more is redacted by shape
(`test_an_address_or_a_long_number_in_a_page_is_taken_out_of_the_record`). A recorded URL
carries no secret-shaped value either: the fragment is dropped, a parameter whose name is a
credential has its value replaced, and a value shaped like a JWT is replaced whatever its
name - while the request itself goes out as it was found
(`test_a_secret_in_a_link_leaves_the_record_and_not_the_request`,
`test_a_value_shaped_like_a_jwt_is_redacted_whatever_its_name`,
`test_a_query_that_names_no_secret_is_kept_as_it_was`,
`test_a_form_action_carries_its_secret_out_of_the_record`).

The retention period is declared with every plan and every record: thirty days, carried as
`retention: {days: 30, declared_at, note}`. The declaration travels; the deletion belongs to
whoever holds the store, and the first wiring of a record to a store is forbidden until that
deletion is implemented and tested in the same slice that wires it.

## Bounds are stated, never defaulted

`max_requests` and `max_depth` are the caller's, or the plan is `bounds_not_stated`. There
is no default in the module, and `test_the_bounds_are_stated_by_the_caller_and_never_defaulted`
fails if a module-level name carrying `DEFAULT` appears. A bound over the ceiling is
refused (`bounds_over_ceiling`) rather than clamped, so a typed extra zero cannot become
thousands of requests under a program's name. The pace is `engine.estate.rate_for`, the one
number a run already uses, and a profile that states no rate is `rate_not_stated`.

A walk that was cut says so, and what it reached is not called coverage:
`coverage.frontier_exhausted` is true only when the frontier ran out with no stop and no cap,
and the same block carries a count of every status the walk met, the reason it stopped, and
which cap cut it, so a walk whose pages all answered 403 shows 403 rather than reading as
coverage (`test_a_crawl_cut_by_its_budget_says_so_and_never_reads_as_exhausted`,
`test_a_crawl_that_reached_the_end_of_the_frontier_is_exhausted`,
`test_a_walk_whose_pages_all_answered_403_says_so_in_its_statuses`).

## What this record does not claim

It does not claim a crawl reached any program: the proof is a local app on loopback, and
the five fixtures are a successful login, an expired session, an off-scope redirect, a rate
limit and a 403. It does not claim the walk is wired into the app, the run history, the
cadence or a schedule. It does not claim a page's meaning is read: a 200 whose body says the
session expired is a page. It does not claim a name in prose is redacted, a state-changing
path under a name not in the list is skipped, or that anything is deleted when the retention
period ends.
