---
name: cadence-what-a-schedule-may-decide
question: what may a scheduled pass do unattended, and what must it refuse when the policy or the scope cannot carry the schedule?
answered_by: engine
---

# What a scheduled pass may decide on its own

## The question

A schedule is a standing claim: this program may receive work every so often, with
nobody watching the moment it fires. The engine now derives one (`engine/cadence.py`) and
compares two passes (`engine/history.py`). The question this answers is what that
machinery decides by itself, and what it hands back to a person or refuses outright.

Everything below is read from the implementation at `7220cd0`. Each claim names the code
that enforces it and the test that breaks if the enforcement is removed.

## There is no default rate, anywhere

`engine.cadence.stated_rate` reads the rate from the policy text with
`engine.estate.RATE_RE`, and returns `stated: False` with reason `rate_not_stated` when
the text carries no number. `_pace` then returns `interval_seconds: None`, and `due`
answers `due: False` for any plan that is not `scheduled`. The module carries no interval
constant: `test_the_module_carries_no_default_rate_anywhere` fails if a module-level name
carrying `DEFAULT` appears, or if `engine.estate` grows a `DEFAULT_RATE`, and `_pace` has
no branch that invents a number - its only two exits are a pace computed by
`estate.rate_for` or `known: False`. Separately,
`test_a_policy_that_states_no_rate_is_not_scheduled_and_gets_no_default` fails if a plan
without a stated rate acquires a pace.

The pace itself is not invented either: `_pace` calls `engine.estate.rate_for`, the one
number a single run already paces itself by (the smaller of the policy's cap and one new
host every `ESTATE_MIN_SECONDS_PER_HOST` seconds), and the gap before the next pass is
that pass's own paced window. `test_the_interval_is_the_pass_own_window_at_the_rate_the_policy_states`
asserts the two numbers are the same computation, not two that agree today.

## No schedule on an unknown, stale or disputed policy

`engine.cadence.plan` refuses on the same freshness states a step stops on
(`engine.program_profiles.freshness`, read through `PolicyRead.profile_freshness`):
`policy_changed` and `policy_stale` and `policy_undated` are refusals, `policy_not_held`
is a silence, and `no_profile` is a silence — a standing decision stands on a person's
reading and not on a keyword match. Tests:
`test_a_policy_that_was_not_read_is_unknown_and_never_scheduled`,
`test_a_reading_whose_quoted_sentence_is_gone_refuses_the_schedule`,
`test_a_reading_with_no_date_cannot_carry_a_standing_decision`,
`test_a_schedule_stands_on_a_person_s_reading_and_not_on_a_keyword_match`.

A rate the text states and the card does not, or the other way round, is `rate_disputed`:
`stated_rate` returns no number and `_pace` carries no interval. The module does not
choose between two readings of the same bytes.

## No automation where the policy forbids it

`_automation` takes the gate's own verdict (`PolicyRead.verdict()`), and a `blocked`
status is a refusal, `automation_forbidden`, carrying the quote. Once any refusal is
present the scheduling questions are not asked at all, so a silence cannot be listed
beside a prohibition where a reader would take it for the reason.
`test_a_program_whose_policy_forbids_automation_is_refused_by_name` and
`test_a_refusal_is_not_answered_with_a_slower_schedule`.

## No unknown scope, and nothing outside the asset list

`scope_of` includes only rows the program lists as in scope and eligible for a
submission; every other row is excluded and named (`out_of_scope`,
`not_eligible_for_submission`, `no_endpoint`). No asset list is `assets_unknown`; a list
with nothing left in it is `no_assets`; the two are different claims.
`test_nothing_outside_the_asset_list_reaches_the_scope_hash` asserts the excluded rows
cannot move the hash two passes are compared on.

A wildcard asset makes the request count a lower bound, and a lower bound is not an
interval: `due` refuses `interval_is_a_lower_bound` rather than firing on a guess.
`test_a_wildcard_makes_the_window_a_lower_bound_and_nothing_fires`, and
`test_an_enumerated_request_count_replaces_the_lower_bound` for the caller that counted.

A policy that states a testing window is not encoded into an automatic fire:
`due` refuses `testing_window_not_encoded` and carries the quoted window with it
(`test_a_policy_that_states_a_testing_window_is_not_fired_automatically`).

A tool with no version is `tool_version_unknown` and the plan is not scheduled: two runs
of one tool at two versions are two measurements
(`test_a_tool_without_a_version_is_not_scheduled`).

## A refusal is not a run

`cadence.record` returns `None` unless the plan's state is `scheduled`, so a refused or
unscheduled program leaves no run record that a later comparison could read as a
measurement (`test_a_plan_that_is_not_scheduled_records_nothing`).

## No comparison between two different measurements

`engine.history.compare` derives each run's identity — program, policy version, scope,
tool versions (`identity_of`) — and answers `incomparable` with `diff: None` and
`runs_not_comparable` naming every field that differs, when the two runs were not made on
the same measurement. A difference a person recorded with a reason is carried as
`accepted`; an acceptance with no reason accepts nothing
(`test_a_changed_policy_version_refuses_the_comparison_and_names_it`,
`test_a_different_scope_refuses_the_comparison`,
`test_a_different_tool_version_refuses_the_comparison`,
`test_a_recorded_difference_is_carried_rather_than_hidden`,
`test_an_acceptance_with_no_reason_does_not_accept_anything`).

A component nobody recorded is neither a difference nor sameness: the comparison is
marked `identity_unknown`, the diff is produced, and a caveat says it is a comparison of
findings that does not claim one measurement
(`test_a_run_kept_before_identity_existed_is_compared_without_the_claim`). A known
difference outranks an unknown in the same comparison
(`test_a_difference_between_two_runs_beats_an_unknown_in_the_same_comparison`).

## What this record does not claim

It does not claim that anything fires on a clock: `due` answers whether a pass is due and
why not, and no trigger, route or worker calls it. It does not claim the app's existing
routes go through the cadence. It does not claim a tool is chosen for an asset type: the
tools and their versions are given to the plan by the caller. And it does not claim the
module scans anything: it sends no request at all, and the run record carries the asset
list a pass was authorised against so a later comparison can see the scope move.
