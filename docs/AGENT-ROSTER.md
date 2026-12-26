# The agent roster: ten roles, one gate, and what each may not do

The owner's rule for this page: an army without a roster is a number, and a
roster without a gate is names. So this is a contract first. It states what each
role owns, what it may not touch and what it emits; it states the one gate every
agent passes in both directions; and it names the tests that fail when the
contract is broken. The code is `engine/roster.py` and the guards are
`tests/test_roster.py`. The reference is the approved contract, and the test runs
against it: a test that passes a behaviour the contract forbids is the defect, and a
test that fails a behaviour the contract requires is the defect too. Changing the
contract is the owner's decision, not the test's.

## Where this sits

The framework these roles belong to sits **above the engine**, is **optional**,
is **off by default**, and is **outside the measurement path**. Its job is a
natural-language query over the evidence index and the narrative of a report; it
is never a source of truth. Nothing in this repository is wired to it, and
nothing here should be wired to it before the owner chooses a model provider:
that decision is his and is still open. For the isolated government build the
rule is a **local model or no model**, because a cloud provider breaks the
isolation however clean the framework is.

`engine/roster.py` therefore imports no agent framework, no telemetry path and no
network module, and opens no file. `test_the_roster_imports_no_agent_framework_and_no_telemetry`
holds that as a property of the source, because a document that says "do not
import the devtools package" is a note, not a guard, and a note is the trap
rather than the fix.

## The ten roles

| Role | يملك | ممنوع يلمس | مخرجه | ما يجعله فحصاً هنا |
| --- | --- | --- | --- | --- |
| Scope registrar (`scope_registrar`) — مسجل النطاق | the program file, the authorised handles and the policy sentence for each step | the user's account and session; widening the scope | a site scope with its hashes | `engine.scope` |
| Planner (`planner`) — المخطط | splitting the task into steps, each step with its policy sentence | any execution; any network connection | a numbered step plan | `engine.step_policy.step` |
| Executor (`executor`) — المنفذ | executing one approved step in an isolated environment | a step without a policy sentence; modifying code; leaving the scope | a trace and a result with an exit status | `engine.step_policy.may_run`, `engine.scope.matches` |
| Evidence collector (`evidence_collector`) — جامع الأدلة | hashes, times, captures, and binding each piece of evidence to its step | interpretation; judgement | an evidence pack with its identities | `engine.evidence_contract.validate` |
| Claim builder (`claim_builder`) — باني الادعاء | wording a claim and binding it to its evidence | a claim without evidence; turning UNKNOWN into a success | a claim with its three-state verdict | `engine.observation.claims` |
| Independent verifier (`independent_verifier`) — المتحقق المستقل | reproducing the claim or refusing it | modifying the claim so that it passes | an acceptance or a named refusal | `engine.observation.claims.verify` |
| Narrative writer (`narrative_writer`) — كاتب السرد | Arabic and English narrative from structured facts | a number of its own; a verdict of its own; secret bytes | text where every sentence is bound to evidence | `engine.redact`, `engine.hackerone_submit.report_text` |
| Remediation proposer (`remediation_proposer`) — مقترح الإصلاح | a remediation intent only | a literal replacement string; applying anything | a proposal with its identity | `engine.findings` |
| Applier (`applier`) — المطبق | applying a verified proposal inside the sandbox | applying without a verification bound to the identity | a result or a named refusal | **لا شيء في هذا المستودع** — see below |
| Incident recorder (`incident_recorder`) — مسجل الحوادث | failures, refusals and violations | hiding the record; rewriting the record | an append-only record | `engine.roster.verify_record`, `engine.refusal` |

Each row is a `Role` in `engine/roster.py` with the same three fields as the
table plus `enforced_by`, the symbols in *this* repository that make its "may
not" a check. `test_every_boundary_names_a_symbol_that_exists_and_is_callable`
imports every named symbol, so a boundary that names nothing fails the build
instead of reading as a promise.
`test_the_document_and_the_module_name_the_same_roles` fails when this page and
the module stop naming the same ten.

## The one role with no boundary here

**The applier has nothing to apply in this product.** Arsenal never modifies the
target and never modifies the user's code: a finding is text, a remediation is
advice, and the run ends at the report. So the applier is declared unbound -
`Role.bound` is false and `unbound_because` says why - and the gate refuses it by
name (`role_not_bound_in_this_product`) instead of borrowing a surface it does
not have. Its four shared refusals (`replacement_not_a_kind`,
`apply_without_bound_verification`, `proposer_is_the_applier`,
`proposer_not_recorded`) are therefore not raised here, and
`roster.NOT_RAISED_HERE` says so one code at a time. The same page records the
three names that wait for an agent inventory (`status_unknown`,
`agent_duplicate`, `stopped_agent_moved_silently`) and the one the policy reader
already refuses upstream (`policy_sentence_not_in_scope`).

That is the honest boundary of this roster today: nine roles with a checkable
boundary in this repository, one role refused by name because the product has no
place for it, and a test that fails if either number changes without the
document changing with it.

## The one gate, in both directions

### Entering

Four things are required before anything moves: **a grant, an authorization, a
policy sentence, and an input identity**. Missing any one is a named refusal,
raised before the step runs.

The grant is minted by the gate (`Gate.grant`) against a **session** the gate issued to
one agent, and it names the agent it is for. A `Permission` an agent builds itself is
refused as `permission_missing`; a grant whose minting party is a string rather than a
session is refused as `minting_identity_not_a_capability`; a grant whose minting
session belongs to the agent it is given to is refused as `self_granted_permission`,
compared on the **agent identity**, because the same agent can wear two roles and a
role comparison would miss exactly the case that matters; a grant for another role,
another agent, or another program and target is refused rather than stretched.

That check names a **declared** self-grant: the minting session says who minted, and
the grant says who it is for. It does not catch a grant carrying a disguised minting
identity - a session opened for another agent, or a capability obtained from one - and
it does not establish the absence of a self-grant. It establishes that this one was
declared, and the section below says what is still open.

The authorization is the product's own `engine.scope.Authorization`: it must say
how the target was checked (`verified` or `attested`) and the step's target must
match the authorised entry through `engine.scope.matches`. A wildcard does not
authorise its apex, and an out-of-scope entry still wins - the roster calls the
matcher rather than re-implementing it.

The policy sentence is the product's own reading: `engine.policy_read` over the
saved policy, cited per step by `engine.step_policy`. A reading taken for another
step is refused (`policy_sentence_for_another_step`) because a verdict is never
inherited, a forbidden step is refused with the program's own sentence quoted
back, and a `not_stated` policy is not a permission: the step needs the user's
own approval, recorded on the reading, or it does not move.

On success the gate mints a **stamp** carrying the role, the agent, the step, the
program and target, the scope digest, the policy hash and quote, the input hash
and the time. A stamp built by hand has the right fields and is still refused,
because the gate accepts only the stamps it minted.

### Leaving

Every exit condition is a check, and every check has a name:

| Check | Refusal |
| --- | --- |
| the output is the role's own kind | `output_not_this_roles` |
| no secret bytes appear in any output | `secret_in_output` |
| model prose is never evidence | `model_prose_is_not_evidence` |
| every narrative sentence cites evidence | `sentence_without_evidence` |
| every citation is an item in the pack | `evidence_not_in_pack` |
| every number a reader sees came from the engine before the model saw it | `number_not_from_the_engine` |
| a claim carries one of the three states | `verdict_unknown_state` |
| a claim that says supported or unsupported cites evidence | `claim_without_evidence` |
| cannot_determine is never counted as a success | `unknown_turned_into_success` |
| cannot_determine stays visible in the output | `unknown_hidden` |
| a finding carries all seven parts of the evidence contract | `finding_contract_incomplete` |
| a judged claim carries a verification by another agent | `claim_without_independent_verification` |
| a cannot_determine claim names no gap | `unknown_without_a_named_gap` |
| the permission names another agent | `permission_not_for_this_agent` |
| a grant's minting party is a string, not a session | `minting_identity_not_a_capability` |
| a step entered before any plan was sealed | `plan_not_sealed` |
| a step entered that the sealed plan does not contain | `step_not_in_the_sealed_plan` |
| an external output carries the gate's stamp | `external_output_without_stamp` |
| the stamp covers the bytes actually published | `stamp_does_not_match_output` |
| what leaves is a report or a finding, not the working | `internal_output_published` |
| the record is appended, never edited | `record_is_append_only` |

The three states are the product's own (`engine.observation.claims`):
`cannot_determine`, `supported`, `unsupported`. The finding check is the
product's own too: `engine.evidence_contract.validate` with its seven parts, and
the refusal names the parts that were missing rather than saying "invalid".

The secret check is **patterns, not known values**: `engine.redact`'s document rules
for an assigned secret and a bearer value, plus its key-prefix pattern for a bare token
in prose. Its false negative is a secret that matches no pattern, which passes. Its
false positive is a pattern hit that is not a secret, which is refused rather than
redacted: the roster will not publish it and will not quietly rewrite it either. A
gate built on known values has the opposite shape - a secret the gate was never given
passes, and a registered value that occurs innocently is refused - and neither shape
detects a secret nobody has seen before.

The refusal set is closed. `roster.REFUSALS` is a `frozenset`,
`test_every_refusal_in_the_closed_set_is_raised_by_a_fixture` fails when a code
has no fixture that raises it or a fixture raises a different code, and
`test_a_refusal_name_this_repository_did_not_invent` fails when a name appears
that is in neither the shared vocabulary nor the seven names this product adds.

### Out

An external output leaves through `Gate.publish` and nowhere else. An `Agent`
class with a `publish`, a `send` or a `write` does not exist in this module:
there is one road, and it takes a `Stamped` whose hash still matches. What may
leave is a narrative or a claim; a plan, a trace, an evidence pack, a
verification, a proposal and the record are the working and are refused as
`internal_output_published`.

A **judged** claim needs a verification by another agent before it leaves, and judged
means both directions: a wrong claim can be a false negative as much as a false
positive, so `unsupported` is verified like `supported`. The `Verification` binds the
claim's identity, the state it reached and the evidence pack's hash, and its
`verifier` is an agent identity rather than a role, because the same agent may wear two
roles and a verifier that is the builder under another role has verified nothing.
Anything else is `claim_without_independent_verification`. A `cannot_determine` claim
is not a judgement: it leaves without a verification and with its gap named
(`unknown_without_a_named_gap` when it names none), because what could not be
determined is part of the record.
`test_a_judged_claim_needs_a_verification_by_another_agent` holds both states, the same
agent under another role, a state that disagrees and a pack that does not match, and
`test_a_cannot_determine_claim_publishes_with_its_gap_named` holds the other side.

### The record

Every entrance, stamp, publication, assignment and refusal is recorded with the
role, the agent, the step, the input hash, the output hash and the time; a
refusal is recorded with its code and the party that refused. There is no
`rewrite` and no `delete`: `Gate.rewrite` exists only to raise
`record_is_append_only`.

The record is also a **hash chain**: each entry carries the digest of the entry
before it, and `verify_record()` walks the chain and names the entry that does not
link. What the chain proves is that no entry was **edited**. What it does not prove
is that no entry was **left out**: an agent that bypasses the gate leaves absence, not
a line saying it bypassed, and a record that is internally consistent can be missing
the entrance that matters. `test_the_record_is_a_hash_chain_and_an_edit_breaks_it`
edits an entry in place and proves the chain breaks at entry 2.

Two things close the absence, and both need something from outside the record:

- **a plan sealed before the first step.** `Gate.seal_plan(steps)` seals the plan and
  its hash before anything runs, and `Gate.enter` refuses a step that is not in it
  (`step_not_in_the_sealed_plan`) or any step before a plan exists (`plan_not_sealed`).
  `verify_record` then compares the entrances against the sealed plan in both
  directions: a plan step with no entrance is `step_without_entrance`, and an entrance
  the plan does not contain is `step_not_in_the_sealed_plan`.
  `test_a_step_with_no_entrance_is_named_against_the_sealed_plan` seals a two-step plan,
  enters one step and proves the other is named.
- **an external anchor taken on the plan and on the head.** `Gate.anchor()` returns the
  sealed plan's hash, the entry count and the record head to publish outside the
  process, into the run record. Taken on both, because a head written at the end by the
  same process proves the final chain and reveals nothing that was deleted before it was
  written; the plan was sealed first, so a deleted step is still named by it. A record
  truncated at the tail still verifies on its own; against the anchor it fails as
  `record_anchor_mismatch`.
  `test_the_anchor_is_taken_on_the_sealed_plan_and_the_record_head` removes the tail and
  proves the chain still verifies and the anchor does not, and that an anchor from
  another plan is refused too.

## Refusal denominators

One table, one partition: the shared vocabulary of 41 names plus the 7 names this
product adds, 48 in all. Every code sits in exactly one group, the four groups cover the
48, and the total is their sum. `test_the_refusal_table_is_a_partition` fails when this
page and the sets disagree, when a code sits in two groups, or when the total stops
being the sum of the groups.

- total: 48
- raised and fixtured here: 40
- shared applier codes not raised here: 4
- waiting on an agent inventory: 3
- refused upstream by the policy reader: 1

| group | codes | count | of the total |
| --- | --- | --- | --- |
| raised and fixtured in this repository | `roster.REFUSALS` | 40 | 48 |
| the applier's four, not raised here | `replacement_not_a_kind`, `apply_without_bound_verification`, `proposer_is_the_applier`, `proposer_not_recorded` | 4 | 48 |
| waiting on an agent inventory | `status_unknown`, `agent_duplicate`, `stopped_agent_moved_silently` | 3 | 48 |
| refused upstream by the policy reader | `policy_sentence_not_in_scope` | 1 | 48 |

## The acceptance tests

| The owner's condition | The test |
| --- | --- |
| an executor moved without a policy sentence | `test_a_step_without_a_policy_sentence_never_enters` |
| a forbidden program was scanned anyway | `test_a_forbidden_program_refuses_the_step_with_its_own_sentence` |
| silence was read as permission | `test_silence_is_not_permission` |
| a narrative writer emitted a number that was not in its input | `test_a_narrative_writer_emits_a_number_that_was_not_in_its_input` |
| a claim was published without evidence | `test_a_claim_published_without_evidence_is_refused` |
| a secret appeared in any output | `test_a_secret_in_any_output_is_refused_without_repeating_it` |
| the devtools package was imported | `test_the_roster_imports_no_agent_framework_and_no_telemetry` |
| an external output left without the gate's stamp | `test_an_external_output_without_a_stamp_is_refused` |
| a hand-made stamp was accepted | `test_a_hand_made_stamp_is_refused` |
| an entry was rewritten after it was recorded | `test_the_record_is_a_hash_chain_and_an_edit_breaks_it` |
| the recorder was also the executor | `test_the_recorder_cannot_be_the_executor` |
| a role had a boundary that named nothing | `test_every_boundary_names_a_symbol_that_exists_and_is_callable` |
| the two repositories drifted into two contracts | `test_the_role_table_is_the_one_the_other_repository_pins` |
| a role granted itself the permission it acts on | `test_a_grant_minted_by_the_role_it_grants_is_refused` |
| a step in the sealed plan never passed the gate | `test_a_step_with_no_entrance_is_named_against_the_sealed_plan` |
| the tail of the record was removed | `test_the_anchor_is_taken_on_the_sealed_plan_and_the_record_head` |
| a judged claim left without a verification by another agent | `test_a_judged_claim_needs_a_verification_by_another_agent` |
| a cannot_determine claim left without its gap named | `test_a_cannot_determine_claim_publishes_with_its_gap_named` |
| a grant compared roles instead of identities | `test_a_grant_minted_by_the_agent_it_grants_is_refused` |
| a grant's minting party was a string | `test_a_grant_that_is_not_minted_by_a_session_is_refused` |
| a permission for one agent was used by another | `test_a_permission_for_another_agent_is_refused` |
| a step entered before the plan was sealed | `test_a_step_entered_before_the_plan_is_sealed_is_refused` |
| a step entered outside the sealed plan | `test_a_step_outside_the_sealed_plan_is_refused` |
| this page's refusal groups stopped partitioning the set | `test_the_refusal_table_is_a_partition` |

## What this gate is, and what it is not

Said plainly, because a page that implies a sandbox is worse than no page:

**This is mechanics inside a Python process.** An agent that can write code can
go around every check here - it can import the module and not call it, build its
own stamp-shaped object, write its own record, or open a socket in one line.

**The grant is minted by a callable in this process.** `Gate.grant` is a function that
an agent able to import this module can call, and the session it requires is issued by
`Gate.open_session` in the same process. So the check cannot stop a role from minting
its own permission; what it stops is the forgotten grant, the borrowed one, the grant
that names a string instead of a session, and the grant whose minting session belongs to
the agent it is given to. That last one is a **declared** self-grant: a session opened
for another agent, or a capability obtained from one, is a disguised minting identity
and this check does not catch it, and no run of it establishes the absence of a
self-grant. Until the mint lives in a coordinator process outside the agent's process, a
grant is a record of who stood behind it, not a boundary. That coordinator is the named
requirement for wiring the framework to a provider, and `ready_for_live()` reports
`grant_mint_outside_the_agent_process` until it exists.

What the roster prevents is **accidental transgression**: the step that forgot its
policy sentence, the narrative that invented a number, the claim with no evidence, the
secret pasted into an output. What it does is **name the transgression that passes
through it**: an action that reaches the gate and breaks a rule is refused by name and
recorded, and the chain makes an edited entry visible in the data. A bypass that never
calls the gate leaves no line at all - absence, not a confession - and that is what the
sealed plan and the anchor exist to reveal. It does not stop the agent.

**Real isolation comes from process boundaries and permissions**: separate
processes, separate filesystems, a container, an operating system user with no
rights beyond its job, and credentials that carry only what the task needs.

## What this does not do

- It does not call a model, choose a provider, or deploy an agent. The provider
  is the owner's decision and the roster is written so that decision does not
  block it.
- It does not hold an agent inventory. There are no eighteen names here, because
  a list typed from memory would be a claim with no evidence behind it - the
  thing this roster exists to refuse. `ready_for_live()` reports what is
  unowned, and the distribution checks arrive with the inventory.
- It does not bind the applier, because this product has nothing to apply. That
  is one refused role, not a hidden one.
- It does not mint a grant outside the agent's process, so it does not stop a role
  that imports the module from granting itself. The coordinator that would is named in
  `ready_for_live()` and in the section above, not assumed.
