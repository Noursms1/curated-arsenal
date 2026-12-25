# Run plan: the contract

This document states what a run that publishes a number must satisfy, and what refuses it
when it does not. It is written as obligations, not as an explanation: each one is
numbered, each names the code that enforces it, and each names the refusal a reader can
look for.

**Scope.** One kind of run today: the benchmark re-measurement (`kind: benchmark`) driven
by `scripts/benchmark.py`. Proof runs and hunt waves are not governed by this contract yet,
and §9 says so rather than implying otherwise.

**What this is and is not.** The approval is an attestation by a trusted local operator
against accidental drift. It records who approved, when, and in what words. It is not
identity proof: anyone with a shell on the machine can run `approve --by "anyone"`, and
nothing here prevents that. What it does prove is narrower and still worth having: the
plan that ran is byte for byte the plan that was approved, and every departure from it is
named. Where the record claims more than that, the claim is a defect in this document.

## 1. The records

| id | record | written | may it change |
| --- | --- | --- | --- |
| R1 | the plan | once, before it is approved | no |
| R2 | the approval | once, after a person approved | no |
| R3 | the execution record | once, after the work and before the publication | no |
| R4 | the decision | once, when a paused run is decided | no |
| R5 | the publication receipt | once, after the report is moved into place | no |

**R1.** A plan is written once and never replaced. `save()` refuses a second document with
a different hash at the same path. *Refused by* `plan_not_immutable`.

**R2.** A plan read from disk is the plan that was hashed. `load()` recomputes the hash and
refuses a document edited after it was written. *Refused by* `plan_hash_stale`.

**R3.** The approval is a separate record. It carries `plan_sha256`, `approved_by`,
`approved_at`, `words`, `scope` and, for a template, `expires_at`. It never enters the
plan's hash, so approving cannot change what was approved. A second approval for one plan
is refused: a new decision needs its own plan. *Refused by* `approval_not_immutable`.

**R4.** The execution record carries what ran, what stopped, the states of the samples, the
request count, the network attempts, the tree snapshot, the declared writes, the hashes of
the code and the fixtures, the environment, and every deviation. It is written once.
*Refused by* `actual_not_immutable`.

**R5.** A decision about a paused run is its own record, because R2 and R4 are each written
once and neither can be edited to hold it. It names the run it was taken on and the plan it
was taken under. *Refused by* `not_paused`, `decision_not_bound`, `decision_edited`.

**R6.** The publication receipt is written after the report is moved into place, and carries
the hash of the published file and the hash of the record that describes it. *Refused by*
`not_published` (a run that did not end `completed` never reaches the move).

## 2. The canonical form

**H1.** The hash is `sha256` over the canonical JSON of the plan with `plan_sha256`
removed.

**H2.** Canonical JSON is fixed: keys sorted by Unicode code point at every depth, no
whitespace between tokens, strings written as UTF-8 characters rather than escapes,
`true`/`false`/`null` as the only literals.

**H3.** Numbers are integers. A float has two spellings of one value and a hash cannot
survive two spellings. *Refused by* `canonical_number`.

**H4.** A document that carries one key twice is refused when it is read, because it has
two answers for one key and no canonical form at all. *Refused by* `duplicate_key`.

**H5.** The rules above are part of the schema, and the schema is named in the document
(`run-plan/2`). A plan written against another schema is refused rather than re-hashed.
*Refused by* `schema`.

**H6.** The approval's own hash and the decision's own hash are computed the same way, each
over its record with its own hash field removed.

## 3. What the plan names

| field | obligation |
| --- | --- |
| `code_commit` | the commit the code came from, which need not be HEAD |
| `code` | a sha256 per code path the run executes, including the matrix that decides which samples run |
| `instrument_sha256` | one hash over the manifest of the measured subject: every tool script, the registry, and the local modules and data files those scripts reach |
| `fixture_set_hash` | one hash over every fixture, in step order |
| `steps` | the samples, typed |
| `denominators` | positives, negatives and samples, counted from the steps |
| `environment` | interpreter, implementation, platform, and the versions of the packages that can move a measurement |
| `network` | mode (`disabled`, `local_only`, `scoped`), the scope, the expected number of requests and the unit they are counted in |
| `writes` | every path the run may write, with `<plan>` and `<run>` standing for the plan's own hash and the run's id |
| `secrets` | the names of the secrets the run needs, and never their values |
| `stop_conditions` | what stops the run, and whether it refuses the write or the run |

**P1.** A step is one of `STEP_FIELDS` with the fields that kind takes and no others.
There is no step whose payload is a free command. *Refused by* `unknown_step_kind`,
`unknown_field`, `missing_field`.

**P2.** A positive step expects a finding and a negative step expects silence. A step that
says otherwise is two contradictory claims. *Refused by* `expect`.

**P3.** The denominators are the counts of the plan's own steps. A plan whose stated
denominators disagree with its steps is refused before it can be approved. *Refused by*
`denominator`.

**P4.** Every control with a fixture is scheduled. A fixture that no matrix row schedules
cannot reach a plan, so it cannot be counted in a dataset it never ran in. *Refused by*
`fixture_unscheduled`.

**P5.** A secret is a name that matches an environment variable name. A value in any field
of the plan is refused, and nothing is redacted. *Refused by* `secret_name`,
`secret_value_found`.

**P6.** A write path is inside the repository and carries no `..`. The placeholder `<plan>`
is the one substitution, resolved from the plan's own hash, so a plan can permit the
directory named after it without the name changing the hash that names it. *Refused by*
`write_path`.

**P7.** The plan names the environment it measures in. An interpreter, a platform or a
library build that differs from the approved one is a different measurement. *Refused by*
`environment`.

**P8.** The plan is built from the repository, never typed: steps from
`engine/controls.py`, schedule from `docs/TOOL-MATRIX.md`, hashes from the files,
denominators from the steps. A tree with uncommitted changes cannot be planned, because no
commit describes the code that would run. *Refused by* `tree_dirty`.

**P9.** Two lists, two meanings, and the approval binds both. `CODE_PATHS` is the
**measuring instrument**: the planner, the guard, the runner, the controls, the matrix and
the document that schedules them - a fixed set, because a plan that could name another file
could widen the thing that governs it. `instrument_sha256` is the **measured subject**:
every tool script the registry lists, the registry's own bytes, and the local modules and
data files those scripts reach, hashed from their bytes and stored as a manifest beside the
plan. A plan that carried one and not the other would bind the instrument and leave the
subject free to change, which is what this row used to say. *Refused by* `code_path`,
`instrument_missing`, `instrument_write`.

## 4. The guard before the work

**G1.** `authorise()` runs before any request and before any write, and it checks the plan
against the tree as it is now: the code hashes, the fixtures, `code_commit` as an ancestor
of HEAD, the environment, the network mode and scope, the write paths, the presence of
every secret the plan names as required, and the instrument manifest - the manifest is
beside the plan, it hashes to `instrument_sha256`, every file it names still hashes to what
it says, and every tool the plan measures with is in it. *Refused by* `code_changed`,
`fixture_changed`, `input_missing`, `code_commit_not_in_history`, `environment_changed`,
`network_mode`, `scope`, `write_path`, `secret_missing`, `instrument_changed`.

**G2.** A commit that carries the plan is newer than the commit the plan names, and that is
normal. The guard compares the code paths and the fixtures, asks git only whether
`code_commit` is in this history, and checks the instrument manifest, which is what makes a
newer commit that changes a tool a different run. Without the manifest this row would be
false: the eight code paths do not include a single tool, so a commit that edited one and
re-sealed the registry would have passed.

**G3.** The approval must name this plan's hash. Any change to the plan, one denominator
included, changes its hash, and the old approval does not cover the new plan. *Refused by*
`approval_missing`, `approval_not_bound`, `plan_hash_stale`, `approval_edited`.

**G4.** `scope: one_run` is good for one run. `scope: template` is good until
`expires_at`, which is required: a template with no expiry is a standing permission.
*Refused by* `approval_used`, `template_expiry`, `approval_expired`.

**G5.** A one-run approval is claimed atomically before the run, by creating a claim file
with `O_EXCL`. Two runs that both read "no record yet" cannot both pass; the second is
refused. The claim is removed when the execution record is written. A process that dies
between the two leaves the claim, and the next attempt says so instead of reusing the
approval. *Refused by* `approval_in_use`.

**G6.** An approval is spent when a measurement **starts**, not when one publishes. The
moment `authorise()` succeeds, the attempt is recorded in the plan's ledger
(`attempts/attempt-<id>.json`) with its start, its pid and the approval it spends. Every
attempt ends with a state and a reason: `published`, `refused` (with the code that refused
it), `blocked` (an input that had not arrived) or `cancelled`. A second measurement against
a spent approval is refused as `approval_used`, and the refusal names the attempt that spent
it. An attempt that is still open has measured and not yet published, and reads as one of
two different things: it is **waiting** when the run is blocked on an input that can still
arrive or paused on a decision, so the same attempt resumes, and its publication was refused
only because there was nothing to publish yet; it is **failed** when the run ended on a guard,
and then the attempt is closed with the stop condition rather than left open. Every
publication failure carries the state of the run that could not publish (`run_state`), so a
reader sees which of the two an open attempt is without consulting the list of codes. The reason is the owner's: if a claim could be handed back and the approval used again,
a measurement could be repeated until a result looked good and only the last one published.

**G6a.** Giving a claim back is an audited act, not a refund, and its condition is not a stop
condition: nothing is running when it is evaluated, so it is listed separately in the plan's
`release_conditions` as `release_without_actor_or_reason`. The actor is the operator identity
the run is under (`ARSENAL_OPERATOR`), never an argument someone can type, and the reason is
the argument. A refused release leaves the claim, the lock and the attempt exactly as they
were. `scripts/run_plan.py release
<plan> --by <who> --reason <why>` removes the claim so the directory is usable again and
records who released it, when and why in the attempt. The approval stays spent.

**G6b.** A template is never claimed and is not spent by an attempt. A template approval is
good for repeated runs until it expires, so `one_run` is the only scope with a claim, a
ledger entry that spends it, and the refusals above.

**G6c.** One measurement at a time in a plan directory. `acquire_run_lock()` takes a lock
file beside the plans, before `authorise()`, so a run that is locked out consumes no
approval. A second measurement while one is live is refused as `run_in_progress` and the
refusal names the holder's pid, its attempt and its start. Two measurements against one
fixture server, one temp directory and one machine produce failures that belong to neither,
so while interference is possible no failure is interpretable and no number is publishable.
A lock whose process is gone is still a person's decision: the refusal says so and names the
command that releases it.

**G5a.** The hash covers the plan's content and nothing else. `created_at` is not a plan field:
a timestamp inside the document made the hash change when nothing else had, so two generations
of the same tree produced two numbers and a person was asked to approve a moment rather than a
plan. The generation time is recorded beside the plan in `generated.json`, written once, and
**the hash does not cover it**: a change to the time is not detectable by the hash. That is the
one fact the hash no longer speaks for, and it is the whole of what it no longer speaks for -
the rows, the declarations, the steps, the code hashes, the fixtures and the writes are all
inside it. A plan that carries `created_at` is refused rather than hashed with a field a reader
could edit without the number moving.

**G6d.** The mandate is not an object two functions pass to each other. It is the approval
hash, the plan hash, the claim path and the attempt id, hashed together
(`mandate_sha256`). Publication checks that hash and the attempt behind it, and refuses
`mandate_edited`, `approval_scope`, `approval_expired`, `approval_released`,
`attempt_unrecorded` or `approval_used` - so a mandate that was edited, taken for another
plan, expired, given back, never recorded, or already spent does not publish.

**G7.** The network mode is a limit, not a label. `disabled` is an empty scope, which
refuses every connection; `scoped` requires a scope.

**G8.** The request count is a budget. The executor counts invocations and stops before the
one that would exceed the plan's `expected_requests`, because a request that was not
authorised cannot be undone by a decision afterwards. *Refused by* `scope_exceeded`.

## 5. The guard after the work

**A1.** `compare()` repeats every check in G1, because a code path or a fixture that moved
during the run is a fact the pre-work check could not have seen.

**A2.** Every sample the plan names ran, and no sample ran that it does not name. A missing
sample is not a zero. *Refused by* `sample_missing`.

**A3.** Every sample ended in a named state. A sample with no state has vanished from the
accounting. *Refused by* `sample_unstated`.

**A4.** Every write is inside the permitted paths. The executor snapshots the tracked tree
before the run and after it, and any file that changed outside the permitted paths fails
the guard. A declared write list alone cannot catch a write nobody declared; the snapshot
can. *Refused by* `write_outside_permitted`.

**A5.** A refusal is read from the scope guard's own log, per attempt: the verdict, the cause
and the words are the guard's record, written by the process that made the decision. A
sample's reason, or a flag a writer sets, is a claim and never an exemption. The guard names
two causes, and they are two different facts:

  * *the plan contradicts itself.* The host the plan declares for its own fixture is not in
the scope the same plan declares. Nothing left the scope, no connection was made, and a
person says which side to correct. This pauses. *Refused by* `scope_drift`.
  * *an attempt outside the approved scope.* Something tried to reach a host the plan never
named, and the guard blocked it. The attempt happened, and no decision taken afterwards
makes it authorised. This stops, in `disabled` mode and in a scoped mode alike. *Refused by*
`network_attempted`.

A sample carrying either refusal is not asked for a connection until that is settled: its
cause is already named, and asking twice reports one fact as two.

**A5a.** A sample that crashed, timed out or produced no report is incomplete, not a
negative. It measured nothing: it is not a miss and not a confirmed zero, so publication
stops even when its connection check passed. The stop names the sample. *Refused by*
`sample_incomplete`. A plan may declare `expects_incomplete` on a step it knows will not
produce a result; that declaration is made before the run, not after seeing the failure.

**A5b.** Three causes, three codes, and none inferred from another: no connection, an
attempt outside the scope, and an incomplete sample. A sample with a refusal is judged by
its refusal; a sample with no refusal that produced nothing is incomplete; a sample that ran
and judged no connection is asked about its connection.

**A6.** A value shaped like a credential in the plan or in the rendered output refuses the
run, and nothing is redacted. A redaction that runs after publication is the same secret
with a cleaner log. *Refused by* `secret_value_found`.

**A7.** The request count the run made is the count the plan expected. A deviation pauses
for a decision. *Refused by* `request_count_drift`.

**A8.** The environment is re-read and compared with the plan's. *Refused by*
`environment_changed`.

## 6. Publication

**U1.** The execution record is written first, with `publication: {status: pending}`.
Before the move, what was written is not yet a fact.

**U2.** The report is rendered into the run's own directory, not into the repository, and
scanned for credential-shaped values before anything is moved.

**U3.** The plan, the approval, the execution record and the receipt are written beside the
report, under `docs/runs/<plan hash>/`, and committed with it. A reader in a month has the
plan and the record in the same commit as the number, not a hash pointing at a laptop. The
approval is published with them: it carries the plan's hash and the approver's name, and an
approval kept outside the tree is an approval nobody can check.

**U3a.** The approval file exists only when a person approved that exact hash. A plan
nobody approved has no approval file and no record: the run stops at `approval_missing`
before it measures, so there is nothing to publish and nothing that could read as a
decision. Absence is the state, and it is stated rather than left to a gap in a directory.

**U4.** The report is moved into place with `os.replace`, and only then is the receipt
written, carrying the published file's hash and the record's hash.

**U5.** The report carries `plan`, the execution record's id and hash, `code_commit` and
`fixture_set_hash` in its own text, so the chain from the number to the records is readable
without the run directory.

**U6.** A run in any state but `completed` publishes nothing, and `docs/BENCHMARK.md` keeps
its bytes. *Refused by* `not_published`.

**U7.** A published report has a receipt that matches it, and the check is a command, not an
assumption: `scripts/run_plan.py check <plan>` reports `publication_unreceipted` for a record
that ended `completed` with no receipt (the process died between the move and the receipt),
`published_changed` for a report whose hash is not the one the receipt names, and
`receipt_edited` for a receipt edited after it was written. Whoever promotes a number runs
it; it is the only thing that notices a report published without its record.

**U8.** `publication_unreceipted`: the report is treated as **unpublished** from the moment
the finding is recorded, even though the file exists, because the record cannot show that a
move happened. The person promoting the number does one of two things and records which: a
new run of the same plan, which writes a new record and a receipt (the plan is unchanged, so
a new approval is what a new run needs), or removing the published file and publishing
nothing. No receipt is written after the fact from the report itself: that would assert a
move the record cannot show. Until one of those happens the record stays `pending` and the
finding stands.

**U9.** `published_changed`: the report is not evidence of its run until it is republished.
The receipt still names the hash of what was published, so the file's current bytes are an
unattributed edit, and nothing in this contract attributes them to the run. The repair is a
new run that republishes and writes a new record and receipt; the finding is cleared by that
publication, never by editing the file back, and the old receipt stays as the record of what
was published before.

**U10.** `receipt_edited`: the receipt is worth nothing, because an edited receipt cannot be
told from one that never described the file. The publication it covers is treated as
`publication_unreceipted` and U8 applies.

**U11.** There is no automatic repair for any of the three. A person decides, and the record
of the decision is the new execution record or the removal, not an edit of a record that was
written once. That is stated as the obligation rather than left for a reader to invent: the
check names the state, and the repair is a run.

## 7. States and transitions

**S1.** A run that has not published is in exactly one of `blocked_missing_input`,
`paused_needs_decision` or `failed_guard`, and each carries a reason code and a resume step.

**S2.** `blocked_missing_input` means an input the plan names is absent. If the input is
absent when the plan is built, the plan cannot be built at all: its expected hash came from
the file, so there is nothing to approve. If it is absent after the plan was built, the run
is blocked and resumes when the input arrives.

**S3.** `blocked_missing_input` resumes only when the input arrives with the hash the plan
names. An input that arrives with another hash is a new plan and a new approval. *Refused
by* `cannot_resume`.

**S4.** `paused_needs_decision` resumes on a decision record that names that run. Without
one it does not resume, and the decision never becomes approval of a different plan.
*Refused by* `decision_required`.

**S5.** `failed_guard` is terminal for that run. The fix is a new run with a new plan, never
a resume that erases the failure. *Refused by* `cannot_resume`.

**S6.** A resume writes a second execution record that names the one it continues. The
record it continues is not edited.

## 8. The environment and the secrets

**E1.** The plan binds the interpreter, the implementation, the platform and the versions of
the packages that can move a measurement. A measurement is only comparable with one taken
in the environment the plan names.

**E2.** The plan names the secrets the run needs. It does not claim the environment holds
no others, and the executor does not clear them: it checks that the named ones are present
and passes nothing else.

## 9. What this contract does not cover

**L1.** It is attestation, not identity proof. See the preamble.

**L2.** It governs one kind of run. Proof runs and hunt waves are ungated, and nothing here
should be read as covering them.

**L3.** It does not decide whether a run is a good idea. It records what was decided, by
whom, and whether the run was the one decided on.

**L4.** It does not replace `scripts/preflight.py`, which checks facts about the push.

**L5.** It does not make the required jobs of a CI run, or the deploy, part of this
contract. That is `docs/CI-EVIDENCE.md`.

**L6.** The snapshot covers the tracked tree, because that is what a commit is. It does not
cover ignored files: a run that writes into `.audit/` or another ignored path leaves no
trace in the snapshot. A write that is reverted before the comparison is invisible for the
same reason, and a concurrent change that is not the run's is indistinguishable from one
that is, so it fails the guard. The first two are limits of this mechanism; the third is
the mechanism being conservative, which is the direction a guard should err in.

## 10. The commands

```
python3 scripts/run_plan.py plan benchmark --out /tmp/plan.json
python3 scripts/run_plan.py show /tmp/plan.json
python3 scripts/run_plan.py approve /tmp/plan.json --by "Nour" --words "ok, run it"
python3 scripts/run_plan.py verify /tmp/plan.json
python3 scripts/benchmark.py --write --plan /tmp/plan.json
python3 scripts/benchmark.py --write --plan /tmp/plan.json --resume <run id> \
    --decision "<what was decided>" --decision-by "Nour"
python3 scripts/run_plan.py actuals /tmp/plan.json
python3 scripts/run_plan.py check /tmp/plan.json
python3 scripts/run_plan.py release /tmp/plan.json
```

`--write` without `--plan` is refused, and the refusal prints the first three commands.
