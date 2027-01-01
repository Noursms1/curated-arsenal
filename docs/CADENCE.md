# The cadence: a schedule a program's policy allows, and the comparison it makes possible

A scheduled pass is a standing claim: this program may receive work every so often,
unattended, over the assets it lists. This document states what such a claim has to stand
on, what refuses it, and what two passes may say about each other. It is written as
obligations: each one names the code that enforces it and the refusal a reader can look
for.

**Scope.** `engine.cadence` derives a schedule from a policy read. It sends no request,
starts no process and fetches no policy: the caller hands in the `engine.policy_read`
read it already holds, so the cadence cannot cost a second read or disagree with the gate
that let a step through. `engine.history` keeps each pass as a run record; the identity a
comparison reads is derived from that record (`engine.history.identity_of`).

## 1. Three answers, kept apart

| state | what it claims | what it is not |
| --- | --- | --- |
| `refused` | the policy forbids what a pass is | a slow schedule |
| `unscheduled` | the policy, or the reading, does not carry a schedule | a refusal |
| `scheduled` | a pace, a scope and a tool set, each named | a promise the pass will run |

**C1.** A prohibition is refused by name, with the sentence that refuses it, and the
scheduling questions are not asked of it. A refused program does not also report that its
policy states no rate: a silence listed beside a prohibition reads like the reason, and
only one of the two is a thing to fix. *Enforced by* `engine.cadence.plan`; the silence
codes are only added when no refusal is present.

**C2.** `not_stated` is not a permission. A policy that was read and does not say whether
automated testing may run produces `automation_not_stated`; one whose snapshot neither
permits nor prohibits produces `automation_needs_decision`. Neither becomes a schedule on
this app's authority.

**C3.** A program nobody has profiled is not scheduled, however clear its keywords are. A
schedule outlives the request that made it, so it stands on a person's reading of the
policy (`config/program_profiles.json`) and not on a match against the text.
*Refused by* `no_profile`.

## 2. What the reading has to be

**C4.** No policy text is no answer: the plan is `unscheduled` with `policy_not_held`, and
it is never `scheduled` and never `refused`. *Refused by* `policy_not_held`.

**C5.** A schedule stops on the same freshness states a step stops on, and it stops
harder, because nobody is watching it fire: a profile whose quoted sentence is gone from
the policy this run read is `policy_changed`; one too old to stand on is `policy_stale`;
one that records no date and was not re-read is `policy_undated`. All three are refusals.
*Refused by* `engine.program_profiles.freshness`, read through
`PolicyRead.profile_freshness`.

**C6.** The age of a reading is a question about a profile. With no profile there is
nothing to age, and the plan says `no_profile` rather than `policy_undated`: the two have
different fixes.

## 3. The rate is read, never chosen

**C7.** The rate is read from the program's own policy text with the reader
`engine.estate` already paces a single run by, so one sentence cannot be read two ways in
two places. It is then checked against the card's own `request_rate` line, which is a
second parse of the same bytes. When one says a number and the other says the policy
states none, the plan carries `rate_disputed` and takes no pace from either: a
disagreement is a person's re-read.

**C8.** A policy that states no rate produces no schedule. There is no default interval in
the module, no global one, and no fallback: an interval this app picked would be this
app's pace sent under the program's name, which is the failure `engine.estate` already
refuses for a single run. *Refused by* `rate_not_stated`.

**C9.** The pace itself is `engine.estate`'s one number - the smaller of the policy's cap
and one new host every `ESTATE_MIN_SECONDS_PER_HOST` seconds - and the gap before the next
pass is the pass's own paced window at that number. Two passes therefore never overlap,
and the policy's rate is not exceeded across the boundary between them. *Enforced by*
`engine.cadence._pace`, which calls `engine.estate.rate_for`.

**C10.** The gap is a lower bound whenever the asset list carries a wildcard, because a
wildcard stands for hosts nobody has enumerated, and a count of asset rows is then a lower
bound on the requests a pass will send. A lower bound is not an interval: such a plan does
not fire. A caller that enumerated the hosts passes `planned_requests` and the bound is
replaced by a count. *Refused by* `interval_is_a_lower_bound`.

**C11.** A policy that states a testing window is not fired automatically. The window
travels with the plan as a quoted condition, and a person schedules inside it.
*Refused by* `testing_window_not_encoded`.

## 4. The assets a pass may touch

**C12.** Nothing outside the program's asset list is scanned, and an asset the program
lists as out of scope, as not eligible for a submission, or with no endpoint is excluded
and named with the reason. It is never silently dropped. *Enforced by*
`engine.cadence.scope_of`; the exclusion codes are `out_of_scope`,
`not_eligible_for_submission` and `no_endpoint`.

**C13.** No asset list is not an empty asset list. `assets_unknown` says no scope was read;
`no_assets` says the scope was read and nothing in it may be touched. Only the second is
evidence about the program.

**C14.** A tool with no version is a reason not to schedule, not a tool that runs anyway:
two runs of one tool at two versions are two measurements, and a run whose tool version
nobody recorded cannot be compared with anything. *Refused by* `tool_version_unknown`.

## 5. The run store, and the four things a comparison reads

**C15.** A kept run carries its program, its policy version, the scope it was authorised
against and the tools it ran. The identity is derived from the record
(`engine.history.identity_of`) and not stored beside it: a stored copy would be a second
answer that goes stale when one of those fields moves, and the history is capped in bytes.

**C16.** An empty scope has no hash. "This pass covered nothing" and "nobody recorded what
it covered" are different claims and one hash cannot stand for both. A tool with no
version makes the whole tool hash unknown rather than hashing the tools that do carry one.
A program's asset list can run to hundreds of rows and the history is capped in bytes, so
a run always keeps the hash of the whole list and keeps the list itself only when it is
short enough that reading it back is worth the bytes (`cadence.KEPT_ASSET_ROWS`).

**C17.** A plan's own id is a hash over the same four things, so a schedule that changes
any of them is a different plan and says so. *Enforced by* `engine.cadence.plan_id`.

## 6. What two passes may say about each other

**C18.** A comparison answers with `new`, `gone`, `unchanged` and `changed`. `changed` is a
finding that is in both passes and is not the same finding in both - its severity moved,
its evidence grew, its remediation was rewritten - and it carries both sides and the field
names. Folding it into `unchanged` would hide the one answer a reader acts on.

**C19.** Two passes are one measurement repeated only when the program, the policy version,
the scope and the tool versions are the same. A finding that appears because the program
widened its scope, or because a tool was upgraded, is not a finding the target gained.
*Refused by* `runs_not_comparable`, which names every field that differs and produces no
diff at all.

**C20.** A difference a person recorded, with a reason, is carried in the comparison
(`accepted`) and the diff is produced. The point is not to forbid the comparison, it is to
forbid an unexplained one. An acceptance with no reason accepts nothing, and an acceptance
for a difference that is not there is reported as unused rather than kept as cover.

**C21.** A component nobody recorded is neither a difference nor sameness. The diff is
produced, the comparison is marked `identity_unknown`, the fields are named, and a caveat
says the comparison is on findings only and does not claim the two were the same
measurement. A known difference outranks an unknown in the same comparison: the refusal
wins.

## 7. What this does not do

- It does not fire anything on a clock. `engine.cadence.due` answers whether a plan's next
  pass is due and why not; wiring that answer to a trigger - a Railway cron, a route, a
  worker - is a deployment change and is not in this slice.
- It does not choose tools for an asset type. The tools a pass runs are given to the plan,
  with their versions, by the caller that already selects them.
- It does not read a policy, fetch a scope or send a request.
- It does not accept an engagement file as a profile. A program read into
  `data/engagements/` is a person's reading of that program, but a schedule stands on a
  profile in `config/program_profiles.json`, and promoting one to the other is a decision
  somebody makes, not a fallback this module takes.
