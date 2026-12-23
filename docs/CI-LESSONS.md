# CI lessons: six failures, five the suite could not see, and the checks that now precede them

> A check that has never been seen to fire is not a check.

Every entry here is a failure that happened outside the repository's own tests: in a
workflow input, in a concurrency group, in a token's permissions, in a package's ABIs,
in two sources of one identity. None of them could fail a pytest run, because none of
them is a fact about this tree - they are facts about the push, the runner, the token
and the device, and each was discovered after work had already been written. The sixth
is the exception and the reason it is here: the suite saw it at the first push, because
the local green before that push covered the files the change touched and not the tree.

The code half is `engine/preflight.py` and the command is `scripts/preflight.py`.
`scripts/presubmit.py` runs the suite; `scripts/preflight.py` runs the checks the
suite cannot see, and its exit codes keep the third answer honest: `0` every check
said ok, `1` something refused, `2` nothing refused but something could not be
established here. An `unknown` is never a pass.

The status column says what stops the failure, in one of five ways. `enforced in CI` is
a test that fails on the input, so a regression cannot reach `main`. `a preflight a
person runs` is a check nothing runs for you: no job inside a run can refuse the push
that cancels that run, so the refusal has to happen before the push, in the shell.
`reported in the emulator job` is a verdict printed beside the job's own observation,
which does not fail the job because the job is asking a different question. `enforced in
the request path` is a refusal where the request is made, so nothing reaches the wire.
`a rule` is a row with a command and no gate: running it is the only thing that
refuses, and the row says so rather than borrowing the word enforced. No row says `a
rule` today; lesson 6 was the last one, and the count check below is what changed it.

| # | the failure | status | where it fires |
| --- | --- | --- | --- |
| 1 | a loop written inline in a workflow `script:` | enforced in CI | `engine.preflight.scan_workflow_text`, over this repository's own workflows |
| 2 | a push that joins a busy concurrency group | enforced in CI | `engine.preflight.push_series` and `scripts/preflight.py push-gate`; since `4bad77a` the group key itself, refused by `tests/test_ci_concurrency.py` |
| 3 | a token without the permission the workflow path needs | a preflight a person runs, `unknown` for a fine-grained token | `engine.preflight.token_permission` |
| 4 | a package whose native code the device cannot map | reported in the emulator job, and a preflight a person runs | `engine.preflight.abi_run_path` |
| 5 | an identity two sources disagree about | enforced in the request path | `engine.hackerone_header.identity_state`, called from `app._hackerone_handle` |
| 6 | a local green that covers the files the change touched | a preflight a person runs | `engine.preflight.suite_coverage`, `scripts/preflight.py suite`, over the record `scripts/presubmit.py` writes |

## How the five map to the checks

Each of the first five lessons owns one check function and no lesson owns two; the
sixth owns none, and that is the row's status rather than an omission. What differs is
who runs it, so the lessons do not produce that many automatic gates:

| lesson | the check | who runs it | what it does there |
| --- | --- | --- | --- |
| 1 | `scan_workflow_text` | CI, in `tests/test_preflight.py` | refuses |
| 2 | `push_series`, and since `4bad77a` the group key itself | a person, `scripts/preflight.py push-gate`; CI, `tests/test_ci_concurrency.py` | refuses |
| 3 | `token_permission` | a person, `scripts/preflight.py token` | refuses |
| 4 | `abi_run_path` | a person, `scripts/preflight.py apk-abi` | refuses |
| 4 | the same check, read by `scripts/grab_launch_probe.sh` | the emulator job | reports, and does not fail the job |
| 5 | `identity_state` | the request path, `app._hackerone_handle` | refuses |
| 6 | `suite_coverage`, over the record `scripts/presubmit.py` writes | a person, `scripts/preflight.py suite` | refuses a record that is absent, short, or from another tree |

Read off that table: three lessons are enforced with nobody in the loop - lesson 1 in
CI, lesson 2 by the guard on the group key, lesson 5 in the request path - and three are
enforced only when a person runs the command first: lessons 3, 4 and 6. One of those,
lesson 4, also has a place in a job where it reports and stops nothing. So the count is
six lessons, six check functions, one per lesson, and one extra place where a check
reports without refusing. `scripts/preflight.py` is one command with six subcommands,
one per lesson, which is the only place the numbers can look like more than they are:
running the command is running the check, and running it without a token or without the
deployment's handle answers `unknown` rather than ok.

## 1. The emulator action runs its `script:` one line at a time

**What happened.** A loop written inline in the `script:` input of
`reactivecircus/android-emulator-runner` arrived at the shell as separate commands and
died with `syntax error: end of file unexpected`. The YAML was valid; the action ran it
with `sh -c` once per line, so the `for ... do` line was a command on its own.

**The evidence.** Both scripts the emulator jobs call exist because of it, and each
says so in its own header: `scripts/emulator_capability_check.sh` - "it exists as a
file rather than inline YAML because the emulator action executes its script one line
at a time with `sh -c`" - and `scripts/grab_launch_probe.sh`, which repeats the reason
for the second job. The workflow's `script:` is one line in both places:
`script: bash scripts/<name>.sh`.

**The check.** `scan_workflow_text` reads a workflow, and for every step that uses the
emulator action, refuses a `script:` whose value holds two or more non-blank lines, or
escaped newlines in a quoted value. The refusal names the workflow, the line and the
count, and says what to do instead: put the body in a file under `scripts/` and call it
with one line.

**Where it fires.** `tests/test_preflight.py` holds both faces - an inline loop is
refused with its line number, a one-line call is accepted - and one test applies the
check to this repository's own `.github/workflows`, so a regression fails in CI rather
than in the next emulator run. A multi-line `script:` under a *different* action is not
this rule and is not refused: the rule is about the action that splits lines.

## 2. A queued run is cancelled by a newer one in the same concurrency group

**What happened.** Three pushes in two minutes cancelled every waiting run, so a green
verdict kept sliding to a later commit and the commit that was actually pushed twice
was never the one tested.

**What the obvious fix does not do.** `ci.yml` already sets
`cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}` and its comment says runs
on main "queue behind each other instead of cancelling". That is true for one waiting
run and not for a series: GitHub keeps one running and one pending run per concurrency
group, and a newly queued run cancels the one already pending whether or not
`cancel-in-progress` is set. So with three pushes the middle commit is discarded either
way. The group cannot be made to keep every commit without either giving every commit
its own group - which removes the supersede behaviour branches rely on and multiplies
runner minutes, so it belongs on the default branch and not on a branch - or serialising
the pushes themselves. Both were eventually done; the change that did the first is in
`4bad77a`, below.

**The check.** `push_series` reads the runs for the ref and refuses while any of them
is queued or in progress, naming each run and its head SHA, and says to wait. The push
that follows then starts a series of one, and no verdict is discarded. This is the
"serialise pushes" half of the lesson, and on its own it changes nothing about how runs
are grouped. The preflight is only as good as the token it reads with: without one it
says `unknown`, not ok.

**The other half, and why the row is enforced in CI.** `4bad77a` changed the group key
so that on the default branch it carries the commit, which makes every commit on `main`
its own group: nothing waits behind anything, and no push can take another commit's
verdict away. A branch keeps one group per ref, because there the newer commit really
does supersede. `tests/test_ci_concurrency.py` refuses a constant `cancel-in-progress`,
which is the setting that looked like a fix and was not one, and it was written for
`fb25357`: queued at 06:40:07 and cancelled sixteen seconds later by the next push, with
no jobs and no failure. So the gate below is the second half of this lesson rather than
the whole of it, and the row's status is `enforced in CI` because that test fails if the
key is flattened back to a ref.

**Where it fires.** `tests/test_preflight.py`: a queued run refuses the push and the
refusal names its URL, a running run refuses too, a finished series is accepted, and an
unreadable series is `unknown`. `fetch_runs` reduces `refs/heads/main` to the branch
name the API filters on, so a caller can pass either.

**This record's own first landing.** The commit that first carried it, `2500766`,
reached `main` with no run of its own. It landed 43 seconds after the commit before it;
that commit's run
(`https://github.com/Noursms1/curated-arsenal/actions/runs/50956515126`) was cancelled,
and the next run was already for the commit after it. The tree was tested on `bcd5c87`,
whose only change is the changelog line that names `2500766`, and that CI run was
green. This section happening to the section is why the gate exists as well as the group
key: the check that would have refused that push is the one nobody had run yet.

## 3. A fine-grained token without the permission the workflow path needs

**What happened.** The token could write the tree but not the workflow path. The
failure surfaced as a 403 on `.github/workflows/` only after the work was written, so
the change had to be unwound rather than not started.

**The check.** `token_permission` asks the repository's workflow path one question
before anything is built. A classic token reports its scopes on every response, so a
missing `workflow` scope is a definite refusal and the message names the scopes it does
carry. A 403 is a refusal, and the message carries the permission GitHub says the
endpoint needs (`x-accepted-github-permissions`). A 404 is a permission answer too: a
fine-grained token that does not select this repository answers 404, not 403.

**Declared limit, and it is the whole point.** A fine-grained token does not report its
Workflows permission on any read endpoint. So when the token reads the path
successfully and carries no scope header, this check answers `unknown` - "proven only by
a push that touches `.github/workflows/`; treat it as unproven, not granted" - and never
`ok`. That is the honest answer, and it is the one the 403 earned: a check that cannot
see the permission must not report having seen it.

**Where it fires.** `tests/test_preflight.py`: a 403 naming the permission is refused,
a classic token without `workflow` is refused, one with it is accepted, a fine-grained
token is `unknown`, no token is `unknown`, and a network failure is `unknown`.

## 4. A package whose native code the device cannot map

**What happened.** Grab's package ships `arm64-v8a` native libraries only, and the
emulator the repository boots is `x86_64`. A launch can therefore fail on ABI before
any anti-tamper logic is reached, and the failure would be read as the app refusing to
run when the truth is that a library could not be mapped.

**The evidence.** The `grab-launch` job pins `EMULATOR_ABI: x86_64` and the package's
ABI note is written into `scripts/grab_launch_probe.sh`: "The APK carries arm64-v8a
native libraries only. On this x86_64 image they run through the platform's ARM
translation, or they do not run at all." The probe prints the device's abilist and
counts the `lib/arm64-v8a` entries, but nothing compared the two before installing.

**The check.** `abi_run_path` compares the package's own `lib/<abi>/` entries against
the device's `ro.product.cpu.abilist` and names each ABI: `native` when it is the
device's primary ABI, `translated` when the device advertises it behind its own, and
`cannot_run` when the device does not advertise it at all. A package with no native
code runs anywhere. `apk_abi_check` reads the entries from the file; `scripts/preflight.py
apk-abi` runs it from a shell; `scripts/grab_launch_probe.sh` prints its verdict into
the job summary before the install, so the prediction is beside the observation. It
does not fail the job: the job's question is whether the app launches, and a refusal
printed next to the launch is the evidence that a failed launch is a fact about the
ABIs. So the refusal that stops work is the preflight a person runs; the job reports.

**Where it fires.** `tests/test_preflight.py`: the arm64-only package on `x86_64,x86` is
refused and the refusal names both sides and `dlopen`; the same package on a device that
advertises `arm64-v8a` behind `x86_64` is accepted as `translated`; the device's own ABI
is `native`; one runnable ABI is enough; no native code runs anywhere; no abilist is
`unknown`; a file that is not a package is `unknown`.

## 5. One researcher, two sources, and no comparison between them

**What happened.** The HackerOne identity a run goes out under comes from two
independent places: the API username the request authenticates with, typed per browser
tab or set on the deployment, and the handle that becomes the outbound `HackerOne:`
header, from the request or from `ARSENAL_HACKERONE_HANDLE`. They can drift - a tab
holding an old username while the deployment's handle has moved on - and a stale handle
emits a header that names the wrong researcher on traffic that is otherwise authorised.

**The check.** `identity_state` compares the two and answers `agrees`, `disagrees`,
`single_source` or `absent`. Only `disagrees` refuses, and it refuses before any tool
starts: `app._hackerone_handle` resolves both and raises
`hackerone_identity_disagrees` with both values in the detail. That function is the one
choke point every route calls to resolve the handle, so the route and the panel cannot
drift apart on this question. Usernames are compared case-insensitively, because
HackerOne treats them that way.

**Declared limit.** `scripts/preflight.py hackerone-identity` can only compare what it
can see: when `ARSENAL_HACKERONE_HANDLE` is not set in the shell it says `unknown`,
because the deployment's value is not visible from here and an unset local variable is
not evidence about the deployment. The request path does not have that gap - both
values are in hand at the moment a run is made - which is why the enforcement lives
there and the command is a convenience.

**Where it fires.** `tests/test_hackerone_identity.py`: a tab username that disagrees
with the handle is refused with both names in the detail, the deployment's username is
compared the same way, the same name in both sources passes, a run with no username is
not refused (an attested run has nothing to compare), a difference of case is not a
disagreement, and the run route refuses before the tool is started.

## 6. A green that covers the files you touched is not a green

**What happened.** Nine commits went to `main` at 09:01 on a local green of 125 tests.
The 125 were five files. CI runs the suite, and `tests/test_program_brief.py`, which was
not one of the five, failed on both interpreters
(https://github.com/Noursms1/curated-arsenal/actions/runs/51271760400). That test
reads `config/program_brief.json` and `static/css/style.css`, and the same burst changed
both, which is why the selection could not have caught it. A second merge landed at
09:13, three minutes after that run concluded and before anyone had read it, and its run
was red too (`https://github.com/Noursms1/curated-arsenal/actions/runs/51273696946`).
The file passes when it is run alone at `08c735b`; in the suite it fails. That is the
entry in one line: the file was green on its own and red in the tree, and a run of that
file would have told the pusher it was fine.

**Why the selection is the risk.** A run of the files a change touches is a measurement
of those files. The suite is a measurement of the tree, and the tree moves when anything
in it moves: an import, a registry, a fixture, a document or a stylesheet a test reads.
The more files a change touches, the further the tree moves from what the selection
covered, so the selection is least adequate exactly when the change is largest.

**The check that would have caught it.** `scripts/presubmit.py`: one `pytest tests`
invocation, the shape CI uses, rather than a list of files chosen by hand. It was
already in the tree and its own docstring says why - "A chunk boundary is not a suite" -
so the command was there while a partial run stood in for it. What was missing was not
the tool but the insistence on it.

**Where it fires.** `tests/test_suite_coverage.py`, in both faces. The runner is
`scripts/presubmit.py`: it runs the suite as one `pytest tests` invocation, asks pytest
for a junit report, and writes `.presubmit.json` with the count that report holds and
the selection it ran. `scripts/preflight.py suite` reads that record and compares the
count with the number the tree collects now, through `engine.preflight.suite_coverage`.
It refuses a record that is absent (a green nobody wrote down cannot be checked, so
silence is a refusal and not an absent answer), one whose selection was not the suite,
one that reports fewer tests than the tree collects, and one that reports more, which
means the record is from another tree. `tests/test_suite_coverage.py` holds every one of
those faces, the accepted case, and the runner's two halves: the record it writes, and
that a failed run leaves no record behind, so a green from earlier cannot stand beside
a red run.

**What it enforces, and what it does not.** The count and the recorded selection, not
the act of running. A person who never runs `scripts/presubmit.py` gets a refusal the
first time they run the check, but nothing makes them run it: the row says `a preflight
a person runs` and not `enforced in CI`, because CI runs after the push. The record is a
claim the runner makes about itself; a runner that wrote a count without running the
tests would pass it. What the check removes is the accident, not the lie: a partial run
reported as a green is refused with the number of tests that never ran in it.

**Half the rule is not the rule.** Before a push the question is not only whether a run
is queued but what the last one concluded. On 2026-12-23 at 09:29 a push went to `main`
because nothing was queued and nothing was running; the two runs before it were red
(https://github.com/Noursms1/curated-arsenal/actions/runs/51271760400 and
https://github.com/Noursms1/curated-arsenal/actions/runs/51273696946) and nobody had read
them. That push then went red for a reason that had nothing to do with it, which is a
verdict that teaches nobody anything. Queue-clear is not main-healthy: read the last
conclusion as well as the queue, and do not add to a red head.

**What is still missing, and why.** One wiring, not built:

- A pre-push hook that refuses when the record is absent or short, so nobody has to
remember to ask. It would not fire for an agent here at all: git in the agent sandbox is
configured with `core.hooksPath=/dev/null`, so no hook runs by construction. It would
cover a person's own machine and nothing else, which is why the check is a command and
the record is the part that travels.

The second candidate is built: the count comparison above. Until one of them makes a
push refuse on its own, this row is a preflight a person runs, and saying so is the point
of the column.

## What is still a rule, not a check

**A pre-push hook for the suite.** The count check is a command, so nothing refuses a
push on its own; the hook that would is the missing half, and it cannot cover an agent
in this sandbox because `core.hooksPath` is `/dev/null` there.

**A push that rewrites history or force-pushes.** Nothing here detects it; the
repository's rule is "never force-push" in `CONTRIBUTING.md`, and a gate would have to
read the remote's ref before the push, which is the same read the push gate does for a
different question. Worth adding when a force-push costs something.

**The order of the checks.** The command runs them in the order that spends the least
before refusing: the static workflow scan, then the token, then the runs, then the
package, then the identity. That order is a choice, not a rule with a test, and it
belongs here so nobody reads it as one.
