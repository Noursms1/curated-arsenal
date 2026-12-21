# Verification: the reviewer is not the writer, the writer is not the approver

The rule, in his words (21 Dec, 08:25 EET): *the reviewer is not the writer, and the writer is not
the approver.* Before any report leaves, a party that did not write it tries to disprove its numbers
from the repository. Not from the summary - from the files, the commit and the artefacts.

## Why

Every number in a report is a claim about the repository, and the agent that produced the number is
the worst-placed reader of it: it already believes the number, it knows what it meant to measure, and
it will read its own intent into an ambiguous output. The night's own record shows the failure mode -
five of six benchmark false positives were the harness, not the tools. A writer checking itself
reproduces the same mistake in the same place.

## What a verifier is given

1. **The claims, as numbers.** Each one isolated: "6 of 72 canonical tools are reachable at `dd671be`", "the
   suite is green", "zero errors in 64 samples". A claim the verifier has to extract from prose is a
   claim it cannot fail.
2. **The commit.** The SHA on `main`, not a working tree. A claim that holds only in an uncommitted
   tree is not a claim about the repository.
3. **The artefacts.** The files the claim rests on: the case file with its attempts and their
   details, the benchmark row, the generated document, the run trace. Where the artefact is a
   generated document, the generator as well, so the verifier can re-run it and get the same bytes.

## What the verifier does

Re-derive each number from those artefacts without reading how the writer derived it. Run the
generator, count the rows, read the tool output the claim quotes. Where a claim says a check ran,
find the evidence that it ran - "clean" and "not tested" are different rows and the artefact has to
show which one it was. Where a claim says zero, say what the sample was: zero errors in 64 samples
is not a zero error rate.

## Verdicts

- **HOLDS** - re-derived, same number, from the commit.
- **BROKEN** - the number differs, the artefact does not say what the claim says, or the check did
  not run. **A BROKEN verdict forces the order: the report waits and the fix goes first.** No
  report goes out with a known-wrong number and a note attached; the correction lands in the
  repository, the verifier re-checks, and only then does the report leave.
- **UNVERIFIED** - no party able to check it has been assigned. The report may leave, and it says so
  in its own line: *unverified, no independent reviewer*. Silence is not a pass.

## Who verifies

Not the writer. A separate task agent, or the parent, given the three things above and nothing else
about how the work was done. The writer cannot appoint itself, cannot approve its own correction, and
cannot mark its own BROKEN verdict as resolved: the fix is re-checked by whoever found the break.

Where no independent reviewer is available, the report is labelled UNVERIFIED rather than treated as
verified. A procedure that quietly degrades to self-review when a second party is missing is the
procedure that failed in the first place.

## What this does not cover

Verification checks numbers against the repository. It does not check that the repository measures
the right thing: a verifier can confirm "6 of 72" and still be looking at a count that does not
matter. That judgement stays with him, which is why the report leads with what changed, not with how
much was visited.

## The reviewer, and the shape a report takes

A separate agent is appointed for this (first appointment, 21 Dec 08:25 EET): a task agent whose
only job is to try to break claims from the repository. It answers **CONFIRMED**, **BROKEN** or
**UNCHECKABLE** per claim, with the file or command behind each answer.

So every cycle report is written as numbered claims, each one checkable from the repository with a
commit SHA:

```
1. 6 of 72 canonical tools are reachable from the loop. `dd671be`, docs/WIRING-AUDIT.md, table
   "The count".
2. The suite is green on the rebased tree. `dd671be`, the run before the push.
```

A claim that cannot be written in that shape is not ready to leave. A report that has been through
the reviewer does not carry the unverified line; a report it has not seen does.

The writer cannot message the reviewer directly - the parent routes the batch. That is deliberate:
the writer does not get to frame the question, and does not get to hear the answer before the
report is written.

## A claim about code behaviour needs its construction site

A statement that code does or does not do something is not evidence about the code. The
site is the file and line where the thing is built - the opener, the header dict, the
call that opens the connection - or a test that fails without it. A claim that has
neither is recorded as neither a defect nor a fix.

This rule came out of two failures on the same night: a request count that was a counter
rather than the rows, and a claim that a tool follows redirects when its opener is built
on a handler that refuses to. Both were written from the call site, and both times the
artefact disagreed.

## A chunk boundary is not a suite

A local run that stops before the end is not evidence about the tree, and the comment
saying so was already in the test file that caught it. So the rule is a command:
`python scripts/presubmit.py` runs the whole suite in one invocation, exactly as CI does,
and exits non-zero on any failure. A push follows a clean run of it, or the push carries
the reason it did not.

Two classes of breakage it would have caught on the night it was written: a registry
change that moved a count another test held, and a new tool that fell through to the
unmapped reason in the recon source map.

## The local proof is three faces against a recorder, and a face that did not run says so

The guard, the program header and the inventory script are proven together against a
recorder the test starts on `127.0.0.1`, never against the program. `tests/test_local_proof.py`
runs three faces: a request from `requests`, which is built on urllib3 and walks past a patch
on `http.client` unless the guard patches urllib3's own `connect`; `scripts/inventory_scan.py`
itself, under the same guard and the same headers; and nuclei's own request path.

`cases/grab-local-experiment.json` is generated by `scripts/local_proof_record.py`, which runs
each face and records what happened. A face that did not run here is recorded as not run on
this host with the reason pytest gave - nuclei needs a binary this host does not have - and
never as a pass. The nuclei face was run by the agent that built the wrapper, on a host that
has the binary: `6ce441c`, `scripts/local_header_scope_run.py`, recorded in
`docs/LOCAL-HEADER-SCOPE-RUN.md`, where the request nuclei itself made carried the header and
a template whose path redirects out produced zero requests at the destination. The record
cites that run rather than marking the face absent, and keeps the two things that stay true:
it was not run here, and a compiled scanner's socket is outside a Python patch, so on that
face the protection is the command the wrapper builds. The
record carries the profile's hash, the snapshot's hash and read date, and the scope's source
and version, so a later reader can tell which version of the profile the proof was about. A
test recomputes both hashes and fails when the profile moves without the proof being re-run.

The proof is not the library matrix. `header-stays-in-scope` stays `pending` until that matrix
exists, and the nuclei face proves something narrower than the entry claims: a compiled scanner
is outside the Python guard, so all that face shows is that the header we hand it arrives.

## A push is not done until its conclusion is read

Four pushes went out on 2026-12-21 without a conclusion being read for any of them. CI had
been red since `10c1b87` and nobody saw it: 51 tests across 15 files, all the same error, a
run refused with `program_header_unreadable` because the program had no profile. The last
green head was `67512df`. Three commits landed on a red tree before the red was read, and
the next piece of work - the guard, the ineligible filter, the local proof - was all built
on top of it and inherited it.

The rule was already written: read the conclusion of the run for your own commit after
every push, and if it went red, report the failing test and why rather than pushing again
on top. What went wrong was not the rule but the reading: a run for an earlier commit had
been cancelled by the next push, and the cancellation was mistaken for "nothing to see",
so the next push went out and the next, and each one cancelled the run that would have
told us.

So: a cancelled run is not a green run, and it is not a neutral one either - it is a
conclusion nobody has. The check is the run for the head that is actually on `main`, and
its conclusion is either green, red with a named test, or still running. "Queued" and
"cancelled" are states to report, never states to move past.

## The onboarding rule bit a program we run, which is the point of it

The refusal that turned the tree red was correct and it has a live consequence: Cloudflare's
profile carries no `required_headers` block, so a Cloudflare run would be refused today with
`program_header_unreadable` until someone records the decision. That is the rule working -
no profile, no traffic - rather than a fixture artifact, and it names the next piece of work
on profiles: go through the ten programs and record the header decision for each, with
`explicitly_none` written where that is the answer, so a program that requires no header
reads as a decision instead of a gap.
