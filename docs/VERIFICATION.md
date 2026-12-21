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

1. **The claims, as numbers.** Each one isolated: "6 of 72 canonical tools are reachable", "the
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
