# The proof pack: what the evidence is worth

The product this document describes is sold to mobile-testing companies and
freelancers, not to hunters, and it is not a scanner. A customer sends three
things:

- an APK they are authorised to test;
- the scope or policy file that authorises it;
- the evidence they collected.

Arsenal never touches the customer's target and never runs an exploit against a
third party. It reads the build it was sent, runs the same build in its own
environment when a claim needs an observation, and produces one pack: the hashes,
the manifest and intent surface, the policy quoted or its silence recorded,
reproduction steps, the gaps, a redaction log, an AI disclosure and a record of
the time the work took.

## Three verdicts, about the evidence

    supported          every critical link in the claim's chain is Arsenal's own
                       reading, its own run, or a quote from the policy
    unsupported        the evidence contradicts the claim
    cannot_determine   a critical link is the customer's unverified evidence, is
                       missing, or was checked and is inconclusive, and the pack
                       names which

None of the three is a statement about the app. The pack does not say the app is
free of vulnerabilities, that a vulnerability is confirmed, or that a report will
be accepted or paid, and `engine/proof_pack.py::validate` refuses pack text that
drifts into any of them.

## Seven tags, one per item

Every item in the pack carries one tag:

| tag | what it is |
| --- | --- |
| `recomputed_from_supplied_apk` | Arsenal computed it from the APK it holds |
| `observed_in_local_run` | Arsenal observed it by running the app itself |
| `quoted_from_policy_snapshot` | quoted from the policy document it was given |
| `client_supplied_unverified` | the customer gave it; Arsenal did not verify it |
| `derived` | computed from other items, and no stronger than the weakest of them |
| `missing` | the check did not run, or nothing was supplied |
| `contradicted` | the evidence says the opposite |

`derived` is not a tag in its own right. A derived item is resolved to the
weakest tag among its inputs, so a value computed from the customer's log and the
APK is worth exactly what the log is worth.

Three distinctions the code holds on purpose, because they are where the product
is either honest or worthless:

- A hash proves the file did not change after Arsenal received it. It does not
  prove a screenshot is genuine, or that a log line happened.
- An APK check proves a property of the delivered copy with that hash. It does not
  prove the copy is the vendor's published build.
- An item derived from the artefact and an item the customer supplied are never
  the same kind of thing, whatever they both assert. A supplied item is not
  upgraded by being hashed, quoted or repeated.

## The mapping

    contradicted anywhere in a critical chain   -> unsupported, whatever else is there
    missing or client_supplied_unverified       -> cannot_determine, never supported
    every critical link strong                  -> supported

The verdict is computed, never declared: `claim()` refuses a claim that arrives
with a verdict, and `judge()` derives the word from the tags in the chain. The
refusal to print `supported` while a critical link is the customer's unverified
evidence lives in `render()`, not in a reviewer's habit, so a pack assembled by
hand cannot reach a reader as supported when its own links say otherwise.

`validate()` recomputes each finding's verdict from its tags and refuses one that
was written stronger than its evidence.

## Two trees, and one path between them

A tool verdict and a pack verdict answer different questions. `engine/verdict.py`
says what happened in one run: `found`, `no_finding_in_checked_scope`,
`not-checked`. This module says whether the evidence supports a claim:
`supported`, `unsupported`, `cannot_determine`. A pack that converted the first
into the second automatically would be reporting a tool's word as a conclusion
about a claim, which is the failure the pack exists to prevent.

So a run's `found` reaches a claim only through a link tagged
`recomputed_from_supplied_apk` or `observed_in_local_run`. That tag is the
assertion that the run's finding is this item, and `judge()` resolves it against
the run's own verdict. A claim whose chain carries a run verdict on a link tagged
anything else is refused as `cannot_determine`, and the refusal names the link
that is missing: the one tagged with Arsenal's own reading or run that would have
carried the finding into the pack. `render()` refuses to print such a finding as
supported, and `validate()` refuses it with `run_verdict_without_a_link`, so a
hand-assembled pack cannot reach a reader with the conversion made.

The same rule cuts the other way. A run recorded as `not-checked` produced no
evidence, and a run recorded as `no_finding_in_checked_scope` examined its scope
and found nothing there. Neither can carry a claim about a finding, and both
become `missing` with the reason the run gave.

## Coverage: what this build can file

The pack carries the coverage of the class library against the taxonomy a report
is filed under, computed by `proof_pack.vrt_coverage()` from
`engine/class_library.py`, `config/bugcrowd_vrt_map.json` and the vendored
taxonomy. It states the denominator, how many classes map, how many of those need
a variant chosen before a priority exists, which classes the taxonomy does not
describe, the taxonomy version and the date the mapping was read against it, and
the refusal code a finding in an undescribed class gets.

A class the taxonomy does not describe is refused rather than pushed into the
nearest heading, because a forced category is a report a triager reclassifies.
The refusal is legible inside the pack, with the candidates a person can choose
from, so a reader sees the limit of the mapping without leaving the document.
Every mapped id is resolved against the taxonomy on disk, so an id that has
drifted out of it counts as a refusal here instead of as a mapping.

## Intake

Every supplied file is hashed once, when it arrives, and the record is kept beside
the case. Every later read is checked against it. A file whose bytes are not the
bytes that were hashed at intake is tagged `contradicted`, with the two hashes
named, rather than quoted as if it were the file the customer sent.

That is what makes the acceptance tests automatic: swap the screenshot, edit a
timestamp in the log, delete the build hash from the run record, and the verdict
falls on its own.

## The sample case

`cases/proof-pack-sample/` is one synthetic app, one policy and three claims that
land on the three verdicts:

| claim | what it says | verdict | why |
| --- | --- | --- | --- |
| C-1 | any app can start the exported share activity and it answers with a token | `supported` | the export state is Arsenal's own reading of the delivered copy, and the answer was observed in Arsenal's own run on an emulator |
| C-2 | the token is the signed-in user's session token, so any app can take over an account | `unsupported` | the run that received the token carried no account and was answered anyway, and the value is a string literal compiled into the build, so it is not issued per user |
| C-3 | the app leaks session tokens, screenshot attached | `cannot_determine` | the screenshot is the customer's and unverified, and nothing ties it to this build: no raw intent, no hash, no version |

The app is real: `cases/proof-pack-sample/app` is compiled with the Android SDK
build-tools in `.github/workflows/proof-pack-sample.yml`, installed on an emulator
beside a harness that declares no permissions, and asked one ordinary question.
The record of that run is committed at
`cases/proof-pack-sample/local-run/observation.json` with the run URL, the commit
and the hash of the build it ran against, and the pack refuses it if the hash it
names is not the hash of the file the pack is about.

Rebuild the pack from the committed build and run record:

    python3 scripts/build_proof_pack_sample.py
    python3 scripts/build_proof_pack_sample.py --check

`--check` compares the committed pack with what the pipeline produces now,
excluding the clock and the measured timings.

## What the run extracts, and what it does not

The local run is the only place the pack's behaviour evidence comes from, so what
it records decides what a claim can rest on. Probe mode of
`engine/mobile_intent_survey.py` records this, for the caller's intent and for
every link the manifest declares for the same component:

| extraction | how |
| --- | --- |
| the declared surface | `--declared` reads the manifest of the delivered build with `data/scripts/_apk_package.py` and sends one intent per action and data pair, capped at eight; links past the cap are listed rather than dropped |
| what came back | the harness's result code, returned intent and extras |
| where it went | the foreground activity immediately after the send, and again two seconds later |
| the screen it reached | for every declared link, a capture immediately after the send and a second one after the two-second settle, stored inside the same record as the answer that send returned - so a value and the screen that produced it are one record - and an entry saying the capture did not happen when it did not |
| where the screens live | in the run's uploaded artifact, named by the record: each capture carries `artifact`, its `artifact_path` inside it, `bytes` and a `sha256` of the file as written, and `source.run` names the run. Nothing is copied into the repository. The `screens` block carries `expires_on`, read from the repository's artifact retention and the run's own creation time, or says it was not read |
| the target's own log | the lines belonging to the target's pids, beside the whole-device log |
| blocked network attempts | the target's own failed connections, read from that log while egress is cut and verified cut |
| the filesystem | the file count under the app's external directories before and after, and the paths written during the run, found by `-newer` against a reference file touched on the device immediately before the first send |
| the marker | where a value only this run knows turned up: the result, the log, the system dump, a file |

Three limits are recorded rather than left for a reader to assume.
`/data/data/<package>` is not read: it needs `run-as`, which needs a debuggable
build, and the field says so. A declared link whose component the device reports
as not exported is recorded `not_attempted` with the reason, and that state is not
in `REACHABLE`, so a link nobody could send cannot read as a pass. A component
that is exported behind a permission is still sent, because the platform refusing
an unprivileged caller is an observation and a better one than a note saying we
did not try.

An intent a person chose and the app's declared surface are kept apart: the first
is `probe`, the second is `probe.declared`. The first is what somebody thought to
try, the second is what the build says it accepts, and a reader is entitled to
see which one an item came from. The caller's own record is not captured: the
screen belongs to the declared links, whose answers a reader has to match to a
screen, and adding a field to `probe` would change the record the pack reads.

A screen costs about half a megabyte, so the run carries a budget:
`SCREEN_BUDGET_BYTES` in `engine/mobile_intent_survey.py` is four megabytes for a
whole run, shared by every declared link. A capture taken after it is spent is
recorded as not taken with the budget named, and no file is written - the cap is
applied where the record is written, so a record can never name a screen the run
did not keep.

A picture is not committed with the record. Each capture points at the run's
uploaded artifact - the artifact's name, and the capture's own path inside it, with
the run named once in `source.run` - and the record carries a `screens` block saying
where they are and what happens when they are gone: GitHub deletes a run's artifacts
after the retention period the repository sets, so the pointer will one day point at
nothing, and when it does the capture entries still state which screens were taken,
at which point and how large they were, and no verdict rests on the image. The pack
repeats that in its own words, so a reader of the page meets it without opening the
record.

What a reader loses against a version that kept the files: the pixels. A clone of
the repository carries the statement of each capture and not the picture, and the
picture survives only as long as the artifact does.

The record itself is still bounded by meaning rather than by time. Before the run
proposes a record, `proof_pack.same_observations()` compares the record it just
wrote with the committed one after removing what only says when and where the run
happened - `produced_at`, `probe_seconds`, and the run URL. Equal means the run
observed what the committed record already says, and nothing is proposed. The
comparison is on the record, never on the image bytes, so an emulator clock drawn
into the status bar changes the PNG, and the capture's recorded size with it, and not
this answer - the size is a property of the image, so it is taken out of the
comparison with the clock. What stays is whether a capture happened, at which point
and where it was written, so a screen that did not happen or a set that changed is
still a different observation. The commit the record names is kept, because a record
made on another commit was made by other code.

## The proposal branch belongs to the machine

`proof-pack-sample-generated` is written by the device run, and its rule is that the
commit's parent stays the previous proposal head while its tree is the base tree
pinned by SHA with only this run's generated files over it - not the parent's tree
plus additions. `scripts/proof_pack_proposal_tree.py` holds that rule and its tests.

Three consequences follow, and each one is a test rather than a promise: a file that
used to be generated and is not generated now is absent from the overlay, so the diff
against the parent names its deletion; a file that exists in the base and stops being
overlaid reverts to its base content instead of disappearing; and **a hand edit made
on that branch does not survive the next run**, because the branch's own tree is not
its parent here. The commit message says so, and so does the run summary, because a
reader who does not know it will think the edit was lost by accident.

The generated set is a manifest of paths with their hashes. A path outside the
declared list is refused, and an empty set - or one without the record or the pack -
fails the run instead of proposing a tree with the evidence removed.

## The build and its key

The sample's build is signed with one fixed test key, the same key every time, and
the key is not in the repository and not on a runner. `cases/proof-pack-sample/signer.json`
records its fingerprint and nothing else about it.

The shape is three steps, and each one exists because the previous one can be
wrong:

1. CI builds the app unsigned from the commit under test, and writes
   `unsigned.json`: the source commit, the file's hash, the digest of every entry
   outside `META-INF/`, and the pinned build-tools version.
2. The signing happens off the runner, with the fixed key, and leaves
   `signed.json`: the same source commit, the unsigned hash it was made from, the
   signed file's hash, and the certificate fingerprint. The keystore is encrypted
   at rest in two places, neither of them the repository and neither of them a
   runner, and the passphrase is held by the vault. Losing the key means a new
   signer and a new sample version; it never means a claim of continuity.
3. CI checks the signed file before a device sees it, and refuses on any of:
   the file or its manifest is missing; the manifest names another commit; the
   certificate is not the pin; the manifest's hash is not the file's hash; or the
   content of any entry differs from the build CI just made.

The last one is why the comparison is per entry. A signature changes the bytes on
purpose, and the zip writer stamps a time into each entry, so two builds of one
source have different whole-file hashes. What is stable is the content of every
entry outside `META-INF/`, so that is what is compared, and the signature scheme
can change without the check breaking.

Missing and stale are separate refusals. Missing means nobody has signed this
source yet. Stale means the source moved and the signed build did not, and that is
the one worth being loud about: a sample that keeps passing while its source
changes is a pack about a build that no longer exists.

One key rather than one per run, for two reasons a reader of the pack depends on.
A per-run key changes the signer and the hash every time, so the next build cannot
be installed over the previous one and the pack cannot say it is about the build a
reader has. And a fingerprint a reader can compare is a fact about the build; a
fresh one each time is a fact about the job.

The customer's build is a different matter. The signature on it is part of the
evidence: it says who built it, and re-signing it would destroy exactly the fact
the pack is asked to establish. Nothing in this pipeline modifies or re-signs a
build, and the pack states that in the artefact section rather than leaving it
implied. Arsenal reads the delivered copy and records its hash; the file is not
rewritten.

## What the pack does not do
- It does not decide whether a finding is worth submitting. `docs/PROOF.md` and
  `engine/acceptance.py` own that.
- It does not read an APK itself. `apk_surface`, `android_manifest_audit` and
  `apk_deeplink_map` do, and their run verdicts travel into the pack.
- It does not turn a tool's `found` into a claim's `supported`. A run's verdict
  reaches a claim only through a link tagged with Arsenal's own reading or run,
  and a chain without one is refused with the missing link named.
- It does not decide what a program permits. `engine/program_rules.py` quotes the
  policy, and the pack records the quote or the silence. Silence is recorded as
  silence and never as permission.
- It does not price anything. It records the measured time of each phase, and a
  phase it cannot measure is recorded as not measured with the reason, never as
  zero.

## The AI disclosure

The pack carries a record of AI use in the shape `engine/ai_assistance.py`
defines, and the record says what the model did and what validated the result. In
this build the model wrote the code and the prose; every verdict, hash, policy
quote and redaction entry is computed by that code from the recorded links. The
researcher attestation that a platform asks for is the customer's to make, so it
is recorded as absent and listed in the gaps rather than signed on their behalf.
