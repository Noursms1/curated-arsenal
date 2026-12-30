# Observation: the run, the verdict, and the record between them

A finding is a claim about a target, and the product rests on one sentence being
true: *this is what Arsenal saw*. This document is about the records that make
that sentence checkable, and about the three questions they keep apart:

| question | record | states |
| --- | --- | --- |
| what did we send, and what came back? | the run (`engine/observation/runs.py`) | completed, refused, failed |
| is the claim true? | the verdict (`engine/observation/claims.py`) | cannot_determine, supported, not_supported |
| would the program accept it? | admissibility (`engine/observation/admissibility.py`) | eligible, ineligible, refused, not assessed |

## Why admissibility is not the verdict

A target outside the program's scope, or a class its policy excludes, does not
contradict that a vulnerability is real. It means the program will not take it.
Folding that into `not_supported` tells a researcher his real finding was
disproved because the program would not accept it - untrue, and the sentence
that loses the customer.

So admissibility sits beside the verdict. It has one route into it: a claim the
program will not accept cannot be `supported` by this loop, because the loop
should not have run it. `admissibility.beside()` refuses to build a record where
a blocking state and an `not_supported` verdict appear together.

## The run

A run carries the request and the response, each with its own hash; the tool,
its version and the hash of its script; the scope, policy and identification
checks that allowed it; the timing; the number of requests; and, when nothing was
sent, the reason.

* `completed` captured a response and sent at least one request.
* `refused` sent nothing and carries a named reason from
  `engine/observation/reasons.py`. A refusal is a recorded outcome, not an
  absence: an absence cannot be counted, quoted or argued with.
* `failed` attempted an exchange that did not finish.

A hash is over the record as stored, which means over the redacted form. When
anything was masked the record says what, because a hash that silently covers a
different string than the one that went on the wire would look like proof of the
exchange and be proof of the redaction.

## The verdict

* `cannot_determine` - the evidence does not decide it. Not a failure, not a
  clean result: a state with a named reason.
* `supported` - a run observed the effect. The verdict names that run and the
  evidence set hash it judged.
* `not_supported` - a run contradicted the claim. This is the only route to it, and
  it requires the contradiction itself, not the word for it.

Revisions are append-only: each links the hash of the one before it. A revision
that says `not_supported` where the last said `cannot_determine` is readable only
because both name the evidence they rested on.

## What a verdict stands on

`engine/observation/pins.py` records, by hash: the program profile, the program
rules, the class library, the taxonomy, the scope matcher, the modules of this
package, the policy blob and its snapshot, the scope snapshot, the entry, and the
evidence set. A pin is a hash of the content, so an edited policy moves its pin
even when nobody bumped a number.

A record with a hole in that set is refused (`PinIncomplete`). The loop calls
`require()` before it writes a verdict, so a verdict that cannot say what it
stood on does not get written at all.

## A policy blob is not a snapshot

The text is stored once, by hash (`snapshots.blob`). Every read is its own
snapshot: program, source, time, reader, completeness, visibility, and the
account label it was read under. Two readings of the same text by two readers on
two days are two snapshots over one blob, because the interesting fact is not
only the text.

A token is never stored. A value that looks like a credential is refused rather
than written into the record.

Scope pages carry one more field than a policy does: completeness. A scope list
read halfway will refuse a target it never saw, and the snapshot says how many
pages were read and whether that was all of them.

## The review screen is a preview

`engine/observation/preview.py` records a prediction with the hash of its inputs,
the engine version, and the time. It goes stale when any input changes or the
engine changes, and `stale_reason()` says which. `refuse_as_verdict()` raises for
any caller that tries to print or store one as a verdict.

## The word ban stops at the quote

`safe` and `secure` are not words this app may use about a target: a run examined
one surface, in one class of check, at one time. The ban applies to the app's own
words, not to a program's policy quoted verbatim or to a researcher's claim, or
the program card would refuse to show the policy it exists to show.

Text is carried as segments, each either generated or a quote with its source.
Only generated segments are checked, and a quote with no source is refused: an
unattributed quote is the app's own sentence wearing someone else's authority.

## Evidence storage

A verdict pins an evidence-set hash, and a hash of a screenshot nobody kept is a
promise rather than evidence. `engine/observation/evidence.py` keeps the bytes:

* **addressed by their own hash** - the evidence id is the sha256 of the
  plaintext, so a record that names it names exactly those bytes, and the same
  bytes stored twice are stored once;
* **encrypted at rest** - AES-GCM with a key from `ARSENAL_EVIDENCE_KEY`, and the
  evidence id is the associated data, so a ciphertext moved to another id does
  not open. With no key the store refuses to write: plaintext evidence is the
  failure the module exists to prevent;
* **with an end** - every record carries its retention rule and the date it stops
  being kept; `purge()` deletes what expired, and a legal deletion writes a
  tombstone that keeps the id and the reason, so a verdict can still say what it
  judged and that the bytes are gone.

The loop stores the response body when it is given a store, and the verdict's
evidence set then names that id alongside the run. `store.get()` re-derives the
bytes and checks them against the id, which is what "producible on demand" means
here.

## The audit chain

An entry carries a sequence number, the canonical hash of its payload, the hash
of the entry before it, and an anchor: a signature over its own hash, or an
explicit record that there is none.

A chain of hashes alone proves that nobody edited a record carelessly. Whoever
can write the database can recompute the chain, so `verify()` reports an
unanchored entry as a problem and `anchor_file()` writes the head somewhere the
database writer does not control. The test that matters rebuilds a tampered chain
perfectly and shows that the signature still fails.

## The loop

`engine/observation/loop.py` is one read-only replay:

1. admissibility first - scope, class, automation, identification, rate ceiling.
   Any failure is a refusal with a named reason and nothing sent;
2. one request, GET/HEAD/OPTIONS only. A reproduction that would change the
   target is refused before it runs, which is how this loop honours the
   read-only and minimum-effect ceiling in `engine/proof.py`;
3. paced under the program's rate ceiling, with the wait measured and recorded;
4. recorded as a run, with the request and response hashes and the redactions;
5. judged against the reproduction's own matcher. No observation is
   `cannot_determine`, never a clean target. A contradiction is only a
   contradiction when the reproduction said in advance what would contradict it.

### The class constrains the observation

A class is not a label on an observation; it decides which observations can
evidence it (`engine/observation/classes.py`). An open redirect is the `Location`
header or the redirect status, never a marker in a body; a missing security header
is a header that is absent. A matcher outside the class's list is refused when the
reproduction is built, before anything runs.

Where a class cannot tell its own positive from an unrelated page, one
observation supports nothing: a 200 with HTML is every page, and an exposed file
is a 200 whose body differs from the same path with a value that must not exist.
Those classes need a control run - the same request with a benign value - recorded
in the same evidence set. Without one the verdict stays `cannot_determine` with
`control_absent`; with a control that matches too it stays `cannot_determine` with
`control_matched`. A class with no rule in the table cannot support anything,
because nobody has said what would evidence it.

### Which programs can run it

Of the eleven profiles in `config/program_profiles.json`, four refuse the loop
outright: coinbase and slack because automation is `not_stated` (and silence is
not a permission), vimeo and basecamp because it is `forbidden`. Five state
permission and name an identification header: cloudflare, amazonvrp, robinhood,
wolt and twilio. That is why the identification record is a prerequisite for the
demo rather than a convenience: the programs that can run the loop are exactly
the ones that require a header.

## What this does not prove

* It does not prove the claim is a vulnerability. It proves one exchange happened
  and what it contained. Impact, severity and acceptance are other records.
* It does not prove the target is clean when nothing was observed. That is
  `cannot_determine`, by construction.
* It does not make a policy current. It pins the reading it used, with the time
  and the reader, so a later reader can see the policy moved.
* It does not make the chain tamper-proof on its own. Without a key or an anchor
  the chain says it is unanchored, in every entry.
