# What a report must contain, before it is sent

Scope answers "may this target be tested" (`engine/scope.py`).
`config/program_rules.json` answers "may this kind of tool be used at all".
`engine/program_brief.py` reads the same policy for the step before a scan.
`engine/submission_brief.py` reads it for the step after the work: a report can
satisfy scope and still fail the program's own submission terms.

The case that produced it: on 24 Dec 2026 a report went to Dyson, in scope and
argued from the app's own code. The program's policy then turned out to require
"a working POC outlining the security implications" for any reward, and to reject
submissions that look fully automated and lack genuine human contribution. Nothing
in the app had read either sentence.

## What it reads

One fetch, two readings. The program object's `policy` attribute is the source for
both cards, plus the per-asset `instruction` text from the structured scopes. The
same call that builds the scan card builds the submission gate, so the two can
never quote different sentences from one program.

What it cannot read, and says so rather than guessing:

- **the 20,000 character cap** (`POLICY_LIMIT`): a longer policy is cut, flagged
  `policy_truncated`, and the gate reports `truncated` instead of a clean pass;
- **rules of engagement and FAQ**: `config/program_brief.json` records that the
  card reads the policy field and nothing else, and `docs/PROGRAM-INTELLIGENCE.md`
  lists what the API does not expose. A term living in a part Arsenal does not read
  reads here as "not stated";
- **a policy that could not be read**: two different messages, one for a failed
  call and one for a program that published nothing, and no rows at all in either
  case (`engine/program_brief.py` already distinguishes them).

## The eight conditions

`config/submission_brief.json` holds one section per condition, with the phrases
that find it and the sentence the gate quotes back:

| id | what it asks |
| --- | --- |
| `working_poc` | does a report have to carry a reproduction |
| `evidence_format` | screenshots, a video, plaintext, steps, a named version |
| `automation_authorship` | clauses about what produced the report, including AI |
| `disclosure_terms` | whether the report may be talked about, and when |
| `first_reporter` | the duplicate rule and the reproducibility rule |
| `severity_expectations` | a required CVSS vector, the program's own scale |
| `eligibility_disqualifiers` | terms that disqualify a report whatever its merit |
| `identification` | the alias or header the program asks the researcher to use |

Each row carries the policy's own sentence, the section it sits in, and where a
bullet sits under a lead-in ("To qualify for a reward ... you must:") the lead-in
too. A wrong match is one line in the config file.

## The four states

- **met**: the evidence in hand answers the condition, and the row names what
  answered it. A policy sentence never makes a row met.
- **unmet**: the evidence answers in the wrong direction. A working PoC is
  required and the report carries none.
- **not checkable**: the policy states it and nothing available can settle it:
  duplicate status, the triager's view of severity, authorship. Its own state,
  never a quiet pass.
- **not stated**: the policy is silent. Silence is neither permission nor a
  requirement, and it never clears a send.

### A condition scoped to a class of report

Some policies condition a requirement on a class of report. Vimeo's list closes
insecure SSL/TLS cipher reports "unless you have a working proof of concept -- and
not just a report from a scanner". The class is not in the sentence, so the gate
cannot say whether it applies to the report in hand: the row is `not checkable`,
not failed, and `engine/step_policy.py` carries that through as an unsettled
reading rather than an unmet one.

On the send path that is the whole answer: the report stays open with
`needs_decision: true`, `waits_for_answer: true` and `expires_at: null`. It asks
once, and it never becomes a send on its own.

The tool run against Vimeo is a different gate at a different moment. The same
policy forbids automated tools and scanners, so a run is refused before its first
request (`docs/STEP-POLICY.md`), and that refusal is a reading of a different
sentence. Neither answer covers the other: a Vimeo report that gets its one
question answered still stands on a program whose scans are refused, and a refused
scan says nothing about whether the report can be sent.

## Hard or preference

Read from the wording of the quoted sentence, then from the lead-in above a
bullet. `must`, `required`, `will be rejected`, `will not be eligible`, `no poc`,
`will be closed` are hard. `we prefer`, `please`, `encourage`, `helps`, `we ask
you` are preferences. A sentence carrying neither is a preference at most, which
is why Basecamp's "Reports of insecure SSL/TLS ciphers unless you have a working
proof of concept" is not read as a blanket requirement and Dyson's "Have a working
POC ..." bullet is.

## The verdict

- **block**: an unmet hard requirement, or a policy that could not be read.
- **warn**: an unmet preference, a condition that cannot be checked, a point the
  policy leaves silent, a truncated policy, a stale read, or a policy that changed
  since the scan.
- **clear**: every hard requirement met and nothing unreadable.

Where it sits: `engine/submission_blocker.py` (can this account submit at all),
then `engine/class_filter.py::submission_gate` (are the findings shown to be
outside the excluded classes), then this gate, then `engine/hackerone_submit.py`
(compose, dry run, one send, per-report approval). Each gate returns its own
reason and the screen shows all of them.

## The evidence bundle

The bundle describes the report as it stands, and it is the only route to `met`:

```json
{
  "bundle_read": true,
  "source": "the report as composed, and where it came from",
  "reproduction": {"ran": true, "steps": 4, "request": true, "response": true},
  "artifacts": ["description", "steps", "poc_code"],
  "authorship": "human_attested",
  "disclosure_planned": false,
  "severity_format": "cvss",
  "finding_class": "exported_component",
  "excluded_classes": ["subdomain_takeover"]
}
```

A field the bundle does not carry means the report does not carry it. An
`authorship` of `human_attested` is the author's claim, and the row says so: this
app cannot verify who wrote a report and never claims it did.

## The two boundaries around a person's answer

**The ask-once confirmation is internal.** It is a question the app puts to the
person who owns the send decision, about a claim the evidence cannot settle ("the
analysis, the testing and the words in this report are mine"). It is never a
question to the program, and no part of it reaches a submission: the program is
never told a condition was confirmed. Its answer covers the claim it was asked
about and the policy version read at the time, and `confirmation_valid` expires it
when either has moved, because an answer to a different question, or to a policy
that has since been rewritten, is not an answer to this one.

A confirmation covers what nothing could check: unsettled conditions, silent
policy points, unmet preferences. It never covers a hard requirement the evidence
failed. A person saying a PoC exists does not make one exist, and the gate keeps
that row unmet.

**The owner-decision path needs a record.** A hard requirement that the evidence
failed can still be sent over, and only by the owner, and only with a recorded
decision reference plus the report the decision covers. `owner_decision` refuses
to build one without both, and `send_decision` refuses to honour one without them:
a release with no record is not a decision, it is a way around the gate. The
decision does not rewrite the evidence either: the row stays unmet in the record,
and the send says who allowed it and under which reference.

## Running it

```
python3 scripts/submission_gate.py --handle dyson \
    --evidence tests/fixtures/submission/dyson-2026-12-24.json
```

It reads local files only and sends nothing. The Dyson run, against the report
submitted at 02:37 on 24 Dec 2026, comes back **block**, with `working_poc` unmet
and the policy's own sentence beside it. The same evidence against Cloudflare
comes back block for the same reason, and against Basecamp it comes back warn:
Basecamp's PoC sentence is a condition, not a requirement. A report that carries a
run reproduction clears the requirement and still warns, because the conditions
nothing can settle stay unsettled.

## What it does not do

It does not write the report, decide severity, or send. It keeps no standing
permission: the send stays per report, as `engine/hackerone_submit.py` already
works. It does not claim a condition is met from the policy text, and it does not
infer a rule from the absence of one.

## The decisions the design left open

Each is a constant in `submission_brief.DEFAULTS`, one line to flip:

1. `block_on_unmet_hard_requirement` (default `True`): an unmet hard requirement
   blocks the send rather than asking once more.
2. `separate_module` (default `True`): its own module beside `program_brief`, not
   a section inside it, so each card answers exactly one question.
3. `profile_submission_section` (default `False`): program profiles carry no
   submission section yet; keyword patterns answer for every program.
4. `poc_evidence_source` (default `run_record`): a PoC is checked against a
   reproduction that was run, never an attestation alone.
5. `store_verdict_in_history` (default `True`): `verdict_record()` returns the
   shape a run stores beside its `policy_ref` hash.
6. `severity_from_wording` (default `True`): hard-versus-preference is edited in
   `config/submission_brief.json`.
7. `authorship_answer` (default `per_report`): the automation clause gets a
   per-report answer, not a standing claim of human authorship.
