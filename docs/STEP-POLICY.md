# Every step, and the policy sentence that governs it

A hunt is a sequence of steps and a policy is a document. This is the layer that puts
the second on the first, at the moment of the step.

## The failure it exists for

On 2026-12-24 a hunt agent ran four programs before reading their automation sentences.
One of them - Vimeo - says:

> **DO NOT use automated tools or scanners.** Reports as such will be closed as N/A.

Ten GET requests went out before anyone read it. A reading attached to the *scan* does
not prevent that: the scan is the thing that had already started. The reading has to sit
on the step, before the step, every time.

## What a step is

The smallest unit the app starts or the user records, and it is one unit of work against
one program:

| kind | what it is |
| --- | --- |
| `tool_run` | one invocation of one registered tool, one argument set, one target |
| `recon_phase` | one phase of the Auto Recon chain (the enumeration, then each host scanned) |
| `request` | one request made by hand through the app, with no tool |
| `manual` | one action taken outside the app and recorded: a browser step, an account, a message |

Not one step per HTTP request: a tool run issues hundreds, and a record of every request
is a log rather than a record. Not one step per scan or per program either: that is the
granularity that failed, because four programs and ten requests fit inside one reading
nobody took.

## What every step carries

1. What the step is: kind, id, tool, target.
2. The sentence from the program's own policy that governs it, quoted verbatim.
3. A verdict: `permitted`, `forbidden` or `not_stated`.

Each step asks exactly one policy question - `automated_testing`, `request_rate`,
`testing_window`, `required_identification` - and the question decides which sentence
governs it. A traffic step also carries `conditions`: the rate, window and identification
sentences that bind it, quoted, when the policy states them. They do not change its
verdict; they travel with it, because a step permitted at 5 requests per second has to
say so on the step.

`not_stated` is not a permission. The step does not proceed on the app's authority: the
decision is the user's, made then, by pressing a control - and the record says so.

## Sending a report is a step too

`submit_report` asks the question `submission`. The conditions come from the same reader
as the rest of the card (`config/program_brief.json`, section `submission_conditions`):
proof of concept, reproducibility, evidence format, AI or automated authorship, disclosure,
first to report, duplicates, severity expectations, eligibility. Each carries its quoted
sentence and a `satisfied` of true, false or null - null is "this report cannot answer it",
which neither blocks nor counts as met. A condition that is false blocks the send, and the
sentence that blocked it is what the refusal shows.

The phrase sets are requirement-shaped on purpose: "unless you have a working proof of
concept" is an exclusion, not a requirement, and reading it as one would block a report for
meeting a condition the program never set.

`engine/hackerone_submit.submission_refusal` refuses on that reading when the report carries
one (`submission_step`), and falls back to the class gate alone when it does not - one
report, one verdict, and the older narrower check is named as narrower rather than presented
as the same thing.

## The approval control

`POST /api/step/approve` is the button behind that decision, and it holds five things:

1. It exists only for `not_stated`. A forbidden step is refused by it (409), because a
   stated prohibition is never approvable; a permitted step is refused too, because it
   needs no approval and must not be recorded as if it had.
2. It is bound to the person. `step_policy.approve` refuses an approver of `agent`,
   `automated` or `system`, and the record carries the approver's key label and account.
3. The record carries who approved, when, which program, which step (kind, id, tool,
   target) and the policy version read at that moment.
4. It is not a standing grant. `step_policy.approval_carries` refuses it for another
   step, and for the same step under a different policy version - so a policy that moved
   means the button is pressed again.
5. The step's row says `decision.approval == "human"`, so "he approved" and "nobody said
   anything" are never the same row. A run looks the approval up in the ledger by program,
   step and policy version; it is never read from the request body.

## The six inputs, and the rule about numbers

Each step also reports the six inputs it stands on, because a verdict is only as good as
them:

| input | what it answers |
| --- | --- |
| policy | which version of the policy (and its `created_at`), and the sentence for this step |
| scope | whether this target is verified against this program right now |
| identification | the required-headers state, including `policy_named_none` and `policy_read_unanswered` |
| limits | rate, daily quota remaining, concurrency |
| class | is this step's class mapped, and is it excluded for this program |
| automation | permitted, forbidden or not stated |

Every value carries its state: `live`, `cached` (with the time of the read), `unknown`
(with the reason), or `not_applicable` (with the reason). A number is not allowed to be
wider than its evidence, so nothing is shown as live unless it was established for this
step in this request; unknown never becomes zero, a default, or a blank that reads as
fine; and an input that does not apply says so instead of showing a placeholder. The
reading's `inputs_note` names the inputs it could not establish.

## One program, one version, one parse

- The verdict is computed per program. It is never inherited from another program, and a
  reading built for one program refuses to answer for another (`StepError`).
- A changed policy is a different version. When the deployment can read HackerOne's
  policy-versions list, the newest version's `created_at` names it; otherwise the SHA-256
  of the text does, and it changes exactly when the bytes do. A verdict is never served
  from a reading taken before a change.
- The card, the run gate, the submission gate and every step of one request stand on one
  `engine.policy_read.PolicyRead`: one text, one parse, one verdict per tool class.

## The doors, and how many are shut

`engine/step_doors.py` reads the app's own source and counts. A route is a door when its
body reaches a call that starts work (`_run_one`, `recon.run`, `pipeline.run`, `_validate`,
`runner.run_tool`); it is shut when the same body also takes a step reading.

The count is not written here, because a number in prose goes stale: `engine/step_doors.py`
prints it, and `tests/test_step_doors.py` asserts that every door is shut. Three doors -
`smart_scan`, `validate/run` and `validate/findings` - authorised the scope and never read
the automation sentence before this change; they now pass the same gate `run_tool` passes.

**The seventh door is inside the process.** The Auto Recon chain fetches the page, the
bundles and the route checks from inside the app, where no route sees it, and the only gate
on that path used to be the route's - so a program that forbids automated testing still
received the chain's page fetch. `engine/recon.py` now reads the program's own rule before
its first request to the program's host, refuses the page fetch, the endpoint extraction
(which would fetch the page itself) and the route checks, and records the sentence in the
report's `policy_gate`. `tests/test_recon_policy_gate.py` is the control: Vimeo, no
request to its host, the sentence in the report.

**The layer below the doors.** `engine/step_doors.py` also enumerates every module under
`engine/` that opens a connection itself, and classifies it four ways, each with its
evidence: `below_a_gated_door` (its chain from app.py passes a door helper, so the gate is
upstream), `platform_traffic` (every host it names is the platform's own API or the
deployment's state store), `not_reachable` (nothing in app.py or engine/ imports it, and
that absence is the evidence) and `untraced`. The test fails while anything is untraced.
The method and its two limits - an import is not a call, and a module loaded by name at
runtime is invisible - are in the module's docstring, so the count can be checked rather
than argued.

Named rather than assumed: the script paths outside the app (`scripts/`, `hunt-scripts/`)
that send requests themselves are listed as unverified. A static read of `app.py` cannot
say whether they read a policy. `tests/test_step_doors.py` fails when a new door appears
without a reading.

## Endpoints

- `POST /api/step/reading` - the citation for a step before it runs. No tool runs, no
  request goes to a program's host. A forbidden step returns the sentence that refused it
  and `may_run.run == false`; a `not_stated` one asks for the decision.
- `POST /api/step/approve` - the person's approval of one `not_stated` step, stored and
  bound to that step and policy version.
- `POST /api/step/record` - record a step taken by hand. The reading is computed here,
  never taken from the caller, and a step the policy does not settle needs the decision.
- `GET /api/steps?program=` - the ledger: every step with its verdict, quote and policy
  version.
- `GET /api/steps/export?program=` - the same as the markdown a report carries.
- `GET /api/steps/doors` - the door enumeration and the network-module classification, so
  the panel can show the count beside the step it is about to start.

## The read-only routes

`POST /api/step/reading` and `POST /api/step/approve` deliberately do **not** go through
the engagement store's authorisation. That authorisation applies the program's rule before
anything else, so it refuses a program that forbids automation - exactly the program whose
step has to be able to say why - and a silent one too. The two routes send nothing, so
there is nothing to authorise: the panel reports the scope as not checked for this step,
and the door that starts the step is where the scope and the program's rule are checked.
`tests/test_step_policy_routes.py` proves the answer for a forbidden program, a permitting
one and a silent one, through the routes.

## What this build does not do

- The panel renders the per-step reading (`window.arsenal.renderStep` in
  `static/js/arsenal-client.js`), and `GET /api/steps/doors` gives it the door count to
  show beside the step. What it does not yet do is call the reading itself from the
  run buttons: the panel is a renderer, and the run path is what records the step.
- The script paths outside the app are not covered.
- The ledger keeps the quote, the section and the version, not the policy text: the run
  history prunes policy text, so a citation that depended on it would rot.

## The fourth verdict: `unsettled` (24 Dec 2026)

A condition the policy states and the evidence cannot answer is neither a pass nor a refusal.
The decision, in the program owner's words: ask once before any send, and no answer means no
send. So the submission reading returns `unsettled` with the condition quoted, `may_run` sends
it to the approval branch like `not_stated`, `approve` accepts it on the same terms (the person,
one step, one policy version), and the send path refuses with `needs_decision`, `waits_for_answer`
and `expires_at: null`. There is no timeout and no default: an unanswered condition stays open
and visible in the run record, and if the report is sent later it is the approval found then
that carries it. Silence on our side is not permission, the same rule this module applies to a
policy's silence.

### The answer is bound to the claim and the version

An `unsettled` answer covers one claim at one policy version. The claim is recorded on the
approval as `claim_of(reading)`: the unanswered conditions with their sentences, plus the
verdict, the program and the quoted sentence, digested with sha256. `approval_expiry` names why
a recorded answer no longer covers a reading - `claim_changed`, `policy_version_changed`,
`step_changed`, `program_changed`, `claim_not_recorded`, `no_approval` - and `may_run` returns
that reason as `approval_expired` instead of a generic "does not carry". A reading that carries
no policy version can never be covered by an answer: a citation that does not say which version
it was read against is not sufficient.
