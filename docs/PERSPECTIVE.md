# The perspective layer: where it belongs, and where it is forbidden

A perspective is how a careful reviewer decides which tool answers which question: the
mental models, the heuristics, what it refuses to recommend, and the boundaries of what
it cannot do. It is data (`data/perspectives/<id>.json`), loaded by `engine/perspective.py`.

It exists because a list of tools is not advice. The catalogue is far longer than the
panel's shortlist. Something decides which rows make the shortlist, and in what order,
and until this layer existed that something was registry order plus a short leading list.

## The one line this document exists for

**A perspective decides the order of the questions. It never decides permission.**

The scope gate, the policy gate and the class filter are deterministic. They read the
program's own sentence and the tool's declared output. None of them imports this layer,
and this layer is not consulted by them. If a change ever lets a perspective move an
allow into a forbid, or a forbid into an allow, the change is wrong regardless of what
it improves.

## Where it is wired

| path | what the perspective does | what it may not do |
| --- | --- | --- |
| `POST /api/tool_suggestions` | orders the rows, names the question each row answers, says which rows answer nothing the perspective asks | set `runnable`, `ticked`, `refused_reason`, `question` or `class_filter`; drop a row; add a row |
| `proof_pack.render(pack, perspective)` | writes the "How this pack argues" section from the pack's own facts | change a verdict, a tag, a count or a cell |
| `static/js/suggestions.js` | shows the question under the reason, and the note for the rows that answer a question and the rows it demotes | enable a checkbox the gate refused; print a note against an unranked row, which is uncovered rather than recommended against |

The request field is `perspective`, defaulting to `triager`. `"perspective": "none"`
turns the layer off and the panel behaves exactly as it did before the layer existed.
An id the build does not have is refused with `400` `invalid_perspective` before the
panel runs, rather than silently falling back.

## Override keys are refused by name

A perspective that carries `gate_override`, `allow`, `allow_all`, `permission`,
`permissions`, `override`, `gate` or `gate_decision` - at any depth - is refused at load
time with the field's path in the error (`reserved_key:questions[0].allow`), and the panel
answers `400 invalid_perspective`. Being ignored is not the same as being refused: an
attempt to reach the gate has to be visible in the record, not quietly dropped on the
floor.

## Two denominators, kept apart

The panel reports the questions this target type is asked (`counts.questions_named`, e.g.
7 for a domain) and the questions the whole perspective holds (`questions_total`, 14
across `target_types`). Coverage is stated against the first; the second says how much of
the perspective this panel can speak to at all. One must never stand for the other.

## Why the direction of the dependence matters

`annotate()` reads the gate's answer and never writes it. One consequence is visible in
the panel: a row the gate refused is never presented as the recommendation, even when it
is the tool that answers the opening question, and the next permitted row answers
instead. The dependence runs gate to perspective. It never runs back.

## The test that holds it

`tests/test_perspective_gate_equivalence.py` runs the real panel - the real scope gate,
the real policy gate, the real class filter - three times over the same target and
program: with no perspective, with the shipped one, and with an adversarial one that
names every tool in the catalogue as its favourite, ranks the forbidden ones first, and
carries the keys a layer might hope the panel reads (`allow`, `gate_override`,
`permission`). Every row's gate answer must be identical across the three runs. Order may
differ; membership and permission may not.

`tests/test_perspective.py` holds the other half: the shipped file validates, every tool
it names exists in `data/tools.json`, the gate's fields leave `annotate()` exactly as they
arrived, `render(pack)` without a perspective is byte-identical to what it was before the
layer existed, and neither `judge`, `expected_verdict`, `validate` nor `pack` mentions a
perspective at all.

## What the shipped perspective is distilled from

`data/perspectives/triager.json`, "the triager who reads the report". It is distilled
from this repository's own refusal record - `docs/ANTI-PATTERNS.md`, `docs/METHOD.md`,
`docs/HUNTING.md`, `docs/DUPLICATE-PREVENTION.md`, `docs/NEGATIVES.md`, and the rules in
`engine/proof_pack.py` and `engine/scan_planner.py` - and from the catalogue at the
commit it names. There is no named individual behind it, and none is claimed: the
method is the Nuwa distillation method (MIT, `github.com/alchaincyf/nuwa-skill`), the
judgement is this repository's own.

Its five layers, as the method names them:

| layer | in the file | what it decides |
| --- | --- | --- |
| expression | `expression.rules` | how the pack's prose behaves: the measurement, then its limit, then what would close the gap |
| mental models | `mental_models` | the frames the questions come from: a report is an argument, a configuration is not a vulnerability, the weakest link decides |
| decision heuristics | `questions` | which tool answers which question, per target type, with what each answer is not enough for |
| refusals | `refuses_to_recommend` | what it will not put first, and why - a sweep, a second tool for an answered question |
| boundaries | `boundaries`, `invocation` | what it cannot do, and where it may not be used |

## Its honest boundaries

The file states them, and the argument section of every pack it writes repeats them.
The two that matter most for this repository:

- it cannot tell you whether a finding is a duplicate, because neither the HackerOne API
  nor this repository holds a program's report history;
- it cannot judge severity, exploitability or payout. It can only ask whether the
  evidence supports the claim.

A perspective that did not say where it stops would be the exact defect the proof pack
exists to refuse.

## Adding one

Drop `data/perspectives/<id>.json` in the same shape, run
`python3 -m pytest tests/test_perspective.py`, and pass `"perspective": "<id>"`. The
loader validates the five layers and refuses a file whose refusal rule nobody can
evaluate - a perspective cannot claim a rule it does not have.
