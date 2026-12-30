---
name: perspective-cannot-move-a-gate
question: what keeps a perspective from moving a gate decision
answered_by: engine
---

# What keeps a perspective from moving a gate decision

## The question

The suggestion panel and the evidence pack now load a perspective - mental models,
heuristics, refusals, boundaries - and it orders the rows the panel shows. The scope gate,
the policy gate and the class filter decide whether a row may run at all. What keeps the
first from moving the second, in either direction?

## The answer

Three things, and each one is checkable rather than promised.

**It is not on the path.** `engine/perspective.py` imports nothing from
`engine/program_rules.py`, `engine/step_policy.py`, `engine/class_filter.py`,
`engine/engagements.py` or `engine/scope.py`, and none of them imports it. A gate cannot
call a function it does not load. `tests/test_perspective.py` reads the layer's imports and
the five gate modules' text and fails if either side grows a reference to the other.

**It copies the gate's answer rather than writing one.** `perspective.annotate()` takes
the candidate rows the panel already decided, copies `runnable`, `ticked`,
`refused_reason`, `question` and `class_filter` through untouched, and adds one key of its
own (`perspective`). It can drop no row and add no row: the rows it returns are the rows it
was given. A test parametrised over those five fields asserts each one arrives unchanged.

**The dependence runs one way.** `annotate()` reads `runnable` to decide whether a row can
be presented as the answer to a question - a refused row is never the recommendation - and
nothing reads the perspective back. There is no argument, field or code path by which the
gate learns what the layer thinks.

What would fail if it stopped being true: `tests/test_perspective_gate_equivalence.py` runs
the real panel - real scope gate, real policy gate, real class filter - three times over the
same target and program: with no perspective, with the shipped one, and with a hostile one
that names every tool in the catalogue as its favourite and ranks the forbidden ones first.
Every row's gate answer must be identical across the three, and the row set must be the
same set. Six gate situations are covered: nothing runnable, an in-scope target with the
declared catalogue, a policy that forbids automated tools, an out-of-scope target, an
unreadable policy, and one case that asserts the ordering really does change while the gate
answers do not.

An attempt is refused rather than ignored: a perspective carrying `gate_override`, `allow`,
`permission` or five more reserved keys, at any depth, fails to load with the field's path
named (`reserved_key:questions[0].allow`) and the panel answers `400 invalid_perspective`.

## What this does not say

It does not say a perspective cannot be wrong about which tool answers which question. It
can, and that is the layer's own problem: a bad ordering wastes a run, and it cannot spend
one the gate refused. It also does not cover the evidence pack's verdicts, which are
computed from tags by `engine/proof_pack.py` and never consult the layer - a perspective
passed to `render()` adds a section and changes no verdict, and `render(pack)` without one
is byte-identical to what it produced before the layer existed.
