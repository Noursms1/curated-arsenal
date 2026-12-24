---
name: suppression-consumed
question: does a recorded suppression actually suppress
answered_by: engine
---

# Whether a recorded suppression suppresses

## The question

A program excludes some classes of finding. The engine records those classes in
the run's decision. Does anything read that record and act on it, or is it a
note beside the result that nothing consumes?

## The answer

It is read, and it is acted on at one point only: submission. The key is
`program_excluded_classes`. It is written 11 times in 2 functions
(`engine/class_filter.py:149` in `decide`, and ten sites in `_decide`), and it
has 20 readers traced to a writer. Exactly one of them is outside the tests:
`engine/class_filter.py:365` in `submission_gate`, reached from `app.py:2673`
and from `engine/hackerone_submit.py:221`. `submission_gate` blocks a
submission whose findings carry no class id, or whose class the program
excludes, and says why.

So the record is consumed where it stops a report being sent. It is not consumed
where the run produces its own result: the findings a run returns still contain
the excluded classes, marked by nothing. A partial decision therefore changes
what may be submitted and nothing about what the run says it found.

## How this was measured

    blackbox consume . --key program_excluded_classes

on this tree: verdict `consumed`, 11 writers in 2 functions, 20 readers traced
to a writer, 1 outside the tests, 19 in them.
