---
name: step-states
question: What is the difference between a source that answered with nothing and a step whose sources did not all answer?
answered_by: engine
---

# Step states

A source that answered with nothing is `empty`: the provider replied and the
answer was that there is nothing for this target. A step whose sources did not
all answer is not empty. `engine.sources.states.rollup` keeps the two apart, and
`engine.sources.endpoints` records `cannot_determine` when no host was found and
a source it reads never answered, naming the sources in the sentence.

This record is a fixture for the gate's proof pull request. It exists so the
check can be shown passing on a real record committed in this repository; the
pull request that carries it is closed rather than merged, so no claim of an
engine answer enters `main` before the engine has given one.
