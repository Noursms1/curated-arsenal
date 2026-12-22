# Refusals: what we could not determine, and the record of each one

A refusal is the most perishable thing this catalogue produces. The night it
happens the reason is exact: a sentence, the heading it sits under, the two
readings, the line that decided. A week later the same refusal is remembered as
"a conservative gate", which is not a record. It cannot be checked, argued with,
or opened when the program answers.

So each refusal is a file, and `/refusals` shows them.

## The record

One file per case under `data/refusals/`, loaded and checked by
`engine/refusals.py`. Each one carries:

- the clause, quoted verbatim, with the heading it sits under in the program's
  own policy, or a statement that the policy is silent;
- both branches of the interpretation, stated fairly, one permitting and one
  refusing a run;
- the ruling the gate reached, in the sentence the product uses;
- the condition that would open it;
- the code line that refused, with the symbol it lives in;
- the test that refused, or the test that would pin the fix;
- the commit that carries the profile or the rule.

The loader checks the record against the repository rather than trusting it: the
quote has to be in the saved policy, under the heading the record names; the
code line has to be inside the symbol it names; the test has to exist; the
commit has to be in the history. `tests/test_refusals.py` runs those checks, so
a record that has drifted fails the build instead of reading as a check.

## The rules the wording follows

- **A program is named only if it is public.** `public` must be true, and a
  record that is not public is not loaded at all.
- **The sentence is "we could not determine permission".** Never "the program is
  wrong": the failure being recorded is ours, and the record names the line
  where it happened.
- **A record is not a vulnerability report.** These are readings of a program's
  rules about tooling. Nothing here carries a host, a path, a request or a
  response, and the page says so before the first case.

## The coverage number

The page also states how many live tools keep the counter that makes a run's
request count real, and how many never call it. That number is computed by
`engine/tally.py` from the registry and the scripts (`counter_tools` and
`live_tools_without_counter`), never typed into the page.

Two things follow. The page answers for its own number, because a test fails
when the page and the registry disagree. And fixing a tool that does not count
shows up as a change to a number a reader can see, rather than as internal work
nobody can audit.

## The page

`/refusals` has no key, no login and no account. Free refusal is the
advertisement; the audit record, team profiles and agent wiring are what the
paid plan is for.
