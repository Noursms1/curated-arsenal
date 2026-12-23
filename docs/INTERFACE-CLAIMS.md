# Interface claims: every number the tool pages show, and what is behind it

<!-- generated from data/interface_claims.json by hunt-scripts/interface_claims_register.py --doc; do not edit by hand -->

The tool pages draw an Accuracy / Coverage / Ease of Use / Speed / Stealth radar
and order the listing by a confidence score. Neither number was measured. This
page is the inventory of them: which records carry which number, what that number
would need to be legitimate, and which of the four states it is in today.

## The four states

- **computed** - produced from rows in this repository, with the computation named and resolvable in the tree
- **decision** - chosen by a person, with where it was decided, who, and when
- **quote** - taken from outside, with its source and the date it was read
- **none** - falls in none of the three today. Allowed only in the inventory, with the date it was frozen and a sentence saying what would make it legitimate; a new number cannot arrive this way

**`none` is an answer, not a label.** It says the number falls in none of the
three provenances today, and it is where most of this inventory sits. Nothing
here is labelled to make a build go green: the check refuses a `computed` state
the tree does not back, and a number that arrives tomorrow cannot come in as
`none` at all.

## Today, counted

| state | numbers |
| --- | --- |
| computed | 69 |
| decision | 0 |
| quote | 0 |
| none | 276 |

A record can carry two numbers - a vector and a score - so this column counts
numbers, not records.

## The inventory: the metrics vector

Where it shows: the radar chart on every tool page (templates/tool_detail.html).

170 records carry a vector, in 20 distinct values; the largest single value covers
143 of them.

What would make any of these legitimate: a measurement - a control per tool family, recall and precision on a fixture, mapped to these five axes - or a recorded decision naming who set it and when, or a quote with its source and the date it was read, or removal from the page.

| vector | records | state |
| --- | --- | --- |
| Accuracy 7 / Coverage 7 / Ease of Use 8 / Speed 8 / Stealth 8 | 143 | none |
| Accuracy 7 / Coverage 7 / Ease of Use 7 / Speed 7 / Stealth 7 | 3 | none |
| Accuracy 8 / Coverage 6 / Ease of Use 8 / Speed 9 / Stealth 10 | 3 | none |
| Accuracy 8 / Coverage 5 / Ease of Use 9 / Speed 9 / Stealth 9 | 2 | none |
| Accuracy 8 / Coverage 6 / Ease of Use 9 / Speed 9 / Stealth 10 | 2 | none |
| Accuracy 8 / Coverage 7 / Ease of Use 9 / Speed 9 / Stealth 10 | 2 | none |
| Accuracy 8 / Coverage 8 / Ease of Use 8 / Speed 8 / Stealth 10 | 2 | none |
| Accuracy 6 / Coverage 6 / Ease of Use 6 / Speed 6 / Stealth 10 | 1 | none |
| Accuracy 7 / Coverage 6 / Ease of Use 6 / Speed 8 / Stealth 10 | 1 | none |
| Accuracy 7 / Coverage 6 / Ease of Use 7 / Speed 8 / Stealth 10 | 1 | none |
| Accuracy 7 / Coverage 6 / Ease of Use 8 / Speed 9 / Stealth 9 | 1 | none |
| Accuracy 7 / Coverage 6 / Ease of Use 9 / Speed 7 / Stealth 9 | 1 | none |
| Accuracy 7 / Coverage 7 / Ease of Use 7 / Speed 7 / Stealth 8 | 1 | none |
| Accuracy 7 / Coverage 8 / Ease of Use 7 / Speed 8 / Stealth 3 | 1 | none |
| Accuracy 8 / Coverage 6 / Ease of Use 8 / Speed 8 / Stealth 9 | 1 | none |
| Accuracy 8 / Coverage 7 / Ease of Use 6 / Speed 6 / Stealth 9 | 1 | none |
| Accuracy 8 / Coverage 7 / Ease of Use 8 / Speed 9 / Stealth 10 | 1 | none |
| Accuracy 8 / Coverage 8 / Ease of Use 7 / Speed 8 / Stealth 10 | 1 | none |
| Accuracy 8 / Coverage 8 / Ease of Use 8 / Speed 7 / Stealth 10 | 1 | none |
| Accuracy 9 / Coverage 7 / Ease of Use 8 / Speed 8 / Stealth 10 | 1 | none |

## The inventory: the confidence score

Where it shows: nowhere on a page, and it does not order the tool listing: that list is in registry order. The only place the score acts is app.py's _group_canonical, which picks the canonical tool in a group by it. The workbench says so above its tool list..

175 records carry a score. 69 of them sit at the review-file default, which is
`computed` from a fact in the tree (90 when `data/reviews/<id>.md` exists, 50 when
it does not) and is not a measurement of the tool. The other 106 state a value that
formula does not produce, in 8 distinct values:

What would make any of these legitimate: a measurement of confidence, or a recorded decision naming who set it and when, or a quote with its source and the date it was read, or removal from the page. The review file's existence is not a measurement of it.

| value | records | state |
| --- | --- | --- |
| 88 | 48 | none |
| 95 | 37 | none |
| 80 | 12 | none |
| 84 | 3 | none |
| 82 | 2 | none |
| 85 | 2 | none |
| 50 | 1 | none |
| 75 | 1 | none |

## The registry rule: what it refuses, and what it does not

This is a registry, not a gate. It is green while 276 numbers sit at `none`,
because those are the debt that already exists and a build cannot be red for
history. What it refuses is a number that arrives without provenance.

- A record carrying a number no group covers is refused: exit 1.
- A group whose `computed` state names nothing in the tree is refused, and so is
  a hand-set score sitting in a group that says it is computed.
- A group's stated count that the registry does not have is refused.
- A new number cannot arrive as `none`: that state belongs to the debt recorded
  here, with the date it was frozen, and the next number comes in with one of the
  three provenances or not at all.

The declared limit: `computed` is resolved, not re-run. The check proves the named
computation exists in the tree; it does not recompute the number and compare.

## Where the 276 are visible

A reader sees the debt where the number is, not only here: the tool page prints
'Not measured. These five numbers come from this tool's record, not from a test'
under the radar, driven by this file (`metrics_unproven` in app.py, shown while the
vector's group says `none`). The 106 scores that are not the review-file formula
order the listing and are not printed on a page; their debt is stated here, with
the value, the count and what each would need.

