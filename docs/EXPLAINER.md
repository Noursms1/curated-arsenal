# The pack as one portable file

A customer sends a build; Arsenal answers with verdicts. Those verdicts already exist
in a pack (`engine/proof_pack.py`, `docs/PROOF-PACK.md`). This page is the pack as a
reader outside Arsenal meets it: one HTML file, opened offline, that answers first and
then shows its work.

`engine/explainer.py` builds it, `scripts/explain_pack.py` writes it, and
`tests/test_explainer.py` holds every rule on this page. The committed sample is
`cases/proof-pack-sample/out/proof-pack-pp-northwind-tickets-4-2-1.html`, generated
from the committed pack and checked in CI beside it.

    python3 scripts/explain_pack.py --pack cases/proof-pack-sample/out/proof-pack.json
    python3 scripts/explain_pack.py --pack <pack.json> --out <file.html>
    python3 scripts/explain_pack.py --pack <pack.json> --check

## The contract, and why it is four keys

    answer        the pack's verdicts, before anything else in the file
    panels        one per claim: statement, verdict, reason, chain, diagram
    sources       every cited item, numbered, with its tag and its locator
    diagram_type  sequence for a caller path, dataflow for a derivation, none for neither

These four are the first gate. Anything that renders a pack later is built on them,
and a later need that conflicts with one of them is surfaced and decided rather than
quietly resolved by the implementation. `explain()` returns them at the top of its
object, and the rendered file presents them in that order: the answer box first, the
panels, then the sources.

Nothing in the file is authored. The verdicts, the weakest tag, the reason and the
counts all come from the pack, which computes them from tags. The explainer chooses
the order and the words around them, and it refuses rather than inventing.

## What it refuses

- A pack `proof_pack.validate()` refuses is not explained: the problems are printed
  and no file is written.
- The `render()` refusal is called, not restated. A finding whose verdict is
  `supported` while its chain carries a link that cannot carry it does not reach a
  reader as supported here either, and the refusal names the link.
- The answer sentence is checked against the pack's own assurance-word rule. An
  answer that says an app is secure, safe, certified, or that a report will be paid,
  is refused rather than printed.

## Every connection carries a citation

Each chain item in a panel shows the link id, the tag it earned, what it shows, and a
superscript number. That number is a source in the list at the end, with the tag, the
place it came from, the locator, and the hash where there is one. A source that no
panel cites does not exist, and a connection without a number cannot be rendered: the
tests assert both directions.

## The weakest link is a node

The prose reason names the link that decided a claim. The diagram is the same fact in
a form a reader can check: the chain as boxes, and the weakest link filled and
labelled. A claim that is `supported` has no weak link, so nothing is filled.

`diagram_type` is `sequence` when the claim is about a caller or carries reproduction
steps, and `dataflow` otherwise. In a dataflow diagram the edges come from each item's
own `inputs` when the pack records them, and the file says which basis it used: a
chain drawn in order is not the same claim as a chain drawn from inputs, and the file
does not let the two look alike.

## Ids, gaps, and links named but not in the chain

Link ids belong to the pack, not to a claim: `L1` to `L13` is one pool, and a claim's
critical chain is a subset of it. A diagram therefore shows `L1, L2, L4, L6` without
anything being missing, and the caption says so rather than leaving a reader to guess.

A reason can also name a link that is not in the claim's chain at all. The sample's
second panel says "the value is a compiled constant (L3)" while its chain is the eight
links that decide the claim. That id is not dropped and it is not silently promoted
into the chain: it is numbered in the sources like everything else, drawn as a dashed
box in its own row labelled "named in the text", and listed under the reason with its
citation. A reader who follows an id out of the prose always lands somewhere, and the
page never invents a position for a link the claim does not depend on.

## It loads nothing

No stylesheet link, no script, no image, no font, no `@import`, no `url(...)`. The
style is inline, the diagrams are inline SVG, and the renderer refuses to emit a file
that contains any of those. The one limit: a URL inside a quoted locator stays plain
text, deliberately not a link, so a reader cannot be sent somewhere by a document that
claims to be self-contained.

## What the file says it does not do

Every file carries the limits, not a link to them: the four things the pack does not
say (`proof_pack.NOT_SAID`), the gaps with whose they are and what would settle each,
and the sentence that a passing build proves the locations it cites and nothing about
execution, completeness, or how the application behaves.

## What this does not do

- No JavaScript. The file is inert: it cannot filter, sort, or expand. That is a
  deliberate cost of opening anywhere.
- No layout engine and no export pipeline. A reader prints to PDF from the browser;
  Arsenal does not render PNG, SVG or PPTX.
- No Arabic layout. The file is `lang="en"` with no right-to-left layout, so an Arabic
  pack is work rather than a setting.
- No model-authored input. The explainer reads a pack; it never writes one, and a
  caller cannot hand it a verdict, because the pack refuses one too.
