# Bundle Extract

Recovers the endpoints a compiled JavaScript bundle reaches, with the reference chain from module entry to each call site and the byte offset of every literal.

- **Group:** `bundle_analysis`
- **Verified:** no network - reads a file it is given; a 543-byte sample and a 64 MB cap
- **Checked:** 2026-12-21 against the constructed sample in `tests/re_fixtures.py`
- **Example:** `python bundle_extract.py --bundle app.js --json`
- **Merge state:** canonical

## What it was checked against

A bundle written for the controls: four endpoints a reference path reaches, one
literal behind a function nothing references, one URL inside a comment, one
template literal and one concatenation. The test asserts the exact reachable set,
the exact unreachable set, the chain for the deep one, and that every reported
offset holds the literal it claims. A second build of the same sample adds one
endpoint behind an exported function, and the diff mode must report exactly that
one as added.

## Declared limits

Zero network requests: the tool reads a file it is given, and a URL argument is
refused rather than fetched. Reachability is a static reference walk, not an
execution trace - "reachable" means a reference path from module entry exists, not
that a browser would take it on any particular page. A bundle that builds its
strings in a table is reported as incomplete, because the literals it writes
plainly are not the whole set.

## Where it can mislead

A minified bundle that aliases functions through object properties this walk does
not model will report fewer reachable endpoints than the application has. That is
the honest direction to be wrong in - a floor, not a ceiling - but a reader should
treat a low count as a question about the bundle's shape, not as an answer about
the host. The last step is always a control-path request on the host; reachability
in a file is not reachability on a server.
