# String Table Decode

Recovers an obfuscated bundle's string table, the decoder that indexes it and the rotation applied at load time, then resolves every constant-indexed call site to the string the runtime would get and marks each entry reachable, unreachable or unreferenced.

- **Group:** `bundle_analysis`
- **Verified:** no network - reads a file it is given
- **Checked:** 2026-12-21 against the constructed obfuscated sample in `tests/re_fixtures.py`
- **Example:** `python string_table_decode.py --bundle obf.js --rotation 1 --json`
- **Merge state:** canonical

## What it was checked against

An obfuscator.io-shaped bundle: a hex-escaped table, a decoder that returns
`table[index]`, a rotation IIFE, two constant call sites and one entry nothing
uses. The test asserts the whole table entry by entry, then decodes the same file
with rotation 0 and asserts a different answer - the differential that proves the
rotation is applied rather than echoed. A third fixture passes the rotation as an
identifier, and the tool must refuse with `rotation_undetermined`.

## Declared limits

Zero network requests. One table per bundle, the first top-level string array;
a bundle with several is reported as the first one only. A call site that indexes
with an expression rather than a constant is counted as unresolved and the
reachable set is reported as a floor. Non-text entries are reported as non-text,
never dropped, so the coverage number cannot flatter the tool.

## Where it can mislead

A decoder that does more than index - arithmetic, a second table, a per-character
transform - is not modelled, and the tool says `decoder_not_recovered` rather than
returning the raw table as if it were the strings. The rotation count read from the
IIFE's argument is what the source says, not what the code does after a partial
run: a table rotated conditionally is a case for `--rotation` from a reader, and
the report names which source the number came from.
