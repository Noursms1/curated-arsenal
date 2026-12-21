---
name: string-table
capability: Recover an obfuscated bundle's string table, the decoder that indexes it, and which entries the code reaches
tool: string_table_decode
order: 3
proves: exact-set equality with the table's ground truth, and a rotation differential that a pattern match cannot pass
why: grab's bundles are minified before they are anything else, and a bundle with a rotated string table is the case where grep finds hex escapes and reading the file finds nothing. It runs after sourcemap-recovery, because a map makes this unnecessary.
---

# String table

## What it answers

The strings an obfuscated bundle actually uses. obfuscator.io and its relatives
move every literal into an array, index it through a decoder function, and shift
the array at load time, so the literal at index 0 in the source is not the string
at index 0 when the code runs.

The tool reports the table as the runtime sees it, resolves every constant-indexed
call site to its string, and keeps three answers apart: entries a reference path
from module entry reaches, entries only dead code uses, and entries nothing uses at
all. Control bytes that decode to non-text are reported as non-text rather than
dropped, because a decoder that silently drops what it cannot read is a decoder
whose coverage number is a lie.

## Preconditions

- One obfuscated bundle on disk, saved from an in-scope host.
- If the table is rotated by a count the source does not state, that count has to
  come from somewhere: pass it, or the tool refuses. Reading an unstated rotation
  as zero is how a tool returns confident strings that are simply wrong.

## Commands

```sh
python data/scripts/string_table_decode.py --bundle SAMPLE --json
python data/scripts/string_table_decode.py --bundle SAMPLE --rotation 1
```

## The proving step

Three checks:

1. **Exact set.** The sample is built from a known list, so the recovered table is
   compared entry by entry with what was encoded. Not "contains the URL": the whole
   table, every index, including the one that is not text.
2. **The rotation is applied, not assumed.** The same sample is decoded with the
   real rotation and with zero. The answers must differ, and the test asserts both:
   with the right rotation the URL is at index 0 and reachable; with zero, index 0
   is control bytes and no endpoint is reachable. A tool that echoed the table would
   give the same answer twice.
3. **Reachability, again by reference chain.** The entry used by an exported
   function is reachable; the entry used only by a function nothing references is
   not; the entry used by nothing is in neither list.

Then the endpoints it produces go through the same last step as `bundle-endpoints`:
a control-path request on the host, by `surface_map`.

## The worked example

fixture: `re_fixtures.obfuscated_bundle()` and `re_fixtures.obfuscated_bundle(unreadable_rotation=True)`
command: `python data/scripts/string_table_decode.py --bundle SAMPLE --rotation 1 --json`
check: `tests/test_string_table_decode.py::test_the_table_is_recovered_exactly_and_the_rotation_changes_the_answer`

## Refusal classes

- `not_a_local_file` - a URL, or a path that is not a readable file.
- `no_string_table` - no top-level array of string literals; this is not a table-obfuscated bundle.
- `decoder_not_recovered` - the table was found and no function returns table[index], so the call sites cannot be resolved.
- `rotation_undetermined` - the table is rotated by a count the source does not state; pass it rather than reading it as zero.
- `too_large` - over 64 MB.
- `unreadable` - the file exists and could not be read.
