# ELF Surface

Reads an Android native binary's surface without running it: exported symbols with the JNI entry points named separately, imported functions with the dangerous ones called out, strings with their section and offset, and the hardening flags.

- **Group:** `binary_analysis`
- **Verified:** no network - reads one local file; nothing is executed
- **Checked:** 2026-12-21 against the constructed ELF in `tests/re_fixtures.py`, and against `readelf` during review
- **Example:** `python elf_surface.py --binary lib/arm64-v8a/libnative.so --json`
- **Merge state:** canonical

## What it was checked against

An AArch64 shared object written field by field: a `.dynsym` with four imports
(one of them `__stack_chk_fail`), two function exports and one object export, four
strings in `.rodata`, a `DT_NEEDED`, `DT_FLAGS` with `DF_BIND_NOW`, a `PT_GNU_RELRO`
and a non-executable `PT_GNU_STACK`. The test asserts each set exactly. The same
builder then produces an unhardened build - `ET_EXEC`, executable stack, no canary
import, no `DT_FLAGS`, no `RELRO` - and the tool must report all five absent, which
a parser printing defaults cannot do.

## Declared limits

Zero network requests, one local file, nothing executed: the declared APK execution
environment stays deferred and this tool is the static half that does not need it.
32- and 64-bit, both byte orders. A binary whose section table was stripped is read
through its load segments for strings, and reported with `unrecovered` set because
its exports are unknown.

## Where it can mislead

A string in `.rodata` is not a string the code uses: this tool reports what the
binary carries, and `bundle_extract`'s reference walk is what separates carried from
reached. The dangerous-import list is a reading aid, not a finding - `system` in a
binary is ordinary, and what matters is the argument a caller gives it, which is a
question for the decompiler this layer does not include.
