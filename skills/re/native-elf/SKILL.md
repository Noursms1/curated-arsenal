---
name: native-elf
capability: Read an Android native binary's exports, imports, strings and hardening without running it
tool: elf_surface
order: 4
proves: ground-truth equality against a binary written byte by byte, plus a hardening differential between two builds of the same layout
why: APK intake already exists as four proven prerequisites, so the native half of an APK is the next thing the hunt can use. No emulator, no device, no decompiler: the ELF headers carry the answer.
---

# Native ELF surface

## What it answers

What a `lib/<abi>/lib*.so` from an APK exposes: the JNI entry points the Java side
can call, the imported functions that decide what a bug in the surrounding code can
reach, the strings it carries with the section and offset of each, and whether the
build is hardened (PIE, NX, stack canary, full RELRO, BIND_NOW).

That list is what a review needs before anything is executed. It is also what
decides whether a dynamic step is worth asking for at all: a binary with no
exported surface and no string of interest does not justify standing up an
environment.

## Preconditions

- The `.so` file on disk, taken out of an APK that recon already received. The APK
  is not unpacked here: this tool reads one ELF file it is given.
- No runtime, no device, no network. The declared APK execution environment stays
  deferred; this skill is the static half that does not need it.

## Commands

```sh
python data/scripts/elf_surface.py --binary SAMPLE --json
python data/scripts/elf_surface.py --binary lib/arm64-v8a/libnative.so
```

## The proving step

Two checks, and the second is the one that makes the first trustworthy:

1. **Ground truth.** The sample is an ELF written field by field in
   `tests/re_fixtures.py`, so the symbol table, the imports, the strings and the
   hardening flags are known because the builder put them there. The test asserts
   the exact sets: every export, every import, the one JNI name, the four strings
   with their section, and each hardening flag.
2. **Differential.** The same builder produces an unhardened build of the same
   layout: `ET_EXEC` instead of `ET_DYN`, an executable stack, no canary import, no
   `DT_FLAGS`, no `PT_GNU_RELRO`. The tool must report all five as absent on that
   build. A parser that printed a default answer would return the same five on both.

The layout itself is checked against an independent parser during review
(`readelf -h -l -S --dyn-syms`), not in the suite: a test that only asks the tool
whether the tool is right is a check comparing a thing to itself.

## The worked example

fixture: `re_fixtures.build_elf()` and `re_fixtures.build_elf(pie=False, nx=False, canary=False, bind_now=False, relro=False)`
command: `python data/scripts/elf_surface.py --binary SAMPLE --json`
check: `tests/test_elf_surface.py::test_the_symbols_strings_and_hardening_are_what_the_builder_put_there`

## Refusal classes

- `not_a_local_file` - a URL, or a path that is not a readable file.
- `not_an_elf` - the file does not start with the ELF magic.
- `truncated` - the header, the section table, the load commands or the symbol table ends past the end of the file.
- `unsupported_class` - neither 32- nor 64-bit, or an unknown byte order.
- `unreadable` - the file exists and could not be read.

A binary with no symbol table is not refused: it is reported with
`unrecovered` set, because the strings and the hardening flags were still read from
the headers and saying "no exports" would be a claim the file cannot support.
