# Mach-O Surface

Reads an iOS binary's surface without a device: Objective-C classes and selectors, linked dylibs, exported symbols, strings with their section and offset, code signature and PIE.

- **Group:** `binary_analysis`
- **Verified:** no network - reads one local file; nothing is executed
- **Checked:** 2026-12-21 against the constructed Mach-O in `tests/re_fixtures.py`
- **Example:** `python macho_surface.py --binary Payload/App.app/App --json`
- **Merge state:** canonical

## What it was checked against

An arm64 executable written field by field: one `__TEXT` segment with four
sections (`__text`, `__cstring`, `__objc_classname`, `__objc_methname`), two
`LC_LOAD_DYLIB` commands, an `LC_SYMTAB` with two external symbols, an
`LC_CODE_SIGNATURE` and the `MH_PIE` flag. The test asserts the class, the two
selectors, the two dylibs, the two strings and both flags. A file truncated inside
its load commands must be refused as `truncated`, and a fat header as `fat_binary`.

## Declared limits

One thin binary. Fat binaries are refused with the architecture count, because
reading the first slice as the app describes one architecture as if it were the
whole. 32- and 64-bit, both byte orders. No device, no jailbreak, no disassembler,
no network.

## Where it can mislead

A Swift binary carries its class names in a different section, so `classes` is empty
for a Swift app even though it has classes; the tool says so in `unrecovered`
rather than leaving an empty list to be read as "no classes". Selectors name a
surface, not a vulnerability: `requestWithURL:completion:` says the app makes
requests, and what it does with the response is a source-level question.
