# APK Code Index

Inventories the code an APK carries without installing, running or decompiling it: every class a DEX defines, every type it references, every method it declares, every method it only calls, the whole string pool and the strings that are endpoints, each item with its DEX and the table index or file offset it sits at. Reads a local APK, needs no network, Android SDK or device, and writes nothing but the document it is asked for.

- **Group:** `build_audit`
- **Verified:** works - ran against a synthetic APK built in `scripts/verify_tools.py`
- **Checked:** 2026-12-31 by `scripts/verify_tools.py` against a local target
- **Example:** `python apk_code_index.py --apk sample.apk --json`
- **Merge state:** canonical

## What it was checked against

Nothing outside this machine. The tests build the fixtures byte by byte in
`tests/apk_code_index_fixtures.py` - a three-DEX APK, four corruptions of one
DEX, an item ending on the file's last byte and the same item one byte past it -
so every count asserted is a count the builder wrote. The verifier runs the tool
once against the same synthetic APK the other APK tools are verified against.

## Why the denominators are separate

"4,000 classes" is three different numbers depending on what is counted: classes
the DEX defines (`class_defs`), types the DEX references (`type_ids`), and strings
that look like class names. The same holds for methods (`class_data` against
`method_ids`) and for strings (the whole pool against the strings classified as
endpoints). The report prints each count beside the table it came from and never
adds them up: `combined_ratio.stated` is false, and no percentage is printed
anywhere. A single number across those categories would be arithmetic on
different things.

## What it refuses

`not_a_local_file`, `not_an_apk`, `too_large` (over 512 MiB), `too_many_dex`
(over 64 DEX files), `dex_malformed` (a header, table, class_data or instruction
boundary that does not walk - the package is refused with the DEX named rather
than reported over the files that happened to parse), `unreadable`,
`hermes_deferred`, and `invalid_limit` (a caller asking for a ceiling above the
declared one).

## What it does not do

No decompilation and no claim of it: the instruction stream is not decoded, no
expression or control flow is inferred, and no external decompiler runs here.
Reading the instruction stream is `dex_code`; recovering source would be a
separate decision with a pinned adapter. Hermes is out of this build: a bundle is
named in the report as present and deferred and is never opened, and a Hermes
bytecode file is refused rather than parsed as something else. Resources,
signatures, native libraries and the manifest's component surface belong to
`apk_surface`, `apk_provenance` and `android_manifest_audit`.

## Limits

Declared, printed in the report, and never silent: 512 MiB per APK, 64 DEX files,
500,000 strings scanned and 200,000 defined methods walked per package, and 200
rows listed per table. Past the string or method ceiling the category is
`partial`, `exact` is false, the count says `lower_bound`, and `limits_hit` names
the ceiling that cut it. A caller may tighten a ceiling; asking for one above the
declared value is refused.
