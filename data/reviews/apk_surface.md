# APK Surface

Reads an APK's surface without installing or running it: the container's hashes, the DEX files and their own checksums and signatures, the classes each DEX declares, the strings in each pool with the credential-shaped ones named and attributed to the DEX that carries them, the manifest through the audit this catalogue already had, and the native libraries by ABI.

- **Group:** `apk_analysis`
- **Verified:** no network - reads one local file; nothing is installed or executed
- **Checked:** 2026-12-21 against the APK and DEX in `tests/re_fixtures.py`, positive, negative and corrupted
- **Example:** `python apk_surface.py --apk sample.apk --json`
- **Merge state:** canonical

## What it was checked against

A zip built in `tests/re_fixtures.py`: a text manifest, two DEX files, a `resources.arsc`, a `META-INF` signature file, a native library and a layout, each written there. The DEX files are built field by field - header, string pool, type table, class table - with the checksum and signature the format asks for, so the reader has something real to verify.

Three checks, and the second is the one that makes the first worth anything:

1. **Ground truth.** The classes, the strings, the manifest permissions and the eight planted credentials are known because the builder put them there, and the test asserts each set exactly - including which DEX each credential sits in. Eight strings shaped like credentials but not one (`AKIASHORTVALUE`, a bare JWT header, a placeholder assignment) must not be reported.
2. **Re-derivation from the container.** Every credential the tool attributes to a DEX is also found by a raw byte search of that member, a path that never touches the DEX parser, and is required to be absent from the other DEX. A parser that mis-attributes a string, or a report that puts everything in the first file it opened, fails this.
3. **Differential.** The same builder without the planted credentials must report none of them while the rest of the report still works, and a build with one header byte flipped must report the checksum and signature mismatch on that DEX alone. A scanner that fires on shape cannot pass both builds; a reader that does not verify cannot pass the third.

## What a reader receives

The report is a report, not a dump. Every finding is in it, in full; the three
tables - classes per DEX, strings per DEX, archive members - are printed as
samples with the count they were taken from beside them, because a real package
carries tens of thousands of classes and the runner keeps 128 KiB of a tool's
output, so printing them whole meant the payload was cut and a reader received a
truncated answer that looked complete. `results.report` says exactly what was
sampled, and `results.report.full_document` names the file that holds every
class, string and member, with its size and sha256. A client can tell a whole
report from a cut one without reading this tool's source: `report.complete`,
`report.sampled`, and the hash of the document that has the rest. `--no-full-document`
skips the file, and the note in the report then says so.

## Declared limits

Zero network requests, one local file, nothing executed. A DEX whose header or tables cannot be walked refuses the APK with `dex_malformed` rather than reporting a string scan over the DEX files that happened to parse - a report that silently covers two of three DEX files would read as a clean app. Strings are attributed to the DEX that carries them and not to the class that uses them: that needs the instruction stream and a decoder this tool does not have. APK Signature Scheme v2 and v3 blocks are not read, so `signature.schemes` names v1 only and the absence of a scheme is not a claim that the app is unsigned. `resources.arsc` is hashed and not parsed, so nothing about resources is reported. The manifest is read by `android_manifest_audit`, whose own limits apply.

## Where it can mislead

A credential-shaped string is a string, not a live credential: the report says the literal is compiled into the app, and whether it still works is a request this tool must not make. A `firebase_url` is a name, not an open database - whether it is readable is a separate check with its own permission. A high-entropy string that matches nothing is not reported, and that is a limit, not a clearance: an app can carry a secret in a format no pattern here names, and `strings` is in the report so a reader can look. The class list is what each DEX declares, not what survives obfuscation, so a packed or dynamically loaded app reports the loader's classes rather than its own.
