---
name: apk-surface
capability: Open an APK and read what it carries without installing it: the hashes, the DEX files, the strings, the manifest and the native libraries
tool: apk_surface
order: 5
proves: every credential is re-derived from the member bytes by a path that never touches the DEX parser, and the same container built without them reports none
why: The manifest audit and the native ELF reader already exist, so the container between them is the next thing a hunt can use - which DEX files, what strings, which hashes - and it needs no execution environment. It runs before Mach-O because the estate has Android assets and no iOS ones.
---

# APK surface

## What it answers

What is inside an APK, from the file alone: the SHA-256 of the container and of
every member, the DEX files with the checksum and signature each carries about its
own bytes, the classes each DEX declares, the strings in each pool with the
credential-shaped ones named and attributed to the DEX that carries them, the
manifest's permissions and exported components, and the native libraries by ABI.

That is the first pass over any Android artefact recon received. It answers
"is this the build it claims to be", "what does its code carry", and "where do I
look next" - and it says which of those answers it could not give.

## Preconditions

- The `.apk` on disk, as recon received it. Nothing is installed, unpacked to a
  directory, or run; the tool opens the zip in memory and reads.
- No runtime, no device, no emulator, no network. The declared APK execution
  environment stays deferred, and this skill is the static half that does not need
  it.

## Commands

```sh
python data/scripts/apk_surface.py --apk SAMPLE --json
python data/scripts/apk_surface.py --apk incoming/app-release.apk --json
```

The report's `dex_integrity` is the fastest read: a DEX whose checksum or
signature does not match its own bytes is a file that was modified after it was
built, and everything below it is about a different build than the one the
manifest describes.

## The proving step

Three checks, and the second is the one that makes the first trustworthy:

1. **Ground truth.** The sample is an APK built in `tests/re_fixtures.py`, with
   its DEX files written field by field: the classes, the strings, the manifest
   permissions and the eight planted credentials are known because the builder put
   them there. The test asserts each set exactly, including which DEX each
   credential sits in, and requires the eight credential-shaped strings that are
   not credentials to go unreported.
2. **Re-derivation from the container.** For every credential the tool attributes
   to a DEX, the test reads that member's bytes and searches them for the literal
   with no DEX parsing at all, and requires the literal to be absent from the other
   DEX. The attribution is checked against the file, not against the parser's word:
   a parser that mis-assigns a string, or a report that scans only the first file
   it opened, fails here.
3. **Differential.** The same builder without the planted credentials must report
   none of them while the rest of the report still works, and a build with one
   header byte flipped must report the checksum and signature mismatch on that DEX
   alone. A pattern list that fires on shape cannot pass both builds; a reader that
   does not verify cannot pass the third.

## The worked example

fixture: `re_fixtures.build_apk()`, `re_fixtures.build_apk(planted=False)` and `re_fixtures.build_apk(corrupt_dex=True)`
command: `python data/scripts/apk_surface.py --apk SAMPLE --json`
check: `tests/test_apk_surface.py::test_every_attribution_is_confirmed_by_a_raw_byte_search_of_the_member_it_names`

## What comes back

Every finding, in full. The class, string and member tables are samples, each
beside the count it was sampled from, and `results.report.full_document` names
the file holding the whole of them with its sha256 - read that file when you
need a name the sample did not print. `results.report.complete` is what tells a
whole report from a cut one; a payload the runner had to truncate never reaches
you as a report at all.

## Refusal classes

- `not_a_local_file` - a URL, or a path that is not a readable file.
- `not_an_apk` - not a zip, no `AndroidManifest.xml` at the root, or no `classes.dex`.
- `too_large` - the archive is over the 512 MiB limit and is refused before it is read.
- `dex_malformed` - a DEX header or table cannot be walked: a wrong magic, a header that is not 112 bytes, a reverse-endian file, a table that ends past the end of the file, or a string with no terminator.
- `unreadable` - the file exists and could not be read.

A malformed DEX refuses the whole APK rather than reporting a string scan over the
DEX files that happened to parse. A report that silently covered two of three DEX
files would read as a clean app, and that is the failure this refusal exists to
prevent.
