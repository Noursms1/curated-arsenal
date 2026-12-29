# APK ZIP Integrity

Compares an APK's local file headers with its central directory and reports where they disagree: name bytes, compression method, flags, crc-32 and both sizes, with the offset and the value on each side.

- **Group:** `apk_analysis`
- **Verified:** no network - one local file, nothing decompressed, extracted or executed
- **Checked:** 2026-12-29 against the archives in `tests/apk_zip_fixtures.py`
- **Example:** `python apk_zip_integrity.py --apk app.apk --json`
- **Merge state:** canonical
- **Contract:** `docs/APK-ZIP-INTEGRITY.md`

## What it answers, and what it refuses to answer

An APK is a ZIP archive, and Android reads it through two structures: the central
directory at the end and the local file header in front of each member's data. This
tool reports where the two disagree, at byte positions, with the value each one
carries.

It does not answer whether the package is malicious, whether a differing field was
written by a build tool or by hand, or which structure a device would believe. A
tool that answered those would be guessing at the one thing the bytes cannot say.

## The four distinctions

1. **Anchored local headers.** A header is anchored when the offset the central
   directory names for it parses as a local file header, or when a sequential
   structural walk from offset 0 lands on it. The walk never skips a byte it cannot
   explain.
2. **Orphan signature candidates.** A `PK\x03\x04` that no anchor reaches - inside
   a stored member's data, or planted in a gap - is a candidate with
   `cannot_determine: true`. It becomes an entry only when structure and bounds
   prove it, and nothing less counts.
3. **Identity differences, kept apart from expected ones.** Name bytes, method,
   flags, crc-32 and both sizes are compared after the ZIP64 extra field and the
   data descriptor have been applied, so a streamed or ZIP64 member is not a
   mismatch. Alignment extra fields, timestamps and the fields only the directory
   carries are named as expected differences.
4. **Structural defects**, the only things called defects: a duplicate member,
   overlapping ranges, an offset that holds no local header, and a local header the
   directory does not name.

A gap is not a defect. A signed APK's gap between its last member and its directory
is the signing block, and it is reported with `explained_by` and nothing more.

## What it was checked against

Archives written byte by byte in `tests/apk_zip_fixtures.py`, because no zip library
will write a name that disagrees with itself, a duplicate member or a truncated
header, and no downloaded APK has a known answer. Each case asserts what the builder
put in:

1. **A consistent package reports nothing.** Two members, both anchored by both
   anchors, no difference, no defect, no candidate, no gap. A check that flags
   everything cannot pass this and the cases below.
2. **A signed package's only gap is its signing block.** The signing block is
   located, its pair IDs are listed, the gap is explained by it, and the defect list
   is empty. The alignment field `zipalign` writes is an expected difference, not a
   mismatch.
3. **A signature inside a member's data is a candidate.** One candidate, region
   `inside_entry_data`, `cannot_determine`, and no defect: the bytes are the member's
   own data, not an entry.
4. **A header planted in a gap is a candidate too.** The walk stops at the first byte
   it cannot explain, so the planted header is not an entry the directory failed to
   name, and the gap is reported with `explained_by: none` without being a defect.
5. **A streamed member is not a mismatch.** With general purpose bit 3 set, the crc
   and both sizes are resolved from the data descriptor - signed or unsigned - and
   reported as expected differences.
6. **A ZIP64 member is not a mismatch.** `0xffffffff` in the 32-bit fields on both
   sides, with the real values in the extra field, resolves on both sides before the
   comparison.
7. **Each defect is reachable.** A duplicate member, overlapping ranges, an offset
   that holds no header, a truncated header, and a chained local header the
   directory does not name each produce their own defect, and the suite asserts that
   the set of defect classes is still reached.
8. **No finding goes above `low` and none calls the package malicious.** Asserted
   over every fixture, so a later change cannot quietly turn evidence into a verdict.

## Declared limits

Zero network requests, one local file, nothing executed, nothing extracted. The data
is never decompressed, so a member whose data does not inflate is not detected. The
signing block is located and its pair IDs listed but not verified: an invalid
signature and a valid one read the same here, and `apk_provenance` is the tool that
answers that question. The structural walk stops at the first byte it cannot explain,
so an archive with a gap in the middle reports what follows as candidates rather than
as walked entries. A name that is not valid UTF-8 is compared as bytes and shown as
hex.

## Where it can mislead

A difference is a position and two values. It is not evidence that anything was
tampered with: a build tool that rewrote a header without updating the directory
produces the same row as a crafted package. A defect is a fact about the container
and says nothing about what the app does. And an empty result says the two structures
agree, not that the package is safe - this reads the container, and nothing in it
runs.
