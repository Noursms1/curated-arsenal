# The APK ZIP integrity check

What the check answers, the structures it reads the answer from, and the four
distinctions it must keep. The tool is `data/scripts/apk_zip_integrity.py`, the
fixtures are `tests/apk_zip_fixtures.py`, the tests are
`tests/test_apk_zip_integrity.py`.

It is written from the ZIP specification and the Android signing-block layout,
not from any other tool's code. Nothing is decompressed, extracted to disk,
installed, executed or sent.

## The question

An APK is a ZIP archive, and Android reads it through two structures: the
central directory at the end of the file, and the local file header in front of
each member's data. Two readers of the same bytes can disagree about which bytes
belong to which member, and that disagreement is what this check reports, at
byte positions, with the value each structure carries.

It answers: for every member the central directory names, does the local header
at the offset it gives agree with it, and what explains the fields that
legitimately differ. It also answers what lies in the bytes no structure claims.

It does not answer: whether the package is malicious, whether a differing field
was written by a build tool or by hand, or which of the two structures a device
would believe. None of those is a fact a reader of the bytes can establish, so
the output carries the distinction and the reader draws the conclusion.

## The structures it reads

Field names and section numbers are APPNOTE.TXT 6.3.10. All integers are
little-endian.

| structure | signature | where it is | what it gives |
|---|---|---|---|
| local file header (4.3.7) | `0x04034b50` | at the offset the central directory names for that member | flags, method, crc-32, both sizes, name, extra field |
| central directory file header (4.3.12) | `0x02014b50` | the directory before the end record | the same identity fields, plus the relative offset of the local header |
| end of central directory (4.3.16) | `0x06054b50` | at the end, after an optional comment | where the directory starts and how long it is |
| ZIP64 end of central directory record (4.3.14) | `0x06064b50` | before the end record, when the archive is ZIP64 | the 64-bit directory offset and count |
| ZIP64 end of central directory locator (4.3.15) | `0x07064b50` | immediately before the end record, when present | where the ZIP64 record is |
| data descriptor (4.4.5) | `0x08074b50`, optional | immediately after a member's data, when general purpose bit 3 is set | crc-32 and both sizes, 8 bytes each when the member is ZIP64 |
| ZIP64 extended information extra field (4.5.3) | header ID `0x0001` | in either header's extra field | the 64-bit values for whichever 32-bit fields hold `0xffffffff` |
| APK signing block | magic `APK Sig Block 42` | immediately before the central directory | a size-prefixed sequence of ID-value pairs |

The signing block is laid out as an 8-byte length, a sequence of pairs, the same
8-byte length again, and the magic. It is read here only to explain a range of
bytes; the signatures in it are `apk_provenance`'s question and are not verified
by this check.

### What general purpose bit 3 changes

With bit 3 set, the local header's crc-32 and both sizes may be zero and the
real values follow the member's data in the data descriptor. The descriptor's
own signature is optional, and its size fields are 4 bytes, or 8 when the member
is ZIP64. A comparison that read the zero from the local header as the value
would report a difference on every streamed member in every APK, which is why
the descriptor is part of the reading and not a special case bolted onto it.

## The four distinctions

### 1. Anchored local headers

A local header is anchored when a structure reaches it, by either anchor:

- **`central_directory`** - the entry's relative offset of local header, resolved
  through the ZIP64 extra field when the 32-bit field is `0xffffffff`, holds a
  local file header signature and a header that parses inside the central
  directory's offset.
- **`structural_walk`** - starting at offset 0, each step lands exactly on a
  local header signature, the header's name and extra lengths and its compressed
  size stay inside the central directory offset, and the next step lands on the
  next signature or exactly on the central directory offset.

Every anchored header is reported with its offset and the anchor that found it.
The walk stops at the first byte it cannot explain; it never skips a gap, because
a walk that steps over bytes it could not account for is no longer evidence.

### 2. Orphan signature candidates

An occurrence of the local header signature that no anchor reaches is a
candidate, not an entry. It is reported with its offset, the region it falls in,
and `cannot_determine: true`. The region is one of: inside another member's data,
inside the central directory, inside the signing block, inside the end record,
in a gap, or before the first structure.

A candidate becomes an entry only when structure and bounds prove it: a walk from
a structurally anchored position steps through it, its declared lengths stay
inside the central directory offset, and the following structure aligns. Until
all of that holds it is counted as a candidate and as nothing else: not an entry,
not a defect.

Two cases this exists for, and both are fixtures: a member whose stored bytes
contain the signature, and a plausible header planted in a gap. Neither is an
entry, and neither is a defect.

### 3. Identity differences, and expected differences

Each field is compared on its **resolved** value: the local field after the ZIP64
extra field has replaced a `0xffffffff` and after the data descriptor has
replaced a zeroed value. A field that cannot be resolved is reported as
`cannot_determine`, never as a difference.

| field | identity difference when | expected difference when |
|---|---|---|
| file name bytes | the bytes differ | never |
| compression method | the values differ | never |
| general purpose flags | the values differ | never |
| crc-32 | the resolved values differ | bit 3 is set and the descriptor carries the value |
| compressed size | the resolved values differ | bit 3 is set and the descriptor carries it, or the 32-bit field is `0xffffffff` and the ZIP64 extra field carries it |
| uncompressed size | the resolved values differ | the same two mechanisms |
| last mod time and date | - | always: the two structures are allowed to carry different timestamps, and the difference is reported without being called identity |
| extra field | - | always, with the header ID of every field present on one side only |

Fields that exist only in the central directory - version made by, file comment,
disk number start, internal file attributes, external file attributes - are not
compared at all, and the output says so rather than leaving a reader to wonder
whether they were forgotten.

An extra field present only in the local header is named by its header ID. The
one that matters in practice is `0xd935`, which `zipalign` writes to pad the
header; a local-only extra field is an expected difference whatever its ID,
because a reader that called every alignment field a mismatch would call every
aligned APK a mismatch.

### 4. Structural defects

| defect | rule |
|---|---|
| `duplicate_entry` | two central directory entries carry the same file name bytes |
| `overlapping_offsets` | two entries' byte ranges overlap: `[local header offset, end of data]` from the local header's declared sizes when they are determinate, otherwise from the central directory's |
| `central_offset_not_local_header` | the offset holds no local header signature, or the header there is truncated (its declared name and extra lengths run past the central directory offset or past the end of the file), or the offset lies outside the file |
| `local_entry_missing_from_central` | a local header the structural walk reached that no central directory entry names |

Each is reported with positions and with the value on each side. Nothing else is
a defect: a gap is not a defect, an expected difference is not a defect, and a
candidate signature is not a defect.

### Findings are not incidents

Two of these kinds can be two sides of one broken link: the directory's offset
names no local header, and the walk reaches a header the directory does not name.
When exactly one of each is present they are **one incident**, and both defects
carry the same `incident` id with a `relation` saying which side they are. Every
other defect is an incident of its own.

The report states both numbers, because they answer different questions: findings
say how many facts were established, incidents say how many things are wrong.
`offset_not_header` is the case that forces the distinction - it reports two
defects in one incident - and no headline number may count it as two independent
defects.

## Gaps

Every byte not claimed by a local header and its data, the central directory, the
end record or the ZIP64 records is a gap. Each gap is reported with its start, its
end, its length and `explained_by`: `apk_signing_block` when the range is exactly
the signing block, `none` otherwise. The signing block is reported as a gap on
purpose, so that the bytes between the last member and the directory are named
and explained in one place rather than skipped in silence.

A gap alone is never an accusation. A signed APK has a gap between its last
member and its central directory, and that gap is the signing block. The fixtures
include exactly that package, and it must report zero defects.

## What a reader receives

`results.structure` holds the end record, the ZIP64 records when present, the
central directory's extent, the signing block with its pair IDs, and every gap.
`results.entries` holds one row per member the central directory names, with the
central values, the local values, the resolved values, the anchor, the identity
differences and the expected differences. `results.candidates` holds every orphan
signature with its offset and region. `results.defects` holds the structural
defects, each with its `incident` id. `results.counts` holds the totals the summary
line states, including `defects` and `incidents` as two numbers.

`findings` carries the same facts for a reader who reads findings and not
results: one per structural defect at severity `low`, one per identity difference
at severity `info`, one per orphan candidate at severity `info` with
`confidence: tentative`. No severity above `low` is used, because the check
establishes structure and not impact, and no finding's detail says the package is
malicious or that a field was tampered with. The summary line ends by saying the
output is evidence and not a verdict, so a reader who stops at the first line
still knows what they are holding.

## Declared limits

- Zero network requests, one local file, nothing executed, nothing extracted.
- The data is never decompressed. Sizes and CRCs are read from the structures,
  so a member whose data does not inflate is not detected by this check.
- The signing block is located and its pair IDs listed; it is not verified, and a
  package whose signatures are invalid is not distinguished from one whose
  signatures are valid.
- The walk stops at the first byte it cannot explain. An entry after a gap is a
  candidate and not an entry, so an archive with a gap in the middle reports the
  rest of its members as candidates rather than as walked entries.
- A name whose bytes are not valid UTF-8 is reported as bytes, with a hex
  excerpt, and compared as bytes.
- The check says what the two structures carry. It does not say what a device
  would do with the file, and it does not pick which structure to believe.

## The fixtures, and what each asserts

Each fixture is built by `tests/apk_zip_fixtures.py`, which writes the structures
itself rather than through a zip library, because a zip library will not write a
name that disagrees with itself, a duplicate member or a truncated header. The
ground truth is what the builder put in, and `TRUTH` states it.

| fixture | what it is | what the check must say |
|---|---|---|
| `valid` | a plain package, all fields agreeing | no defect, no identity difference, no candidate, no gap |
| `signed` | the same package with a signing block before the directory, and a `0xd935` alignment field in each local header | one gap, explained by the signing block; the alignment field is an expected difference; no defect |
| `name_diff` | a member whose local name bytes differ from the central name | one identity difference on the name bytes; no defect |
| `method_diff` | a member stored locally and deflated in the directory | one identity difference on the compression method |
| `crc_diff` | a member whose local crc-32 differs from the directory's | one identity difference on crc-32 |
| `size_diff` | a member whose local compressed size differs from the directory's | one identity difference on the compressed size |
| `data_descriptor` | bit 3 set, zeros in the local header, a descriptor with its signature after the data | the crc and both sizes are expected differences, resolved from the descriptor; no identity difference |
| `data_descriptor_unsigned` | the same, with the descriptor's optional signature absent | the same, resolved from the value that matches the directory |
| `zip64` | `0xffffffff` in the 32-bit size fields, the real values in the ZIP64 extra field | the sizes are expected differences, resolved from the extra field; no identity difference |
| `signature_in_data` | a stored member whose bytes contain a local header signature | one candidate, inside that member's data, `cannot_determine`; no defect |
| `orphan_in_gap` | a plausible header planted in a gap before the directory | one candidate, in a gap, `cannot_determine`; no defect, and no entry missing from the directory |
| `duplicate_entry` | two central entries with the same name | one `duplicate_entry` defect |
| `truncated_header` | the directory points at a header whose name length runs past the directory | one `central_offset_not_local_header` defect, reason `truncated_header` |
| `offset_not_header` | the directory points into another member's data | two defects in **one incident**: `central_offset_not_local_header` (reason `no_signature`) and `local_entry_missing_from_central` for the header the walk reaches, sharing one `incident` id and a `relation` on each side |
| `overlapping_offsets` | a member whose declared size runs over the next member's header | one `overlapping_offsets` defect, extent from the local header, plus the size identity difference that produced it |
| `unlisted_local_entry` | a chained member between two listed members that the directory does not name | one `local_entry_missing_from_central` defect, and the member is anchored by the walk |

The `signed` fixture is the one that keeps the check honest about gaps: its only
gap is the signing block, and a check that treats a gap as a finding fails on it.
`valid` is the one that keeps it honest about differences: a check that reports
every member as changed fails on a package where nothing disagrees.
