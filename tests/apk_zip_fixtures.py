# -*- coding: utf-8 -*-
"""Archives written byte by byte, so a structural claim has a known answer.

`apk_zip_integrity` claims that a local header disagrees with the central
directory at a named offset, that a signature is a candidate rather than an
entry, and that a gap is not a defect. No downloaded APK can check any of those
claims, because nobody knows what the right answer was for that file - and no
zip library can write the cases at all: it will not write a name that disagrees
with itself, a duplicate member, a header that runs past the directory, or a
signature inside another member's data.

So the structures are assembled here from the ZIP specification (APPNOTE.TXT
6.3.10) with `struct`, and the ground truth is what the builder was told to
write. `TRUTH` states it, one entry per fixture, and
`tests/test_apk_zip_integrity.py` asserts the tool against it.

Nothing here is decompressed or executed: the members' bytes are inert, and the
one file that contains a local header signature inside its data contains it as
literal bytes, not as a nested archive this module builds.
"""

from __future__ import annotations

import struct
import zlib

LOCAL_SIG = 0x04034B50
CENTRAL_SIG = 0x02014B50
EOCD_SIG = 0x06054B50
ZIP64_EOCD_SIG = 0x06064B50
ZIP64_LOCATOR_SIG = 0x07064B50
DESCRIPTOR_SIG = 0x08074B50

SIGNING_MAGIC = b"APK Sig Block 42"
ZIP64_EXTRA_ID = 0x0001
ALIGNMENT_EXTRA_ID = 0xD935

# General purpose bit 3: the crc and the sizes follow the data.
STREAMED = 0x0008

MANIFEST = b"<manifest package=\"com.example.zip\" />"
DEX = b"dex\n035\x00" + bytes(range(0, 48))
ARSC = b"ARSC" + bytes(range(0, 96))


def crc32(data):
    return zlib.crc32(data) & 0xFFFFFFFF


def extra_field(field_id, payload):
    """One extra field: header ID, length, payload."""
    return struct.pack("<HH", field_id, len(payload)) + payload


def zip64_extra(uncompressed=None, compressed=None, offset=None):
    """The ZIP64 extra field, in the order the specification gives its values."""
    payload = b""
    for value in (uncompressed, compressed, offset):
        if value is not None:
            payload += struct.pack("<Q", value)
    return extra_field(ZIP64_EXTRA_ID, payload)


def alignment_extra(size=8):
    """The padding `zipalign` writes so a member's data starts on a boundary."""
    return extra_field(ALIGNMENT_EXTRA_ID, b"\x00" * size)


def descriptor(crc, compressed, uncompressed, signed=True, zip64=False):
    """A data descriptor, with or without its optional signature."""
    out = struct.pack("<I", DESCRIPTOR_SIG) if signed else b""
    if zip64:
        return out + struct.pack("<IQQ", crc, compressed, uncompressed)
    return out + struct.pack("<III", crc, compressed, uncompressed)


def signing_block(pairs):
    """A signing block: length, pairs, the same length, the magic."""
    body = b""
    for pair_id, value in pairs:
        body += struct.pack("<QI", len(value) + 4, pair_id) + value
    size = len(body) + 8 + len(SIGNING_MAGIC)
    return (struct.pack("<Q", size) + body + struct.pack("<Q", size) + SIGNING_MAGIC)


def member(name, data=b"", **overrides):
    """One member: what the directory says, and what the local header says.

    Every field can be given twice - the plain key is the central directory's
    value, the `local_` key is the local header's - and the point of this module
    is the cases where they differ.
    """
    record = {
        "name": name if isinstance(name, bytes) else name.encode("utf-8"),
        "data": data,
        "method": 0,
        "flags": 0,
        "crc": crc32(data),
        "csize": len(data),
        "usize": len(data),
        "mod_time": 0x6000,
        "mod_date": 0x5021,
        "central_extra": b"",
        "local_extra": b"",
        "descriptor": None,
        "listed": True,
        "listed_offset": None,
    }
    for key in ("local_name", "local_method", "local_flags", "local_crc",
                "local_csize", "local_usize", "local_mod_time", "local_mod_date",
                "local_extra", "central_extra", "descriptor", "listed",
                "listed_offset", "method", "flags", "crc", "csize", "usize"):
        if key in overrides:
            record[key] = overrides.pop(key)
    record.update(overrides)
    return record


def _local_values(record):
    return {
        "name": record.get("local_name", record["name"]),
        "method": record.get("local_method", record["method"]),
        "flags": record.get("local_flags", record["flags"]),
        "crc": record.get("local_crc", record["crc"]),
        "csize": record.get("local_csize", record["csize"]),
        "usize": record.get("local_usize", record["usize"]),
        "mod_time": record.get("local_mod_time", record["mod_time"]),
        "mod_date": record.get("local_mod_date", record["mod_date"]),
        "extra": record.get("local_extra") or b"",
    }


def build(members, prefix=b"", gap_before_directory=b"", signing_pairs=None,
          comment=b""):
    """Assemble the archive: local structures, an optional gap, the directory, the end."""
    out = bytearray(prefix)
    placed = []
    for record in members:
        if record.get("ghost"):
            # A member the directory names and the file does not contain: its
            # offset is wherever the caller says it is.
            placed.append((record, record["listed_offset"]))
            continue
        local = _local_values(record)
        offset = len(out)
        out += struct.pack(
            "<IHHHHHIIIHH", LOCAL_SIG, 20, local["flags"], local["method"],
            local["mod_time"], local["mod_date"], local["crc"], local["csize"],
            local["usize"], len(local["name"]), len(local["extra"]))
        out += local["name"] + local["extra"] + record["data"]
        if record.get("descriptor"):
            out += record["descriptor"]
        placed.append((record, offset))

    out += gap_before_directory
    if signing_pairs is not None:
        out += signing_block(signing_pairs)

    directory_offset = len(out)
    directory = bytearray()
    listed = 0
    for record, offset in placed:
        if not record.get("listed", True):
            continue
        listed += 1
        where = record["listed_offset"] if record["listed_offset"] is not None else offset
        directory += struct.pack(
            "<IHHHHHHIIIHHHHHII", CENTRAL_SIG, 20, 20, record["flags"],
            record["method"], record["mod_time"], record["mod_date"],
            record["crc"], record["csize"], record["usize"], len(record["name"]),
            len(record["central_extra"]), 0, 0, 0, 0, where)
        directory += record["name"] + record["central_extra"]
    out += directory
    out += struct.pack("<IHHHHIIH", EOCD_SIG, 0, 0, listed, listed,
                       len(directory), directory_offset, len(comment))
    out += comment
    return bytes(out)


# ---------------------------------------------------------------------------
# The fixtures
# ---------------------------------------------------------------------------

def valid():
    """A plain package where the two structures agree about everything."""
    return build([
        member("AndroidManifest.xml", MANIFEST),
        member("classes.dex", DEX, method=8),
    ])


def signed():
    """The same package, signed, with the alignment padding a real build carries.

    Its only gap is the signing block, which is what a check that treats a gap as
    an accusation gets wrong.
    """
    pairs = [(0x7109871A, b"\x0a\x04\x12\x02\x08\x01"), (0x42726577, b"\x00" * 4)]
    return build([
        member("AndroidManifest.xml", MANIFEST, local_extra=alignment_extra()),
        member("classes.dex", DEX, method=8, local_extra=alignment_extra()),
    ], signing_pairs=pairs)


def name_diff():
    """The local header calls the member something the directory does not."""
    return build([
        member("classes.dex", DEX, local_name=b"classes.dey"),
    ])


def method_diff():
    """Stored in the local header, deflated in the directory."""
    return build([
        member("classes.dex", DEX, method=8, local_method=0),
    ])


def crc_diff():
    """The local crc-32 disagrees with the directory's, with no descriptor in sight."""
    return build([
        member("classes.dex", DEX, local_crc=crc32(DEX) ^ 0xFFFFFFFF),
    ])


def size_diff():
    """The local compressed size disagrees with the directory's."""
    return build([
        member("classes.dex", DEX, local_csize=len(DEX) + 3),
    ])


def data_descriptor():
    """Bit 3 set: zeros in the local header, the values in a signed descriptor."""
    return build([
        member("classes.dex", DEX, flags=STREAMED, local_crc=0, local_csize=0,
               local_usize=0, descriptor=descriptor(crc32(DEX), len(DEX), len(DEX))),
    ])


def data_descriptor_unsigned():
    """The same, with the descriptor's optional signature absent."""
    return build([
        member("classes.dex", DEX, flags=STREAMED, local_crc=0, local_csize=0,
               local_usize=0,
               descriptor=descriptor(crc32(DEX), len(DEX), len(DEX), signed=False)),
    ])


def zip64():
    """`0xffffffff` in the 32-bit sizes, the real values in the ZIP64 extra field."""
    return build([
        member("classes.dex", DEX, csize=0xFFFFFFFF, usize=0xFFFFFFFF,
               local_csize=0xFFFFFFFF, local_usize=0xFFFFFFFF,
               central_extra=zip64_extra(uncompressed=len(DEX), compressed=len(DEX)),
               local_extra=zip64_extra(uncompressed=len(DEX), compressed=len(DEX))),
    ])


def signature_in_data():
    """A stored member whose own bytes contain a local header signature."""
    planted = struct.pack("<IHHHHHIIIHH", LOCAL_SIG, 20, 0, 0, 0x6000, 0x5021,
                          0, 0, 0, 8, 0) + b"fake.txt"
    payload = b"PADDING-" + planted + b"-PADDING"
    return build([
        member("assets/blob.bin", payload),
    ])


def orphan_in_gap():
    """A plausible header planted in a gap, where no structure reaches it.

    The bytes before it are not a structure, so the walk stops there: the header
    is a candidate in a gap, and it is not an entry the directory failed to list.
    """
    planted = struct.pack("<IHHHHHIIIHH", LOCAL_SIG, 20, 0, 0, 0x6000, 0x5021,
                          crc32(b"orphan"), 6, 6, 10, 0) + b"orphan.txt" + b"orphan"
    return build([
        member("AndroidManifest.xml", MANIFEST),
    ], gap_before_directory=b"\x00" * 16 + planted)


def duplicate_entry():
    """Two central entries with the same name, each with its own local header."""
    return build([
        member("classes.dex", DEX),
        member("classes.dex", DEX),
    ])


def truncated_header():
    """The directory points at a header whose declared name runs past the directory."""
    planted = struct.pack("<IHHHHHIIIHH", LOCAL_SIG, 20, 0, 0, 0x6000, 0x5021,
                          0, 0, 0, 2000, 0) + b"planted"
    base = build([member("AndroidManifest.xml", MANIFEST)])
    return build([
        member("AndroidManifest.xml", MANIFEST),
        member("planted.txt", b"", ghost=True, listed_offset=_directory_offset(base)),
    ], gap_before_directory=planted)


def offset_not_header():
    """The directory points into another member's data, where no header is."""
    manifest = b"X" * 64
    return build([
        member("AndroidManifest.xml", manifest),
        member("classes.dex", DEX, listed_offset=30 + len("AndroidManifest.xml") + 8),
    ])


def overlapping_offsets():
    """A member whose declared size runs over the next member's header."""
    return build([
        member("AndroidManifest.xml", MANIFEST, local_csize=len(MANIFEST) + 40),
        member("classes.dex", DEX),
    ])


def unlisted_local_entry():
    """A chained member between two listed ones that the directory does not name."""
    return build([
        member("AndroidManifest.xml", MANIFEST),
        member("hidden.dex", DEX, listed=False),
        member("classes.dex", DEX),
    ])


def _directory_offset(archive):
    """Where the central directory starts in an archive this module built."""
    for offset in range(len(archive) - 4, -1, -1):
        if archive[offset:offset + 4] == struct.pack("<I", EOCD_SIG):
            return struct.unpack("<I", archive[offset + 16:offset + 20])[0]
    raise AssertionError("no end record in the archive this module built")


BUILDERS = {
    "valid": valid,
    "signed": signed,
    "name_diff": name_diff,
    "method_diff": method_diff,
    "crc_diff": crc_diff,
    "size_diff": size_diff,
    "data_descriptor": data_descriptor,
    "data_descriptor_unsigned": data_descriptor_unsigned,
    "zip64": zip64,
    "signature_in_data": signature_in_data,
    "orphan_in_gap": orphan_in_gap,
    "duplicate_entry": duplicate_entry,
    "truncated_header": truncated_header,
    "offset_not_header": offset_not_header,
    "overlapping_offsets": overlapping_offsets,
    "unlisted_local_entry": unlisted_local_entry,
}

# What each fixture asserts. `members` is the number of rows the central
# directory produces, `walked` how many of them the structural walk reaches,
# `identity` and `expected` the differing fields per member name, `defects` the
# defect kinds, `incidents` how many incidents those defects form (two facts about
# one broken link are one incident), `candidates` the region each orphan signature
# falls in, and `gaps` the `explained_by` value of every gap.
TRUTH = {
    "valid": {
        "members": 2, "walked": 2, "identity": {}, "expected": {},
        "defects": [], "incidents": 0, "candidates": [], "gaps": [],
    },
    "signed": {
        "members": 2, "walked": 2,
        "identity": {},
        "expected": {"AndroidManifest.xml": ["extra_field"], "classes.dex": ["extra_field"]},
        "defects": [], "incidents": 0, "candidates": [], "gaps": ["apk_signing_block"],
    },
    "name_diff": {
        "members": 1, "walked": 1,
        "identity": {"classes.dex": ["name_bytes"]}, "expected": {},
        "defects": [], "incidents": 0, "candidates": [], "gaps": [],
    },
    "method_diff": {
        "members": 1, "walked": 1,
        "identity": {"classes.dex": ["compression_method"]}, "expected": {},
        "defects": [], "incidents": 0, "candidates": [], "gaps": [],
    },
    "crc_diff": {
        "members": 1, "walked": 1,
        "identity": {"classes.dex": ["crc32"]}, "expected": {},
        "defects": [], "incidents": 0, "candidates": [], "gaps": [],
    },
    "size_diff": {
        "members": 1, "walked": 0,
        "identity": {"classes.dex": ["compressed_size"]}, "expected": {},
        "defects": [], "incidents": 0, "candidates": [], "gaps": [],
    },
    "data_descriptor": {
        "members": 1, "walked": 0,
        "identity": {},
        "expected": {"classes.dex": ["crc32", "compressed_size", "uncompressed_size"]},
        "defects": [], "incidents": 0, "candidates": [], "gaps": [],
    },
    "data_descriptor_unsigned": {
        "members": 1, "walked": 0,
        "identity": {},
        "expected": {"classes.dex": ["crc32", "compressed_size", "uncompressed_size"]},
        "defects": [], "incidents": 0, "candidates": [], "gaps": [],
    },
    "zip64": {
        "members": 1, "walked": 1,
        "identity": {},
        "expected": {"classes.dex": ["compressed_size", "uncompressed_size"]},
        "defects": [], "incidents": 0, "candidates": [], "gaps": [],
    },
    "signature_in_data": {
        "members": 1, "walked": 1, "identity": {}, "expected": {},
        "defects": [], "incidents": 0, "candidates": ["inside_entry_data"], "gaps": [],
    },
    "orphan_in_gap": {
        "members": 1, "walked": 1, "identity": {}, "expected": {},
        "defects": [], "incidents": 0, "candidates": ["in_gap"], "gaps": ["none"],
    },
    "duplicate_entry": {
        "members": 2, "walked": 2, "identity": {}, "expected": {},
        "defects": ["duplicate_entry"], "incidents": 1, "candidates": [], "gaps": [],
    },
    "truncated_header": {
        "members": 2, "walked": 1, "identity": {}, "expected": {},
        "defects": ["central_offset_not_local_header"], "incidents": 1, "candidates": [],
        "gaps": ["none"],
    },
    "offset_not_header": {
        # Both facts are true and both are reported: the offset names no header,
        # and the header the walk reaches is one the directory does not name.
        "members": 2, "walked": 2, "identity": {}, "expected": {},
        "defects": ["central_offset_not_local_header", "local_entry_missing_from_central"],
        "incidents": 1,
        "candidates": [], "gaps": [],
    },
    "overlapping_offsets": {
        "members": 2, "walked": 1,
        "identity": {"AndroidManifest.xml": ["compressed_size"]}, "expected": {},
        "defects": ["overlapping_offsets"], "incidents": 1, "candidates": [], "gaps": [],
    },
    "unlisted_local_entry": {
        "members": 2, "walked": 3, "identity": {}, "expected": {},
        "defects": ["local_entry_missing_from_central"], "incidents": 1, "candidates": [], "gaps": [],
    },
}
