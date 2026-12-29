# -*- coding: utf-8 -*-
"""Compare an APK's local headers with its central directory, and report where they differ.

An APK is a ZIP archive, and Android reads it through two structures: the central
directory at the end of the file and the local file header in front of each
member's data. A reader that trusts one of them and a reader that trusts the
other can disagree about which bytes belong to which member. This tool reports
that disagreement at byte positions, with the value each structure carries, and
stops there.

The four distinctions it keeps, because a security reading needs them kept:

1. **Anchored local headers.** A header is anchored when a structure reaches it -
   the offset the central directory names, or a sequential structural walk from
   offset 0 that lands exactly on each next header. Each is reported with its
   offset and its anchor.
2. **Orphan signature candidates.** A `PK\\x03\\x04` that no anchor reaches is a
   candidate, not an entry: a signature inside a stored member's data, or a
   plausible header planted in a gap. It is reported with its region and
   `cannot_determine`, because its structure and bounds do not prove it is an
   entry.
3. **Identity differences, kept apart from expected ones.** Name bytes,
   compression method, flags, crc-32 and both sizes are compared on their
   *resolved* values - after the ZIP64 extra field and the data descriptor have
   been applied - so a streamed or ZIP64 member is not reported as a mismatch.
   Alignment extra fields, timestamp fields and the fields that exist only in the
   central directory are expected differences and are named as such.
4. **Structural defects**, which are the only things called defects: a duplicate
   member, overlapping byte ranges, an offset that does not hold a local header,
   and a local header the directory does not name.

A gap is not a defect. A signed APK has a gap between its last member and its
central directory, and that gap is the signing block; it is reported with
`explained_by` and nothing more.

Nothing is decompressed, extracted, installed, executed or sent: zero network
requests, one local file. The output is evidence and not a verdict - no field of
it says the package is malicious, and no severity above `low` is used, because
this establishes structure and not impact.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys

import os as _sibling_os
import sys as _sibling_sys

_sibling_sys.path.insert(0, _sibling_os.path.dirname(_sibling_os.path.abspath(__file__)))
import _contract  # noqa: E402

__version__ = "1.0.0"

TOOL_ID = "apk_zip_integrity"
LIMIT = 512 * 1024 * 1024

LOCAL_SIG = b"PK\x03\x04"
CENTRAL_SIG = b"PK\x01\x02"
EOCD_SIG = b"PK\x05\x06"
ZIP64_EOCD_SIG = b"PK\x06\x06"
ZIP64_LOCATOR_SIG = b"PK\x06\x07"
DESCRIPTOR_SIG = b"PK\x07\x08"
SIGNING_MAGIC = b"APK Sig Block 42"

ZIP64_EXTRA_ID = 0x0001
ALIGNMENT_EXTRA_IDS = {0xD935: "android_alignment"}
STREAMED = 0x0008
MAX_COMMENT = 0xFFFF
EOCD_MIN = 22
DESCRIPTOR_WINDOW = 24

IDENTITY_FIELDS = ("name_bytes", "compression_method", "general_purpose_flags",
                   "crc32", "compressed_size", "uncompressed_size")
CENTRAL_ONLY_FIELDS = ("version_made_by", "file_comment", "disk_number_start",
                       "internal_attributes", "external_attributes")

REFUSAL_CLASSES = ("not_a_local_file", "too_large", "unreadable", "not_a_zip")


class Refusal(Exception):
    """The file could not be read, with the class the report names it by."""

    def __init__(self, kind, detail):
        super().__init__(detail)
        self.kind = kind if kind in REFUSAL_CLASSES else "unreadable"
        self.detail = detail


def _refuse(kind, detail):
    print(json.dumps({"tool": TOOL_ID, "status": "refused",
                      "refusal": {"class": kind, "detail": detail}}, indent=1))
    return 2


# ---------------------------------------------------------------------------
# The bytes
# ---------------------------------------------------------------------------

def read_blob(path):
    """The file's bytes, refusing a remote target, a missing file and an oversize one."""
    if "://" in (path or ""):
        raise Refusal("not_a_local_file",
                      "%r is a remote target; this reads a file on disk" % path)
    if not os.path.isfile(path):
        raise Refusal("not_a_local_file", "%r is not a file this tool can read" % path)
    if os.path.getsize(path) > LIMIT:
        raise Refusal("too_large", "%r is larger than the %d byte limit" % (path, LIMIT))
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except OSError as failure:
        raise Refusal("unreadable", str(failure))


def _u16(blob, offset):
    return struct.unpack_from("<H", blob, offset)[0]


def _u32(blob, offset):
    return struct.unpack_from("<I", blob, offset)[0]


def _u64(blob, offset):
    return struct.unpack_from("<Q", blob, offset)[0]


def _hex(data, limit=32):
    """Bytes as a reader can compare them, without pretending they are text."""
    head = bytes(data[:limit])
    text = head.hex()
    return text if len(data) <= limit else text + "..."


def _text(data):
    """A member name as text when it decodes, and as bytes when it does not."""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def parse_extra(blob, start, length):
    """Every extra field in one header, by header ID."""
    fields = []
    position = start
    end = start + length
    while position + 4 <= end:
        field_id = _u16(blob, position)
        size = _u16(blob, position + 2)
        body = blob[position + 4:position + 4 + size]
        fields.append({"id": "0x%04x" % field_id, "id_value": field_id,
                       "size": size, "body": bytes(body)})
        position += 4 + size
    return fields


def zip64_values(fields, wanted):
    """The 64-bit values of the ZIP64 extra field, in the order it carries them."""
    for field in fields:
        if field["id_value"] != ZIP64_EXTRA_ID:
            continue
        values = {}
        position = 0
        for name in wanted:
            if position + 8 > len(field["body"]):
                break
            values[name] = _u64(field["body"], position)
            position += 8
        return values
    return {}


def find_end_record(blob):
    """The end of central directory record, by its own comment length."""
    lowest = max(0, len(blob) - (MAX_COMMENT + EOCD_MIN))
    position = len(blob) - EOCD_MIN
    while position >= lowest:
        if blob[position:position + 4] == EOCD_SIG:
            comment_length = _u16(blob, position + 20)
            if position + EOCD_MIN + comment_length <= len(blob):
                return position
        position -= 1
    return None


def parse_end(blob):
    """Where the directory is, from the end record and its ZIP64 companions."""
    offset = find_end_record(blob)
    if offset is None:
        raise Refusal("not_a_zip",
                      "no end of central directory record: the file is not a zip archive, "
                      "or it was truncated before its directory")
    end = {
        "offset": offset,
        "entries_total": _u16(blob, offset + 10),
        "directory_size": _u32(blob, offset + 12),
        "directory_offset": _u32(blob, offset + 16),
        "comment_length": _u16(blob, offset + 20),
        "zip64": None,
    }
    locator = offset - 20
    if locator >= 0 and blob[locator:locator + 4] == ZIP64_LOCATOR_SIG:
        record = _u64(blob, locator + 8)
        zip64 = {"locator_offset": locator, "record_offset": record,
                 "record": None, "entries_total": None,
                 "directory_size": None, "directory_offset": None}
        if record + 56 <= len(blob) and blob[record:record + 4] == ZIP64_EOCD_SIG:
            zip64["record"] = {"offset": record,
                               "length": _u64(blob, record + 4) + 12,
                               "entries_total": _u64(blob, record + 32),
                               "directory_size": _u64(blob, record + 40),
                               "directory_offset": _u64(blob, record + 48)}
            zip64["entries_total"] = zip64["record"]["entries_total"]
            zip64["directory_size"] = zip64["record"]["directory_size"]
            zip64["directory_offset"] = zip64["record"]["directory_offset"]
            end["entries_total"] = zip64["entries_total"]
            end["directory_size"] = zip64["directory_size"]
            end["directory_offset"] = zip64["directory_offset"]
        end["zip64"] = zip64
    return end


def parse_directory(blob, start, size):
    """Every central directory entry, and where the parse stopped if it stopped."""
    entries = []
    position = start
    limit = start + size
    while position + 46 <= min(limit, len(blob)):
        if blob[position:position + 4] != CENTRAL_SIG:
            return entries, {"offset": position,
                             "message": "the directory stopped at a byte that is not a "
                                        "central directory signature"}
        name_length = _u16(blob, position + 28)
        extra_length = _u16(blob, position + 30)
        comment_length = _u16(blob, position + 32)
        name_bytes = bytes(blob[position + 46:position + 46 + name_length])
        extra = parse_extra(blob, position + 46 + name_length, extra_length)
        entries.append({
            "index": len(entries),
            "central_offset": position,
            "name_bytes": name_bytes,
            "name": _text(name_bytes),
            "flags": _u16(blob, position + 8),
            "method": _u16(blob, position + 10),
            "mod_time": _u16(blob, position + 12),
            "mod_date": _u16(blob, position + 14),
            "crc": _u32(blob, position + 16),
            "csize": _u32(blob, position + 20),
            "usize": _u32(blob, position + 24),
            "extra": extra,
            "version_made_by": _u16(blob, position + 4),
            "disk_number_start": _u16(blob, position + 34),
            "internal_attributes": _u16(blob, position + 36),
            "external_attributes": _u32(blob, position + 38),
            "local_offset": _u32(blob, position + 42),
        })
        position += 46 + name_length + extra_length + comment_length
    if position < min(limit, len(blob)):
        return entries, {"offset": position,
                         "message": "the directory ends with a truncated entry"}
    return entries, None


def parse_local(blob, offset, limit):
    """The local file header at one offset, or why there is not one there."""
    if offset < 0 or offset + 4 > len(blob):
        return {"status": "out_of_bounds", "offset": offset,
                "reason": "the offset lies outside the file"}
    if blob[offset:offset + 4] != LOCAL_SIG:
        return {"status": "no_signature", "offset": offset,
                "reason": "no local file header signature at that offset"}
    if offset + 30 > len(blob):
        return {"status": "truncated", "offset": offset,
                "reason": "the header runs past the end of the file"}
    name_length = _u16(blob, offset + 26)
    extra_length = _u16(blob, offset + 28)
    header_end = offset + 30 + name_length + extra_length
    if header_end > min(limit, len(blob)):
        return {"status": "truncated", "offset": offset,
                "reason": ("the declared name and extra lengths run past the end of the "
                           "structure they are in (%d bytes needed, %d available)"
                           % (header_end - offset, min(limit, len(blob)) - offset))}
    name_bytes = bytes(blob[offset + 30:offset + 30 + name_length])
    extra = parse_extra(blob, offset + 30 + name_length, extra_length)
    csize = _u32(blob, offset + 18)
    usize = _u32(blob, offset + 22)
    wanted = []
    if usize == 0xFFFFFFFF:
        wanted.append("uncompressed_size")
    if csize == 0xFFFFFFFF:
        wanted.append("compressed_size")
    values = zip64_values(extra, wanted) if wanted else {}
    resolved_csize = values.get("compressed_size", csize)
    resolved_usize = values.get("uncompressed_size", usize)
    return {
        "status": "ok",
        "offset": offset,
        "name_bytes": name_bytes,
        "name": _text(name_bytes),
        "flags": _u16(blob, offset + 6),
        "method": _u16(blob, offset + 8),
        "mod_time": _u16(blob, offset + 10),
        "mod_date": _u16(blob, offset + 12),
        "crc": _u32(blob, offset + 14),
        "csize": csize,
        "usize": usize,
        "resolved_csize": resolved_csize,
        "resolved_usize": resolved_usize,
        "zip64_extra": bool(values),
        "extra": extra,
        "header_end": header_end,
    }


def read_descriptor(blob, at, expected_crc, zip64):
    """The data descriptor after a streamed member's data, if one is there.

    Its signature is optional, so without one the only evidence that the bytes
    are a descriptor is that the crc-32 matches the directory's. When neither
    holds, the sizes stay unresolved rather than being read as zero.
    """
    if at < 0 or at + 12 > len(blob):
        return None
    signed = blob[at:at + 4] == DESCRIPTOR_SIG
    start = at + 4 if signed else at
    width = 8 if zip64 else 4
    if start + 4 + 2 * width > len(blob):
        return None
    crc = _u32(blob, start)
    if not signed and crc != expected_crc:
        return None
    if width == 8:
        csize = _u64(blob, start + 4)
        usize = _u64(blob, start + 12)
    else:
        csize = _u32(blob, start + 4)
        usize = _u32(blob, start + 8)
    return {"offset": at, "signed": signed, "crc": crc, "compressed_size": csize,
            "uncompressed_size": usize, "length": (start - at) + 4 + 2 * width}


def walk(blob, directory_offset):
    """The local headers a sequential structural walk reaches, and where it stopped.

    The walk never skips a byte it cannot explain. When the local header does not
    carry the size - general purpose bit 3 with zeros in the header - the next
    offset is not in the structure, so the walk stops there rather than scanning
    for something that looks like a descriptor.
    """
    reached = []
    offset = 0
    while offset < directory_offset:
        local = parse_local(blob, offset, directory_offset)
        if local["status"] != "ok":
            return reached, {"offset": offset, "why": local["reason"]}
        if local["flags"] & STREAMED:
            return reached, {"offset": offset,
                             "why": ("general purpose bit 3: the compressed size is not in "
                                     "the local header, so the next offset is not in the "
                                     "structure")}
        end = local["header_end"] + local["resolved_csize"]
        if end > directory_offset:
            return reached, {"offset": offset,
                             "why": ("the declared compressed size runs past the central "
                                     "directory offset")}
        reached.append({"offset": offset, "end": end,
                        "name_bytes": local["name_bytes"]})
        offset = end
    return reached, None


def find_signing_block(blob, directory_offset):
    """The APK signing block immediately before the directory, if there is one."""
    footer = directory_offset - 24
    if footer < 0:
        return None
    if bytes(blob[footer + 8:footer + 24]) != SIGNING_MAGIC:
        return None
    size = _u64(blob, footer)
    start = directory_offset - 8 - size
    if start < 0 or start > footer:
        return None
    if _u64(blob, start) != size:
        return None
    pairs = []
    position = start + 8
    while position + 12 <= footer:
        length = _u64(blob, position)
        if length < 4 or position + 8 + length > footer:
            break
        pair_id = _u32(blob, position + 8)
        pairs.append({"id": "0x%08x" % pair_id, "id_value": pair_id, "length": length - 4})
        position += 8 + length
    return {"offset": start, "end": directory_offset, "size": directory_offset - start,
            "pairs": pairs}


# ---------------------------------------------------------------------------
# The comparison
# ---------------------------------------------------------------------------

def resolve_local(blob, entry, local):
    """The local values with the descriptor applied, and what could not be resolved."""
    resolved = {
        "compression_method": local["method"],
        "general_purpose_flags": local["flags"],
        "crc32": local["crc"],
        "compressed_size": local["resolved_csize"],
        "uncompressed_size": local["resolved_usize"],
    }
    unresolved = []
    descriptor = None
    streamed = bool(local["flags"] & STREAMED)
    if streamed:
        at = local["header_end"] + entry["csize"]
        descriptor = read_descriptor(blob, at, entry["crc"],
                                     zip64=local["zip64_extra"])
        if descriptor is None:
            unresolved.extend(["crc32", "compressed_size", "uncompressed_size"])
        else:
            resolved["crc32"] = descriptor["crc"]
            resolved["compressed_size"] = descriptor["compressed_size"]
            resolved["uncompressed_size"] = descriptor["uncompressed_size"]
    return resolved, unresolved, descriptor


def differences(entry, local, resolved, unresolved):
    """Identity differences, kept apart from the ones the specification explains."""
    central = {
        "name_bytes": entry["name_bytes"],
        "compression_method": entry["method"],
        "general_purpose_flags": entry["flags"],
        "crc32": entry["crc"],
        "compressed_size": entry["csize"],
        "uncompressed_size": entry["usize"],
    }
    # The directory carries a placeholder of its own for a ZIP64 member, and the
    # value that placeholder stands for is in the directory's extra field. Both
    # sides are resolved before they are compared, or every ZIP64 member in every
    # package reads as a difference.
    wanted = []
    if entry["usize"] == 0xFFFFFFFF:
        wanted.append("uncompressed_size")
    if entry["csize"] == 0xFFFFFFFF:
        wanted.append("compressed_size")
    central_zip64 = zip64_values(entry["extra"], wanted) if wanted else {}
    central_resolved = dict(central)
    central_resolved["compressed_size"] = central_zip64.get("compressed_size", entry["csize"])
    central_resolved["uncompressed_size"] = central_zip64.get("uncompressed_size",
                                                              entry["usize"])
    raw = {
        "name_bytes": local["name_bytes"],
        "compression_method": local["method"],
        "general_purpose_flags": local["flags"],
        "crc32": local["crc"],
        "compressed_size": local["csize"],
        "uncompressed_size": local["usize"],
    }
    identity = []
    expected = []
    undetermined = []
    for field in IDENTITY_FIELDS:
        if field == "name_bytes":
            if raw[field] == central[field]:
                continue
            identity.append({"field": field, "local_hex": _hex(raw[field]),
                             "central_hex": _hex(central[field]),
                             "local_text": _text(raw[field]),
                             "central_text": _text(central[field])})
            continue
        if field in unresolved:
            undetermined.append({"field": field, "local": raw[field],
                                 "central": central[field],
                                 "why": ("the local header carries no value for this field "
                                         "and the data descriptor could not be read")})
            continue
        placeholder = None
        if field in ("crc32", "compressed_size", "uncompressed_size"):
            if local["flags"] & STREAMED and raw[field] in (0, 0xFFFFFFFF):
                placeholder = ("general purpose bit 3: the local header carries a placeholder "
                               "and the value is in the data descriptor")
            elif raw[field] == 0xFFFFFFFF:
                placeholder = ("the 32-bit field is 0xffffffff and the value is in the ZIP64 "
                               "extra field")
        if placeholder and resolved[field] is not None:
            row = {"field": field, "local": raw[field], "central": central[field],
                   "resolved_local": resolved[field],
                   "resolved_central": central_resolved[field], "why": placeholder}
            if resolved[field] == central_resolved[field]:
                expected.append(row)
            else:
                identity.append(row)
            continue
        if raw[field] == central[field]:
            continue
        row = {"field": field, "local": raw[field], "central": central[field],
               "resolved_local": resolved[field],
               "resolved_central": central_resolved[field]}
        if resolved[field] == central_resolved[field]:
            row["why"] = ("the two fields differ only in how they are written; the values "
                          "they resolve to are the same")
            expected.append(row)
        else:
            identity.append(row)
    if local["mod_time"] != entry["mod_time"] or local["mod_date"] != entry["mod_date"]:
        expected.append({"field": "last_modification_time",
                         "local": [local["mod_date"], local["mod_time"]],
                         "central": [entry["mod_date"], entry["mod_time"]],
                         "why": ("the two structures are allowed to carry different "
                                 "timestamps; the fields are reported, not counted as "
                                 "identity")})

    local_ids = [field["id"] for field in local["extra"]]
    central_ids = [field["id"] for field in entry["extra"]]
    if local_ids != central_ids:
        only_local = [field_id for field_id in local_ids if field_id not in central_ids]
        only_central = [field_id for field_id in central_ids if field_id not in local_ids]
        named = []
        for field_id in only_local:
            meaning = ALIGNMENT_EXTRA_IDS.get(int(field_id, 16))
            named.append({"id": field_id, "side": "local",
                          "meaning": meaning or "not a field this tool names"})
        for field_id in only_central:
            named.append({"id": field_id, "side": "central",
                          "meaning": "not a field this tool names"})
        expected.append({"field": "extra_field", "local": local_ids, "central": central_ids,
                         "fields": named,
                         "why": ("an extra field on one side only is expected: an "
                                 "alignment field or a timestamp field is written by the "
                                 "build tool, and the central directory does not have to "
                                 "carry it")})
    return identity, expected, undetermined


def extent(entry, local, descriptor):
    """The byte range one member claims, and which structure the range came from."""
    if local and local.get("status") == "ok":
        declared = local["resolved_csize"]
        if not (local["flags"] & STREAMED and declared in (0, 0xFFFFFFFF)):
            return local["offset"], local["header_end"] + declared, "local_header"
        if descriptor is not None:
            return (local["offset"],
                    local["header_end"] + descriptor["compressed_size"] + descriptor["length"],
                    "data_descriptor")
        return local["offset"], local["header_end"] + entry["csize"], "central_directory"
    return None, None, None


def overlaps(ranges):
    """Every pair of member ranges that share a byte."""
    found = []
    usable = [item for item in ranges
              if item.get("start") is not None and item.get("end") is not None
              and item["end"] > item["start"]]
    ordered = sorted(usable, key=lambda item: (item["start"], item["end"]))
    for index, first in enumerate(ordered):
        for second in ordered[index + 1:]:
            if second["start"] >= first["end"]:
                break
            found.append({
                "first": first["name"], "first_range": [first["start"], first["end"]],
                "second": second["name"], "second_range": [second["start"], second["end"]],
                "overlap": [second["start"], min(first["end"], second["end"])],
                "length": min(first["end"], second["end"]) - second["start"],
                "extent_source": first["source"],
            })
    return found


def coverage(blob, ranges):
    """Every byte no structure claims, with what sits on either side of it."""
    claimed = sorted((item["start"], item["end"], item["what"]) for item in ranges
                     if item["end"] is not None and item["end"] > item["start"])
    gaps = []
    position = 0
    previous = "the start of the file"
    for start, end, what in claimed:
        if start > position:
            gaps.append({"start": position, "end": start, "length": start - position,
                         "follows": previous, "precedes": what})
        previous = what
        position = max(position, end)
    if position < len(blob):
        gaps.append({"start": position, "end": len(blob), "length": len(blob) - position,
                     "follows": previous, "precedes": "the end of the file"})
    return gaps


def classify(offset, ranges, gaps, signing_block):
    """Which region a signature occurrence falls in."""
    for item in ranges:
        if item.get("start") is not None and item["start"] <= offset < item["end"]:
            return item["what"]
    if signing_block and signing_block["offset"] <= offset < signing_block["end"]:
        return "inside_apk_signing_block"
    for index, gap in enumerate(gaps):
        if gap["start"] <= offset < gap["end"]:
            return "in_gap" if gap["explained_by"] == "none" else "in_gap_%s" % gap["explained_by"]
    return "outside_every_structure"


def scan_candidates(blob, anchored_offsets, ranges, gaps, signing_block):
    """Every local header signature no anchor reaches, with the region it sits in."""
    candidates = []
    position = blob.find(LOCAL_SIG)
    while position >= 0:
        if position not in anchored_offsets:
            candidates.append({
                "offset": position,
                "region": classify(position, ranges, gaps, signing_block),
                "cannot_determine": True,
                "proven_by": None,
                "why": ("no structure reaches this offset: it is not an offset the central "
                        "directory names and the structural walk does not step through it, "
                        "so its structure and bounds do not prove it is an entry"),
            })
        position = blob.find(LOCAL_SIG, position + 1)
    return candidates


# ---------------------------------------------------------------------------
# The report
# ---------------------------------------------------------------------------

def group_incidents(defects):
    """Give every defect an incident id, so two facts about one link are one incident.

    Two of the defect kinds can be two sides of the same broken link: the directory's
    offset names no local header, and the structural walk reaches a header the directory
    does not name. When exactly one of each is present they are one incident, with the
    relation written on both sides, because the entry that lost its header and the header
    that lost its entry are one link seen from two structures. Every other defect is an
    incident of its own.

    The count that matters to a reader is the incident count, and it is reported beside the
    finding count so the two are never confused: findings 2, incidents 1.
    """
    unanchored = [item for item in defects if item["kind"] == "central_offset_not_local_header"]
    unlisted = [item for item in defects if item["kind"] == "local_entry_missing_from_central"]
    next_id = 1
    if len(unanchored) == 1 and len(unlisted) == 1:
        for item, relation in ((unanchored[0], "one side of a broken link: the directory's "
                                              "offset names no local header"),
                               (unlisted[0], "the other side of the same link: the walk reaches "
                                             "a header the directory does not name")):
            item["incident"] = "incident-%d" % next_id
            item["relation"] = relation
        next_id += 1
    for item in defects:
        if item.get("incident"):
            continue
        item["incident"] = "incident-%d" % next_id
        next_id += 1
    return defects


def analyse(blob):
    """Everything the report states, from the bytes alone."""
    end = parse_end(blob)
    directory_offset = end["directory_offset"]
    entries, directory_note = parse_directory(blob, directory_offset, end["directory_size"])
    walked, walk_stop = walk(blob, directory_offset)
    signing_block = find_signing_block(blob, directory_offset)

    rows = []
    ranges = []
    defects = []
    for entry in entries:
        local = parse_local(blob, entry["local_offset"], directory_offset)
        row = {
            "index": entry["index"],
            "name": entry["name"],
            "name_hex": _hex(entry["name_bytes"]),
            "central": {"offset": entry["central_offset"],
                        "local_offset": entry["local_offset"],
                        "flags": entry["flags"], "method": entry["method"],
                        "crc32": entry["crc"], "compressed_size": entry["csize"],
                        "uncompressed_size": entry["usize"],
                        "extra_field_ids": [field["id"] for field in entry["extra"]]},
            "local": None,
            "anchor": "central_directory",
            "walked": entry["local_offset"] in {item["offset"] for item in walked},
            "identity_differences": [],
            "expected_differences": [],
            "undetermined_fields": [],
        }
        if local["status"] == "ok":
            resolved, unresolved, descriptor = resolve_local(blob, entry, local)
            identity, expected, undetermined = differences(entry, local, resolved,
                                                           unresolved)
            row["local"] = {"offset": local["offset"],
                            "flags": local["flags"], "method": local["method"],
                            "crc32": local["crc"],
                            "compressed_size": local["csize"],
                            "uncompressed_size": local["usize"],
                            "extra_field_ids": [field["id"] for field in local["extra"]],
                            "data_offset": local["header_end"]}
            row["resolved_local"] = resolved
            row["data_descriptor"] = descriptor
            row["identity_differences"] = identity
            row["expected_differences"] = expected
            row["undetermined_fields"] = undetermined
            start, stop, source = extent(entry, local, descriptor)
            if start is not None:
                ranges.append({"start": start, "end": stop, "source": source,
                               "name": entry["name"], "what": "inside_entry_data"})
        else:
            row["local"] = {"status": local["status"], "offset": local["offset"],
                            "reason": local.get("reason")}
            defects.append({"kind": "central_offset_not_local_header",
                            "name": entry["name"], "local_offset": entry["local_offset"],
                            "central_offset": entry["central_offset"],
                            "reason": local["status"],
                            "detail": local.get("reason")})
        rows.append(row)

    seen = {}
    for entry in entries:
        seen.setdefault(entry["name_bytes"], []).append(entry)
    for name_bytes, group in sorted(seen.items()):
        if len(group) > 1:
            defects.append({"kind": "duplicate_entry",
                            "name": group[0]["name"], "name_hex": _hex(name_bytes),
                            "count": len(group),
                            "central_offsets": [item["central_offset"] for item in group],
                            "detail": ("the central directory names this member more than "
                                       "once; a reader that keys by name and a reader that "
                                       "keys by position can disagree about which member the "
                                       "name refers to")})

    for pair in overlaps(ranges):
        defects.append(dict(kind="overlapping_offsets", **pair))

    anchored = {entry["local_offset"] for entry in entries}
    for item in walked:
        ranges.append({"start": item["offset"], "end": item["end"],
                       "source": "structural_walk", "name": _text(item["name_bytes"]),
                       "what": "inside_walked_entry"})
    for item in walked:
        if item["offset"] not in anchored:
            defects.append({"kind": "local_entry_missing_from_central",
                            "name": _text(item["name_bytes"]),
                            "name_hex": _hex(item["name_bytes"]),
                            "local_offset": item["offset"],
                            "range": [item["offset"], item["end"]],
                            "detail": ("the structural walk reaches a local header the "
                                       "central directory does not name")})

    claimed = list(ranges)
    claimed.append({"start": directory_offset, "end": directory_offset + end["directory_size"],
                    "what": "inside_central_directory"})
    claimed.append({"start": end["offset"], "end": len(blob),
                    "what": "inside_end_of_central_directory"})
    if end["zip64"]:
        claimed.append({"start": end["zip64"]["locator_offset"],
                        "end": end["zip64"]["locator_offset"] + 20,
                        "what": "inside_zip64_locator"})
        if end["zip64"]["record"]:
            record = end["zip64"]["record"]
            claimed.append({"start": record["offset"],
                            "end": record["offset"] + record["length"],
                            "what": "inside_zip64_end_record"})

    gaps = coverage(blob, claimed)
    for gap in gaps:
        if signing_block and gap["start"] == signing_block["offset"] \
                and gap["end"] == signing_block["end"]:
            gap["explained_by"] = "apk_signing_block"
        else:
            gap["explained_by"] = "none"

    anchored_offsets = set(anchored) | {item["offset"] for item in walked}
    candidates = scan_candidates(blob, anchored_offsets, ranges, gaps, signing_block)

    group_incidents(defects)
    identity_count = sum(len(row["identity_differences"]) for row in rows)
    undetermined_count = sum(len(row["undetermined_fields"]) for row in rows)
    expected_count = sum(len(row["expected_differences"]) for row in rows)
    counts = {
        "members": len(rows),
        "anchored_central_directory": sum(1 for row in rows if row["anchor"]),
        "walked": len(walked),
        "identity_differences": identity_count,
        "expected_differences": expected_count,
        "undetermined_fields": undetermined_count,
        "defects": len(defects),
        "incidents": len({item["incident"] for item in defects}),
        "candidates": len(candidates),
        "gaps": len(gaps),
        "unexplained_gaps": sum(1 for gap in gaps if gap["explained_by"] == "none"),
    }
    structure = {
        "end_record": {"offset": end["offset"],
                       "comment_length": end["comment_length"],
                       "entries_total": end["entries_total"],
                       "directory_size": end["directory_size"],
                       "directory_offset": directory_offset},
        "zip64": ({"locator_offset": end["zip64"]["locator_offset"],
                   "record_offset": end["zip64"]["record_offset"],
                   "present": end["zip64"]["record"] is not None}
                  if end["zip64"] else None),
        "central_directory": {"offset": directory_offset,
                              "size": end["directory_size"],
                              "entries": len(entries)},
        "signing_block": signing_block,
        "gaps": gaps,
        "walk": {"reached": len(walked),
                 "stopped": walk_stop,
                 "stops_at_the_first_byte_it_cannot_explain": True},
        "not_compared": list(CENTRAL_ONLY_FIELDS),
    }
    return {
        "end": end,
        "structure": structure,
        "entries": rows,
        "defects": defects,
        "candidates": candidates,
        "counts": counts,
        "diagnostics": [directory_note] if directory_note else [],
    }


def _difference_text(difference):
    """One differing field as a reader compares it: the value on each side."""
    if difference["field"] == "name_bytes":
        local = difference.get("local_text") or difference.get("local_hex")
        central = difference.get("central_text") or difference.get("central_hex")
        return "local name %r, central name %r" % (local, central)
    return "local %s, central %s" % (difference.get("local"), difference.get("central"))


def findings_from(analysis):
    """The same facts as findings, for a reader who reads findings and not results."""
    findings = []
    for defect in analysis["defects"]:
        where = defect.get("local_offset", defect.get("first_range"))
        findings.append(_contract.finding(
            title="zip structural defect: %s" % defect["kind"],
            kind="zip_structural_defect_%s" % defect["kind"],
            severity="low", confidence="firm",
            detail="%s at %s, %s%s" % (defect.get("name") or "the directory", where,
                                       defect["incident"],
                                       (", " + defect["relation"]) if defect.get("relation") else ""),
            checked=("the central directory's offsets against the local headers, and the "
                     "structural walk against the directory"),
            why_it_matters=defect.get("detail") or "",
            remediation=("a reader of the central directory and a reader of the local "
                         "headers can disagree about which bytes belong to which member; "
                         "this tool reports the disagreement and does not decide which "
                         "structure to believe"),
            evidence_items=[_contract.evidence("structure", defect["kind"],
                                               json.dumps(defect, sort_keys=True))],
        ))
    for row in analysis["entries"]:
        for difference in row["identity_differences"]:
            findings.append(_contract.finding(
                title="zip identity difference: %s" % difference["field"],
                kind="zip_identity_difference_%s" % difference["field"],
                severity="info", confidence="firm",
                detail=("%s at local offset %s: %s"
                        % (row["name"] or row["name_hex"], row["central"]["local_offset"],
                           _difference_text(difference))),
                checked="the local file header against the central directory entry",
                why_it_matters=("a field that differs between the two structures is a "
                                "position to read, not a conclusion: the tool does not say "
                                "which structure a device would believe, or why they differ"),
                evidence_items=[_contract.evidence("structure", "identity_difference",
                                                   json.dumps(difference, sort_keys=True))],
            ))
    for candidate in analysis["candidates"]:
        findings.append(_contract.finding(
            title="zip orphan signature candidate at %d" % candidate["offset"],
            kind="zip_orphan_signature_candidate",
            severity="info", confidence="tentative",
            detail=("%s at offset %d, %s"
                    % ("a local header signature no structure reaches", candidate["offset"],
                       candidate["region"])),
            checked="every local header signature in the file against both anchors",
            why_it_matters=("a signature inside another member's data or in a gap is not an "
                            "entry until its structure and bounds prove it; this stays "
                            "cannot_determine"),
            evidence_items=[_contract.evidence("structure", "signature_candidate",
                                               json.dumps(candidate, sort_keys=True))],
        ))
    return findings


def build_report(args):
    _contract.count_reads()
    blob = read_blob(args.apk)
    analysis = analyse(blob)
    counts = analysis["counts"]
    findings = findings_from(analysis)
    summary = (
        "%s: %d member(s), %d reached by the structural walk, %d identity difference(s), "
        "%d expected difference(s), %d structural defect(s) in %d incident(s), %d signature "
        "candidate(s) that "
        "cannot be determined, %d gap(s) of which %d unexplained. This is evidence with "
        "positions and both values, not a verdict: a differing field is not called "
        "tampering and a gap is not called a defect."
        % (args.apk, counts["members"], counts["walked"], counts["identity_differences"],
           counts["expected_differences"], counts["defects"], counts["incidents"],
           counts["candidates"],
           counts["gaps"], counts["unexplained_gaps"]))
    results = {
        "apk": {"sha256": hashlib.sha256(blob).hexdigest(), "size": len(blob),
                "is_apk": any(row["name"] == "AndroidManifest.xml"
                              for row in analysis["entries"])},
        "structure": analysis["structure"],
        "entries": analysis["entries"],
        "defects": analysis["defects"],
        "candidates": analysis["candidates"],
        "counts": counts,
        "read_from": ("the ZIP specification (APPNOTE.TXT 6.3.10) and the Android signing "
                      "block layout; nothing was decompressed, extracted or executed"),
    }
    payload = _contract.report(
        tool=TOOL_ID,
        target=args.apk,
        status="completed",
        summary=summary,
        findings=findings,
        results=results,
        diagnostics=analysis["diagnostics"],
    )
    payload["version"] = __version__
    return payload


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--apk", required=True,
                        help="the package being read; a local .apk or .zip file")
    parser.add_argument("--json", action="store_true",
                        help="print the JSON report (the default shape)")
    args = parser.parse_args(argv)
    try:
        payload = build_report(args)
    except Refusal as refusal:
        return _refuse(refusal.kind, refusal.detail)
    print(json.dumps(payload, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
