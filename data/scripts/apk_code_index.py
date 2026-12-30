# CATEGORY: Build
"""Inventory the code an APK carries, with the source of every item and every
denominator kept apart.

This answers a narrower question than a decompiler and a wider one than a string
scan: which classes does the package *define*, which types does it only *name*,
which methods does it define, which methods does it only call, how many strings
are in the pools, and which of those strings are endpoints. Every item carries the
DEX it came from and the table index or file offset it sits at, so a reader can
open the file and check the row.

Why the denominators are separate, and stay separate. "4,000 classes" is three
different numbers depending on what is counted: classes the DEX defines, types the
DEX references, and strings that look like class names. A report that adds them up
or divides one by another produces a number that means nothing and reads as if it
means everything. So this tool never states a total across categories and never
prints a percentage: `denominators` lists each count with the table it came from,
defined beside referenced, and the endpoints are reported as a subset of the pool
and not as a share of it.

What this is not. There is no decompilation here and none is claimed: no
expression, no control flow, no type inference, no source recovery. A method is a
row - its class, its name, its index and the class_data item that declares it -
and `code_off` is reported as present or absent, not followed. Reading the
instruction stream is `dex_code`; recovering source is a separate decision, and a
pinned external adapter such as jadx is not part of this tool.

Hermes is out of scope for this build. A Hermes bundle (`assets/index.android.bundle`,
`*.hbc`) is named in the report as present and deferred, and is not opened: reading
an APK and a Hermes bytecode container in the same pass would widen the build past
the loop this capability is meant to close. A file that *is* Hermes bytecode is
refused with `hermes_deferred` rather than parsed as something else.

Declared limits, all of them in the report and none of them silent:

  * an APK over 512 MiB is refused (`too_large`);
  * more than 64 DEX files is refused (`too_many_dex`);
  * a DEX whose header, tables or class_data cannot be walked refuses the package
    (`dex_malformed`) naming the file and the field, instead of reporting the DEX
    files that happened to parse;
  * strings are scanned up to 500,000 per package and defined methods are walked up
    to 200,000; past either ceiling the category is reported as `partial` with
    `exact: false` and the counts it did establish, and `partial` is never
    presented as exact;
  * every list is capped (200 rows by default) and says how many rows it left out.

A caller may tighten a ceiling with `--max-strings`, `--max-methods`,
`--max-dex` and `--list-limit`; a value above the declared ceiling is refused
(`invalid_limit`) rather than quietly widening what this tool promises.

Nothing is sent and nothing is written except the optional `--out` document. The
file on disk is the whole input, and `requests_sent` is 0 because the tool counts
its own traffic rather than asserting it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import sys
import zipfile
import zlib

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name; the insert keeps that true for a caller that runs the
# file directly.
import os as _sibling_os
import sys as _sibling_sys

_sibling_sys.path.insert(0, _sibling_os.path.dirname(_sibling_os.path.abspath(__file__)))
import _contract  # noqa: E402

TOOL = "apk_code_index"
VERSION = "1.0.0"

REFUSAL_CLASSES = (
    "not_a_local_file",
    "not_an_apk",
    "too_large",
    "too_many_dex",
    "dex_malformed",
    "unreadable",
    "hermes_deferred",
    "invalid_limit",
)

APK_MAX_BYTES = 512 * 1024 * 1024
DEX_MAX_FILES = 64
STRING_SCAN_LIMIT = 500_000
METHOD_SCAN_LIMIT = 200_000
LIST_LIMIT = 200

HEADER_SIZE = 0x70
ENDIAN_TAG = 0x12345678
DEX_NAME = re.compile(r"^classes\d*\.dex$")
# A Hermes bundle in an APK, or a bare Hermes bytecode file. Named, never opened.
HERMES_MEMBER = re.compile(r"(?:^|/)(?:index\.android\.bundle|[^/]+\.hbc)$")

# Two endpoint families and no third. An absolute URL with a scheme, and a host
# with an explicit port. A bare domain is not an endpoint here - half a string
# pool is a domain - and a path on its own is not either.
URL_SCHEMES = ("https://", "http://", "wss://", "ws://", "ftp://", "rtsp://")
HOST_PORT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,253}:[0-9]{1,5}$")


class DexError(Exception):
    """A DEX this tool cannot walk, with the class a refusal is reported under."""

    def __init__(self, kind, detail):
        super().__init__(detail)
        self.kind = kind
        self.detail = detail


def _refuse(kind, detail):
    print(json.dumps({"tool": TOOL, "status": "refused",
                      "refusal": {"class": kind, "detail": detail}}, indent=1))
    return 2


def _uleb128(blob, offset, end):
    """One unsigned LEB128 at `offset`, as (value, next_offset)."""
    result = 0
    shift = 0
    while True:
        if offset >= end:
            raise DexError("dex_malformed", "a length field runs past the end of the file")
        byte = blob[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, offset
        shift += 7
        if shift > 35:
            raise DexError("dex_malformed", "a length field is longer than the format allows")


def _table(blob, name, label, offset, count, width):
    """Check one fixed-width table against the file, and return nothing if it fits."""
    if not count:
        return
    if offset < HEADER_SIZE:
        raise DexError("dex_malformed", "%s: the %s table starts inside the header (%d)"
                       % (name, label, offset))
    if offset + count * width > len(blob):
        raise DexError("dex_malformed", "%s: the %s table ends past the end of the file "
                       "(%d entries of %d bytes at %d, file is %d bytes)"
                       % (name, label, count, width, offset, len(blob)))


def endpoint_family(text):
    """The family an endpoint string belongs to, or None.

    The rule is stated here rather than implied by a regex sweep, because the
    number this produces is only meaningful if a reader can disagree with the
    classification and re-count.
    """
    if not text or " " in text:
        return None
    for scheme in URL_SCHEMES:
        if text.startswith(scheme) and len(text) > len(scheme):
            return "url"
    if HOST_PORT.match(text):
        host, _separator, port = text.partition(":")
        if "." in host and 1 <= int(port) <= 65535:
            return "host_port"
    return None


def parse_dex(name, blob, string_budget, method_budget, list_limit):
    """The tables of one DEX, with the source of every item.

    Only what the format puts in fixed-width tables and class_data is read: no
    instruction stream, no debug information, no annotations, no resources. That
    is the part that can be proved from the bytes, and it is the part an inventory
    needs.
    """
    if len(blob) < HEADER_SIZE or blob[:4] != b"dex\n":
        raise DexError("dex_malformed", "%s does not start with a DEX header" % name)
    version = blob[4:8].decode("ascii", "replace").rstrip("\x00")
    file_size, header_size, endian_tag = struct.unpack_from("<III", blob, 32)
    if header_size != HEADER_SIZE:
        raise DexError("dex_malformed", "%s declares a header of %d bytes, not %d"
                       % (name, header_size, HEADER_SIZE))
    if endian_tag != ENDIAN_TAG:
        raise DexError("dex_malformed", "%s declares endian tag %#x; a reverse-endian DEX is "
                       "not read" % (name, endian_tag))

    (string_ids_size, string_ids_off) = struct.unpack_from("<II", blob, 56)
    (type_ids_size, type_ids_off) = struct.unpack_from("<II", blob, 64)
    (proto_ids_size, proto_ids_off) = struct.unpack_from("<II", blob, 72)
    (field_ids_size, field_ids_off) = struct.unpack_from("<II", blob, 80)
    (method_ids_size, method_ids_off) = struct.unpack_from("<II", blob, 88)
    (class_defs_size, class_defs_off) = struct.unpack_from("<II", blob, 96)
    (data_size, data_off) = struct.unpack_from("<II", blob, 104)

    for label, offset, count, width in (
        ("string_ids", string_ids_off, string_ids_size, 4),
        ("type_ids", type_ids_off, type_ids_size, 4),
        ("proto_ids", proto_ids_off, proto_ids_size, 12),
        ("field_ids", field_ids_off, field_ids_size, 8),
        ("method_ids", method_ids_off, method_ids_size, 8),
        ("class_defs", class_defs_off, class_defs_size, 32),
    ):
        _table(blob, name, label, offset, count, width)
    if data_size and data_off + data_size > len(blob):
        raise DexError("dex_malformed", "%s: the data section ends past the end of the file "
                       "(%d bytes at %d, file is %d bytes)"
                       % (name, data_size, data_off, len(blob)))

    limits_hit = []

    def string_index_of(position):
        if position >= string_ids_size:
            raise DexError("dex_malformed", "%s: a table points at string %d, and the pool "
                           "holds %d" % (name, position, string_ids_size))
        return struct.unpack_from("<I", blob, string_ids_off + 4 * position)[0]

    def string_data_offset(position):
        offset = string_index_of(position)
        if offset >= len(blob):
            raise DexError("dex_malformed", "%s: string %d's data item starts at %d, and the "
                           "file is %d bytes" % (name, position, offset, len(blob)))
        return offset

    def decode_string(position):
        offset = string_data_offset(position)
        length, cursor = _uleb128(blob, offset, len(blob))
        end = blob.find(b"\x00", cursor)
        if end < 0:
            raise DexError("dex_malformed", "%s: string %d has no terminator" % (name, position))
        raw = blob[cursor:end]
        text = raw.decode("utf-8", "replace")
        if raw.isascii() and length != len(raw):
            raise DexError("dex_malformed", "%s: string %d declares %d characters and carries "
                           "%d" % (name, position, length, len(raw)))
        return text

    cache = {}

    def string_at(position):
        if position not in cache:
            if len(cache) > 4096:
                cache.clear()
            cache[position] = decode_string(position)
        return cache[position]

    def type_at(position):
        if position >= type_ids_size:
            raise DexError("dex_malformed", "%s: a table points at type %d, and the type table "
                           "holds %d" % (name, position, type_ids_size))
        return string_at(struct.unpack_from("<I", blob, type_ids_off + 4 * position)[0])

    # --- strings, and the endpoints among them ----------------------------
    scanned = min(string_ids_size, max(0, string_budget))
    endpoints = []
    endpoint_count = 0
    for position in range(scanned):
        text = decode_string(position)
        family = endpoint_family(text)
        if family:
            endpoint_count += 1
            if len(endpoints) < list_limit:
                endpoints.append({"value": text, "family": family, "dex": name,
                                  "string_index": position,
                                  "data_offset": string_index_of(position)})
    strings_exact = scanned == string_ids_size
    if not strings_exact:
        limits_hit.append("strings: scanned %d of %d in %s" % (scanned, string_ids_size, name))

    # --- types (referenced) ----------------------------------------------
    type_items = []
    for position in range(min(type_ids_size, list_limit)):
        type_items.append({"name": type_at(position), "dex": name, "type_index": position,
                           "offset": type_ids_off + 4 * position})

    # --- method_ids (referenced) -----------------------------------------
    method_ref_items = []
    for position in range(min(method_ids_size, list_limit)):
        class_idx, proto_idx = struct.unpack_from("<HH", blob, method_ids_off + 8 * position)
        name_idx = struct.unpack_from("<I", blob, method_ids_off + 8 * position + 4)[0]
        method_ref_items.append({
            "class": type_at(class_idx),
            "name": string_at(name_idx),
            "dex": name,
            "method_index": position,
            "offset": method_ids_off + 8 * position,
            "proto_index": proto_idx,
        })

    # --- class_defs (defined) and class_data (defined methods) -----------
    class_items = []
    method_items = []
    defined_methods = 0
    methods_exact = True
    for position in range(class_defs_size):
        base = class_defs_off + 32 * position
        class_idx, access_flags, superclass_idx = struct.unpack_from("<III", blob, base)
        source_file_idx, annotations_off = struct.unpack_from("<II", blob, base + 16)
        class_data_off, static_values_off = struct.unpack_from("<II", blob, base + 24)
        entry = {
            "name": type_at(class_idx),
            "dex": name,
            "class_def_index": position,
            "class_def_offset": base,
            "access_flags": access_flags,
            "superclass": (None if superclass_idx == 0xFFFFFFFF else type_at(superclass_idx)),
            "source_file": (None if source_file_idx == 0xFFFFFFFF else string_at(source_file_idx)),
            "class_data_offset": (None if class_data_off == 0 else class_data_off),
        }
        if len(class_items) < list_limit:
            class_items.append(entry)
        if class_data_off == 0:
            continue
        if class_data_off >= len(blob):
            raise DexError("dex_malformed", "%s: %s's class_data item starts at %d, and the "
                           "file is %d bytes" % (name, entry["name"], class_data_off, len(blob)))
        static_fields, instance_fields, direct_methods, virtual_methods, cursor = _class_data(
            blob, name, class_data_off)
        declared_entries = static_fields + instance_fields + direct_methods + virtual_methods
        if declared_entries > 200_000:
            raise DexError("dex_malformed", "%s: %s's class_data declares %d entries, which is "
                           "not a class any compiler emits"
                           % (name, entry["name"], declared_entries))
        if defined_methods + direct_methods + virtual_methods > max(0, method_budget):
            methods_exact = False
            limits_hit.append("methods: walk stopped at %d defined methods in %s"
                              % (defined_methods, name))
            break
        for method_index, access, code_off, item_offset in _class_methods(
                blob, name, cursor, static_fields + instance_fields,
                direct_methods, virtual_methods):
            defined_methods += 1
            if len(method_items) < list_limit:
                reference = method_reference(blob, name, method_ids_off, method_ids_size,
                                             method_index, type_at, string_at)
                method_items.append({
                    "class": reference["class"],
                    "name": reference["name"],
                    "dex": name,
                    "method_index": method_index,
                    "class_data_offset": class_data_off,
                    "item_offset": item_offset,
                    "access_flags": access,
                    "has_code": bool(code_off),
                })

    checksum_declared = struct.unpack_from("<I", blob, 8)[0]
    checksum_computed = zlib.adler32(blob[12:]) & 0xFFFFFFFF
    return {
        "name": name,
        "sha256": hashlib.sha256(blob).hexdigest(),
        "size": len(blob),
        "version": version,
        "file_size_declared": file_size,
        "file_size_matches": file_size == len(blob),
        "checksum": {"declared": "%08x" % checksum_declared,
                     "computed": "%08x" % checksum_computed,
                     "matches": checksum_declared == checksum_computed},
        "signature": {"declared": blob[12:32].hex(),
                      "computed": hashlib.sha1(blob[32:]).hexdigest(),
                      "matches": blob[12:32] == hashlib.sha1(blob[32:]).digest()},
        "counts": {
            "strings": string_ids_size,
            "types": type_ids_size,
            "protos": proto_ids_size,
            "fields": field_ids_size,
            "methods": method_ids_size,
            "classes": class_defs_size,
        },
        "defined": {
            "classes": class_defs_size,
            "methods": defined_methods,
            "exact": methods_exact,
            "count_is": ("exact" if methods_exact else
                         "lower_bound: the walk stopped at the package ceiling"),
            "source": "class_defs and class_data",
        },
        "referenced": {
            "types": type_ids_size,
            "methods": method_ids_size,
            "source": "type_ids and method_ids",
        },
        "strings": {
            "total": string_ids_size,
            "scanned": scanned,
            "exact": strings_exact,
            "source": "string_ids",
            "endpoints": {
                "count": endpoint_count,
                "count_is": ("exact" if strings_exact else
                             "lower_bound: %d of %d strings were scanned"
                             % (scanned, string_ids_size)),
                "scanned_strings": scanned,
                "exact": strings_exact,
                "items": endpoints,
                "listed": len(endpoints),
                "omitted": max(0, endpoint_count - len(endpoints)),
                "source": "string_data items whose text classifies as an endpoint",
            },
        },
        "type_items": type_items,
        "type_items_listed": len(type_items),
        "method_reference_items": method_ref_items,
        "class_items": class_items,
        "class_items_listed": len(class_items),
        "method_items": method_items,
        "method_items_listed": len(method_items),
        "limits_hit": limits_hit,
        "budget_used": {"strings": scanned, "methods": defined_methods},
    }


def method_reference(blob, name, method_ids_off, method_ids_size, method_index,
                     type_at, string_at):
    """The class and name a method_id entry points at."""
    if method_index >= method_ids_size:
        raise DexError("dex_malformed", "%s: class_data names method %d, and the method table "
                       "holds %d" % (name, method_index, method_ids_size))
    base = method_ids_off + 8 * method_index
    class_idx = struct.unpack_from("<H", blob, base)[0]
    name_idx = struct.unpack_from("<I", blob, base + 4)[0]
    return {"class": type_at(class_idx), "name": string_at(name_idx)}


def _class_data(blob, name, offset):
    """The four counts a class_data item starts with, and where its fields end.

    The counts are read from the file and reported; nothing here assumes a shape
    a compiler would produce, because a hostile DEX is exactly the input this tool
    is pointed at.
    """
    counts = []
    cursor = offset
    for _label in ("static fields", "instance fields", "direct methods", "virtual methods"):
        value, cursor = _uleb128(blob, cursor, len(blob))
        counts.append(value)
    static_fields, instance_fields, direct_methods, virtual_methods = counts
    for _ in range(static_fields + instance_fields):
        _index, cursor = _uleb128(blob, cursor, len(blob))
        _flags, cursor = _uleb128(blob, cursor, len(blob))
    return static_fields, instance_fields, direct_methods, virtual_methods, cursor


def _class_methods(blob, name, cursor, field_count, direct, virtual):
    """Every method a class_data item declares, with the byte the entry sits at.

    `cursor` is the first byte after the encoded fields, which `_class_data` has
    already walked past. An encoded_method is three uleb128s: the diff from the
    previous method index, the access flags, and the code offset (0 when the
    method declares no code).
    """
    previous = 0
    for _ in range(direct):
        item_offset = cursor
        diff, cursor = _uleb128(blob, cursor, len(blob))
        access, cursor = _uleb128(blob, cursor, len(blob))
        code_off, cursor = _uleb128(blob, cursor, len(blob))
        previous += diff
        yield previous, access, code_off, item_offset
    previous = 0
    for _ in range(virtual):
        item_offset = cursor
        diff, cursor = _uleb128(blob, cursor, len(blob))
        access, cursor = _uleb128(blob, cursor, len(blob))
        code_off, cursor = _uleb128(blob, cursor, len(blob))
        previous += diff
        yield previous, access, code_off, item_offset


def _sum_by_dex(dexes, getter):
    out = {}
    for dex in dexes:
        out[dex["name"]] = getter(dex)
    return out


def build_document(dexes, apk, limits, manifest, hermes, list_limit):
    """The report: every count with its denominator, every list with its size."""
    defined_classes = _sum_by_dex(dexes, lambda dex: dex["defined"]["classes"])
    referenced_types = _sum_by_dex(dexes, lambda dex: dex["referenced"]["types"])
    defined_methods = _sum_by_dex(dexes, lambda dex: dex["defined"]["methods"])
    referenced_methods = _sum_by_dex(dexes, lambda dex: dex["referenced"]["methods"])
    strings_total = _sum_by_dex(dexes, lambda dex: dex["strings"]["total"])
    endpoint_count = _sum_by_dex(dexes, lambda dex: dex["strings"]["endpoints"]["count"])

    def total(mapping):
        return sum(mapping.values())

    classes_exact = all(dex["defined"]["classes"] == dex["counts"]["classes"] for dex in dexes)
    methods_exact = all(dex["defined"]["exact"] for dex in dexes)
    strings_exact = all(dex["strings"]["exact"] for dex in dexes)

    # One ceiling on rows for the whole report, not one per DEX: three DEX files
    # with a 200-row cap each would print 600 rows and call it 200.
    def rows(items):
        return items[:list_limit], max(0, len(items) - list_limit)

    class_rows, class_omitted = rows([item for dex in dexes for item in dex["class_items"]])
    method_rows, method_omitted = rows([item for dex in dexes for item in dex["method_items"]])
    reference_rows, reference_omitted = rows(
        [item for dex in dexes for item in dex["method_reference_items"]])
    endpoint_rows, endpoint_omitted = rows(
        [item for dex in dexes for item in dex["strings"]["endpoints"]["items"]])
    type_rows, type_omitted = rows([item for dex in dexes for item in dex["type_items"]])

    return {
        "tool": TOOL,
        "version": VERSION,
        "status": "completed" if (methods_exact and strings_exact) else "partial",
        "apk": apk,
        "manifest": manifest,
        "limits": limits,
        "dex": [
            {key: dex[key] for key in (
                "name", "sha256", "size", "version", "file_size_declared", "file_size_matches",
                "checksum", "signature", "counts", "defined", "referenced", "strings",
                "class_items_listed", "method_items_listed", "limits_hit")}
            for dex in dexes
        ],
        "classes": {
            "defined": {
                "count": total(defined_classes),
                "by_dex": defined_classes,
                "exact": classes_exact,
                "count_is": "exact",
                "source": "class_defs, one entry per class the DEX defines",
                "items": class_rows,
                "listed": len(class_rows),
                "omitted": max(class_omitted,
                               total(defined_classes) - len(class_rows)),
            },
            "referenced_types": {
                "count": total(referenced_types),
                "by_dex": referenced_types,
                "exact": True,
                "source": "type_ids, one entry per type the DEX names - including the classes "
                          "it defines and the types it only refers to",
                "items": type_rows,
                "listed": len(type_rows),
                "omitted": max(type_omitted, total(referenced_types) - len(type_rows)),
            },
        },
        "methods": {
            "defined": {
                "count": total(defined_methods),
                "by_dex": defined_methods,
                "exact": methods_exact,
                "count_is": ("exact" if methods_exact else
                             "lower_bound: the walk stopped at the package ceiling"),
                "source": "class_data direct_methods + virtual_methods, one entry per method "
                          "a class declares",
                "items": method_rows,
                "listed": len(method_rows),
                "omitted": max(method_omitted, total(defined_methods) - len(method_rows)),
            },
            "referenced": {
                "count": total(referenced_methods),
                "by_dex": referenced_methods,
                "exact": True,
                "source": "method_ids, one entry per method the DEX names - the ones it defines "
                          "and the ones it only calls",
                "items": reference_rows,
                "listed": len(reference_rows),
                "omitted": max(reference_omitted,
                               total(referenced_methods) - len(reference_rows)),
            },
        },
        "strings": {
            "total": {
                "count": total(strings_total),
                "by_dex": strings_total,
                # The pool size is the header's own table size, so it is exact
                # even when the scan that classifies the strings was cut short.
                "exact": True,
                "source": "string_ids, one entry per string in every pool",
            },
            "endpoints": {
                "count": total(endpoint_count),
                "by_dex": endpoint_count,
                "exact": strings_exact,
                "count_is": ("exact" if strings_exact else
                             "lower_bound: not every string in the package was scanned"),
                "source": "string_data items whose text classifies as an endpoint; the families "
                          "are an absolute URL with a scheme, and a host with an explicit port",
                "families": ["url", "host_port"],
                "items": endpoint_rows,
                "listed": len(endpoint_rows),
                "omitted": max(endpoint_omitted, total(endpoint_count) - len(endpoint_rows)),
            },
        },
        # The three denominators, side by side and never added up. A reader who
        # wants one number has to choose a row; the report will not choose for
        # them by printing a total that mixes a defined class with a referenced
        # type and a string.
        "denominators": [
            {"category": "classes",
             "defined": total(defined_classes),
             "defined_source": "class_defs",
             "referenced": total(referenced_types),
             "referenced_source": "type_ids",
             "exact": classes_exact},
            {"category": "methods",
             "defined": total(defined_methods),
             "defined_source": "class_data",
             "referenced": total(referenced_methods),
             "referenced_source": "method_ids",
             "exact": methods_exact},
            {"category": "strings",
             "total": total(strings_total),
             "total_source": "string_ids",
             "classified": total(endpoint_count),
             "classified_source": "endpoint families",
             "exact": strings_exact},
        ],
        "combined_ratio": {
            "stated": False,
            "why": "defined classes, referenced types, defined methods, referenced methods and "
                   "strings are different denominators; a total or a percentage across them "
                   "would be a number with no meaning",
        },
        "decompilation": {
            "claimed": False,
            "why": "this is an inventory of the tables a DEX declares, not source recovery: no "
                   "instruction stream is decoded, no expression or control flow is inferred, "
                   "and no external decompiler runs here",
        },
        "hermes": hermes,
        "limits_hit": [note for dex in dexes for note in dex["limits_hit"]],
    }


def hermes_state(entries):
    """Whether a Hermes bundle is present, and the fact that it was not opened."""
    present = [entry.filename for entry in entries if HERMES_MEMBER.search(entry.filename)]
    if not present:
        return {"present": False, "state": "absent",
                "note": "no Hermes bundle member in this container"}
    return {
        "present": True,
        "state": "deferred",
        "members": present,
        "note": "a Hermes bundle is named and not opened: reading an APK and a Hermes "
                "bytecode container in the same pass is a separate build decision",
    }


def read_package(archive, entries):
    """The manifest's package name, or None with the reason it could not be read."""
    import android_manifest_audit as manifest_audit

    matches = [entry for entry in entries if entry.filename == "AndroidManifest.xml"]
    if len(matches) != 1:
        return None, "the container has %d AndroidManifest.xml members" % len(matches)
    try:
        with archive.open(matches[0]) as handle:
            payload = handle.read(4 * 1024 * 1024 + 1)
        root = manifest_audit.xml(payload)
        return root.get("package"), None
    except Exception as failure:  # noqa: BLE001 - a manifest this tool cannot read is a note
        return None, "the manifest could not be read for the package name: %s" % failure


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--apk", required=True, help="local .apk file; nothing is installed or run")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--out", help="write the full document to this path, and nowhere else")
    parser.add_argument("--max-strings", type=int, default=STRING_SCAN_LIMIT,
                        help="strings scanned per package; at most %d" % STRING_SCAN_LIMIT)
    parser.add_argument("--max-methods", type=int, default=METHOD_SCAN_LIMIT,
                        help="defined methods walked per package; at most %d" % METHOD_SCAN_LIMIT)
    parser.add_argument("--max-dex", type=int, default=DEX_MAX_FILES,
                        help="DEX files read; at most %d" % DEX_MAX_FILES)
    parser.add_argument("--list-limit", type=int, default=LIST_LIMIT,
                        help="rows listed per table; at most %d" % LIST_LIMIT)
    args = parser.parse_args(argv)

    # The evidence this run stands on: the tool counts its own traffic and its own
    # reads rather than asserting either.
    _contract.count_requests()
    _contract.count_reads()

    for label, value, ceiling in (("--max-strings", args.max_strings, STRING_SCAN_LIMIT),
                                  ("--max-methods", args.max_methods, METHOD_SCAN_LIMIT),
                                  ("--max-dex", args.max_dex, DEX_MAX_FILES),
                                  ("--list-limit", args.list_limit, LIST_LIMIT)):
        if value < 1:
            return _refuse("invalid_limit", "%s must be at least 1, not %d" % (label, value))
        if value > ceiling:
            return _refuse("invalid_limit", "%s cannot be raised above the declared ceiling: "
                           "%d asked, %d is the ceiling" % (label, value, ceiling))

    path = args.apk
    if re.match(r"^[a-z]+://", path, re.I):
        return _refuse("not_a_local_file", "%r is a remote target; this tool reads a file on disk"
                       % path)
    if not os.path.isfile(path):
        return _refuse("not_a_local_file", "%r is not a file this tool can read" % path)
    if os.path.getsize(path) > APK_MAX_BYTES:
        return _refuse("too_large", "%r is %d bytes; this tool reads at most %d"
                       % (path, os.path.getsize(path), APK_MAX_BYTES))
    if HERMES_MEMBER.search(os.path.basename(path)):
        return _refuse("hermes_deferred", "%r is Hermes bytecode; this build inventories APKs and "
                       "leaves Hermes to a separate decision" % path)

    try:
        archive = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as failure:
        return _refuse("not_an_apk", "%r could not be opened as a ZIP container: %s"
                       % (path, failure))
    except Exception as failure:  # noqa: BLE001 - any failure to open is a refusal, not a result
        return _refuse("unreadable", "%r could not be read: %s" % (path, failure))

    with archive:
        entries = archive.infolist()
        dex_entries = sorted((entry for entry in entries if DEX_NAME.match(entry.filename)),
                             key=lambda entry: (len(entry.filename), entry.filename))
        if not dex_entries:
            return _refuse("not_an_apk", "%r carries no classes*.dex member" % path)
        if len(dex_entries) > args.max_dex:
            return _refuse("too_many_dex", "%r carries %d DEX files; this run reads at most %d"
                           % (path, len(dex_entries), args.max_dex))

        package, manifest_note = read_package(archive, entries)
        diagnostics = [manifest_note] if manifest_note else []
        hermes = hermes_state(entries)

        dexes = []
        strings_left = args.max_strings
        methods_left = args.max_methods
        for entry in dex_entries:
            try:
                with archive.open(entry) as handle:
                    blob = handle.read(APK_MAX_BYTES + 1)
            except Exception as failure:  # noqa: BLE001
                return _refuse("unreadable", "%r: %s could not be read: %s"
                               % (path, entry.filename, failure))
            try:
                dex = parse_dex(entry.filename, blob, strings_left, methods_left,
                                args.list_limit)
                dexes.append(dex)
                strings_left -= dex["budget_used"]["strings"]
                methods_left -= dex["budget_used"]["methods"]
            except DexError as failure:
                return _refuse(failure.kind, failure.detail)
            except (struct.error, IndexError, ValueError, OverflowError) as failure:
                return _refuse("dex_malformed", "%s: the tables could not be walked: %s"
                               % (entry.filename, failure))

    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1 << 20)
            if not chunk:
                break
            digest.update(chunk)
    apk = {
        "path": path,
        "sha256": digest.hexdigest(),
        "size": os.path.getsize(path),
        "package": package,
        "dex_files": [dex["name"] for dex in dexes],
    }
    limits = {
        "apk_max_bytes": APK_MAX_BYTES,
        "dex_max_files": args.max_dex,
        "dex_max_files_ceiling": DEX_MAX_FILES,
        "strings_scanned_per_package": args.max_strings,
        "strings_scanned_ceiling": STRING_SCAN_LIMIT,
        "defined_methods_walked_per_package": args.max_methods,
        "defined_methods_ceiling": METHOD_SCAN_LIMIT,
        "rows_listed_per_table": args.list_limit,
        "rows_listed_ceiling": LIST_LIMIT,
    }
    document = build_document(dexes, apk, limits, {"package": package}, hermes,
                              args.list_limit)

    if args.out:
        payload_bytes = json.dumps(document, indent=1, sort_keys=True).encode("utf-8")
        with open(args.out, "wb") as handle:
            handle.write(payload_bytes)
        document["full_document"] = {
            "path": args.out,
            "sha256": hashlib.sha256(payload_bytes).hexdigest(),
            "bytes": len(payload_bytes),
        }

    status = document["status"]
    summary = (
        "%s: %s; %d DEX, %d defined class(es) against %d referenced type(s), %d defined "
        "method(s) against %d referenced method(s), %d string(s) with %d endpoint(s)."
        % (package or os.path.basename(path), status, len(dexes),
           document["classes"]["defined"]["count"],
           document["classes"]["referenced_types"]["count"],
           document["methods"]["defined"]["count"],
           document["methods"]["referenced"]["count"],
           document["strings"]["total"]["count"],
           document["strings"]["endpoints"]["count"])
    )
    payload = _contract.report(
        tool=TOOL,
        target=package or os.path.basename(path),
        status=status,
        summary=summary,
        findings=[],
        results=document,
        diagnostics=diagnostics,
        extra={"apk_sha256": apk["sha256"], "version": VERSION},
    )

    if args.json:
        print(json.dumps(payload, indent=1))
        return 0

    print(summary)
    for dex in dexes:
        print("  %-14s %d class(es), %d method(s) defined, %d string(s), %d endpoint(s)"
              % (dex["name"], dex["defined"]["classes"], dex["defined"]["methods"],
                 dex["strings"]["total"], dex["strings"]["endpoints"]["count"]))
    for note in document["limits_hit"]:
        print("  limit: %s" % note)
    for note in diagnostics:
        print("  diagnostic: %s" % note)
    if hermes.get("present"):
        print("  hermes: %s" % hermes["note"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
