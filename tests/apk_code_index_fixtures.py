# -*- coding: utf-8 -*-
"""Fixtures for `apk_code_index`, and the result each one must produce.

The tool this exercises is an inventory of what an APK's DEX files *declare* and
*name*: classes, methods, strings and endpoints, each with the file it came from
and the table index or file offset it sits at. The fixtures are built here, byte
by byte, for one reason: the expected numbers have to come from what the builder
wrote rather than from another reader's opinion of what it read.

`EXPECTED` was written before the tool existed. It states, per fixture, the
counts, the exact items that must appear with their source, the status and - for
the shapes that must be refused - the refusal class. `tests/test_apk_code_index.py`
compares the tool's report with this table; it does not compare the tool with
itself.

The builder is the DEX format laid out by hand:

  * a string pool (string_ids plus MUTF-8 string_data), sorted the way the
    format sorts it;
  * a type table that carries more types than there are classes, because a DEX
    references types it does not define and a report that calls the two the same
    number is the report this tool exists to replace;
  * proto_ids and method_ids, including methods that are only *referenced* - a
    class the DEX does not define, called from code it does not carry here;
  * class_defs with class_data: every defined method is written into a class's
    encoded method list, so "defined methods" has a source in the file;
  * no code_item at all. This is an inventory, not a decoder: a method with no
    code is a declaration, and `code_off` is 0 for every method here.

Three fixture families, all of them named in the request that commissioned the
tool: multi-dex (three DEX files), a corrupt DEX (four different corruptions),
and the offset and size boundaries (an item that ends exactly at the last byte
of the file, and an item whose offset is one past it).
"""

from __future__ import annotations

import hashlib
import io
import struct
import zipfile
import zlib

FIXED_ENTRY_TIMESTAMP = (1980, 1, 1, 0, 0, 0)

HEADER_SIZE = 0x70
ENDIAN_TAG = 0x12345678

# Access flags, from the format.
PUBLIC = 0x0001
PRIVATE = 0x0002
STATIC = 0x0008
CONSTRUCTOR = 0x10000

# ---------------------------------------------------------------------------
# The truth the fixtures are built from
# ---------------------------------------------------------------------------
#
# Three DEX files, so a per-file attribution has something to get wrong. The
# classes are split across them unevenly on purpose: classes.dex carries two,
# classes2.dex one, classes3.dex two.
#
# A class is (descriptor, [(name, return type, parameters, access flags)]).
MAIN_CLASSES = [
    ("Lcom/canary/index/MainActivity;", [
        ("onCreate", "V", ("Landroid/os/Bundle;",), PUBLIC),
        ("loadUrl", "V", ("Ljava/lang/String;",), PUBLIC),
        ("<init>", "V", (), CONSTRUCTOR),
    ]),
    ("Lcom/canary/index/SessionStore;", [
        ("read", "Ljava/lang/String;", ("Ljava/lang/String;",), PUBLIC),
        ("write", "V", ("Ljava/lang/String;", "Ljava/lang/String;"), PRIVATE),
    ]),
]

SECOND_CLASSES = [
    ("Lcom/canary/index/UploadService;", [
        ("upload", "V", ("Ljava/lang/String;",), PUBLIC),
        ("schedule", "Z", ("J",), STATIC),
    ]),
]

THIRD_CLASSES = [
    ("Lcom/canary/index/net/Collector;", [
        ("post", "I", ("Ljava/lang/String;", "Ljava/lang/String;"), PUBLIC),
    ]),
    ("Lcom/canary/index/net/Telemetry;", [
        ("flush", "V", (), PUBLIC),
        ("drain", "V", (), PUBLIC),
    ]),
]

# Types a DEX names and does not define. Every one is in a type table, none is in
# a class_def: this is the difference between `referenced_types` and
# `defined_classes`, and the fixture would not be able to show it without them.
EXTRA_TYPES = [
    "Landroid/os/Bundle;",
    "Ljava/lang/String;",
    "Ljava/io/PrintStream;",
    "Ljava/net/HttpURLConnection;",
    "Ljava/util/List;",
    "J",
    "Z",
    "I",
]

# Methods that are referenced and not defined. A method_id entry needs a class
# type and a proto, both of which are in the type table and neither of which is a
# class this DEX defines.
REFERENCED_ONLY_METHODS = [
    ("Ljava/io/PrintStream;", "println", "V", ("Ljava/lang/String;",)),
    ("Ljava/lang/String;", "length", "I", ()),
]

# Strings that are endpoints, with the family the tool must classify them under,
# and the DEX each one is written into.
ENDPOINTS = {
    "classes.dex": [
        ("https://api.canary.invalid/v1/session", "url"),
        ("wss://events.canary.invalid/socket", "url"),
    ],
    "classes2.dex": [
        ("http://127.0.0.1:8080/collect", "url"),
    ],
    "classes3.dex": [
        ("collector.canary.invalid:9000", "host_port"),
        ("telemetry.canary.invalid:443", "host_port"),
    ],
}

# Strings that look like an address and are not one: no scheme, no port, a path
# on its own, a header name, a verb. A classifier that counts any of these has
# widened "endpoint" until the number means nothing.
NOT_ENDPOINTS = [
    "api.canary.invalid",
    "/v1/session",
    "POST",
    "content-type",
    "canary.invalid",
    "android.intent.action.MAIN",
]

# Strings that belong to no class: they are in the pool because the code names
# them, and the inventory reports them as pool members, not as classes.
PLAIN_STRINGS = [
    "canary-index-fixture",
    "session",
    "token",
    "flush",
]

MANIFEST = """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.canary.index">
<uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>
<application android:debuggable="false">
<activity android:name=".MainActivity" android:exported="true"/>
<service android:name=".UploadService" android:exported="false"/>
</application></manifest>"""


def uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _proto_key(return_type, parameters):
    return (return_type, tuple(parameters))


def _shorty(return_type, parameters):
    def one(descriptor):
        if descriptor.startswith("L") or descriptor.startswith("["):
            return "L"
        return descriptor

    return one(return_type) + "".join(one(item) for item in parameters)


def build_index_dex(classes, extra_types=(), referenced_only=(), extra_strings=()):
    """One DEX with a string pool, types, protos, method_ids, class_defs and class_data.

    Returns `(blob, truth)`. `truth` is the file's own account of itself: the
    tables in the order they were written, every class with the file offsets of
    its class_def and its class_data, every method with the index of its
    method_id entry, and every string with the offset of its string_data item.
    """
    # --- types ------------------------------------------------------------
    type_names = []
    for descriptor, _methods in classes:
        if descriptor not in type_names:
            type_names.append(descriptor)
    for descriptor in extra_types:
        if descriptor not in type_names:
            type_names.append(descriptor)
    for return_type, parameters in (
        (return_type, parameters)
        for _descriptor, methods in classes
        for _name, return_type, parameters, _flags in methods
    ):
        for descriptor in (return_type, *parameters):
            if descriptor not in type_names:
                type_names.append(descriptor)
    for owner, _name, return_type, parameters in referenced_only:
        for descriptor in (owner, return_type, *parameters):
            if descriptor not in type_names:
                type_names.append(descriptor)
    type_names.sort()

    # --- protos -----------------------------------------------------------
    proto_keys = []
    for _descriptor, methods in classes:
        for _name, return_type, parameters, _flags in methods:
            key = _proto_key(return_type, parameters)
            if key not in proto_keys:
                proto_keys.append(key)
    for _owner, _name, return_type, parameters in referenced_only:
        key = _proto_key(return_type, parameters)
        if key not in proto_keys:
            proto_keys.append(key)
    proto_keys.sort()

    # --- strings ----------------------------------------------------------
    # Everything the tables point at, plus the pool strings that belong to no
    # table entry, sorted the way the format sorts a string pool.
    string_names = set(type_names)
    string_names.update(_shorty(*key) for key in proto_keys)
    string_names.update(name for _d, methods in classes for name, _r, _p, _f in methods)
    string_names.update(name for _o, name, _r, _p in referenced_only)
    string_names.update(extra_strings)
    string_names.add("CanaryIndex.java")
    string_list = sorted(string_names)
    string_index = {text: position for position, text in enumerate(string_list)}
    type_index = {name: position for position, name in enumerate(type_names)}

    # --- method_ids, sorted the way the format sorts them ------------------
    method_entries = []
    for descriptor, methods in classes:
        for name, return_type, parameters, _flags in methods:
            method_entries.append((descriptor, name, _proto_key(return_type, parameters)))
    for owner, name, return_type, parameters in referenced_only:
        method_entries.append((owner, name, _proto_key(return_type, parameters)))
    method_entries.sort(key=lambda entry: (type_index[entry[0]], string_index[entry[1]],
                                           proto_keys.index(entry[2])))
    method_index = {entry: position for position, entry in enumerate(method_entries)}

    # --- layout -----------------------------------------------------------
    string_ids_off = HEADER_SIZE
    type_ids_off = string_ids_off + 4 * len(string_list)
    proto_ids_off = type_ids_off + 4 * len(type_names)
    method_ids_off = proto_ids_off + 12 * len(proto_keys)
    class_defs_off = method_ids_off + 8 * len(method_entries)
    data_off = class_defs_off + 32 * len(classes)

    data = bytearray()
    string_offsets = []
    for text in string_list:
        string_offsets.append(data_off + len(data))
        data += uleb128(len(text)) + text.encode("utf-8") + b"\x00"

    # Parameter lists, 4-byte aligned, shared per proto.
    parameter_offsets = {}
    for key in proto_keys:
        _return_type, parameters = key
        if not parameters:
            parameter_offsets[key] = 0
            continue
        while (data_off + len(data)) % 4:
            data += b"\x00"
        parameter_offsets[key] = data_off + len(data)
        data += struct.pack("<I", len(parameters))
        for descriptor in parameters:
            data += struct.pack("<H", type_index[descriptor])
        if len(parameters) % 2:
            data += b"\x00\x00"

    # class_data, one item per class, in class_def order.
    class_truth = []
    for descriptor, methods in sorted(classes, key=lambda item: type_index[item[0]]):
        while (data_off + len(data)) % 4:
            data += b"\x00"
        class_data_offset = data_off + len(data)
        direct = []
        virtual = []
        for name, return_type, parameters, flags in methods:
            entry = (descriptor, name, _proto_key(return_type, parameters))
            encoded = (method_index[entry], flags)
            if flags & (STATIC | PRIVATE | CONSTRUCTOR):
                direct.append(encoded)
            else:
                virtual.append(encoded)
        direct.sort()
        virtual.sort()
        item = bytearray()
        item += uleb128(0)              # static fields
        item += uleb128(0)              # instance fields
        item += uleb128(len(direct))
        item += uleb128(len(virtual))
        previous = 0
        for position, flags in direct:
            item += uleb128(position - previous)
            item += uleb128(flags)
            item += uleb128(0)          # code_off: no code in this fixture
            previous = position
        previous = 0
        for position, flags in virtual:
            item += uleb128(position - previous)
            item += uleb128(flags)
            item += uleb128(0)
            previous = position
        data += item
        class_truth.append({
            "name": descriptor,
            "class_def_offset": class_defs_off + 32 * len(class_truth),
            "class_data_offset": class_data_offset,
            "methods": [
                {"class": descriptor, "name": method_entries[position][1],
                 "method_index": position, "class_data_offset": class_data_offset,
                 "has_code": False}
                for position, _flags in direct + virtual
            ],
        })

    file_size = data_off + len(data)

    blob = bytearray()
    blob += b"dex\n035\x00"
    blob += b"\x00" * 4                 # checksum, written below
    blob += b"\x00" * 20                # signature, written below
    blob += struct.pack("<I", file_size)
    blob += struct.pack("<I", HEADER_SIZE)
    blob += struct.pack("<I", ENDIAN_TAG)
    blob += struct.pack("<II", 0, 0)    # link
    blob += struct.pack("<I", 0)        # map_off
    blob += struct.pack("<II", len(string_list), string_ids_off)
    blob += struct.pack("<II", len(type_names), type_ids_off)
    blob += struct.pack("<II", len(proto_keys), proto_ids_off)
    blob += struct.pack("<II", 0, 0)    # field_ids
    blob += struct.pack("<II", len(method_entries), method_ids_off)
    blob += struct.pack("<II", len(classes), class_defs_off)
    blob += struct.pack("<II", len(data), data_off)
    assert len(blob) == HEADER_SIZE, len(blob)

    for offset in string_offsets:
        blob += struct.pack("<I", offset)
    for name in type_names:
        blob += struct.pack("<I", string_index[name])
    for key in proto_keys:
        return_type, parameters = key
        blob += struct.pack("<III", string_index[_shorty(*key)], type_index[return_type],
                            parameter_offsets[key])
    for descriptor, name, key in method_entries:
        blob += struct.pack("<HH", type_index[descriptor], proto_keys.index(key))
        blob += struct.pack("<I", string_index[name])
    for entry in class_truth:
        blob += struct.pack("<IIIIIIII", type_index[entry["name"]], PUBLIC, 0xFFFFFFFF, 0,
                            string_index["CanaryIndex.java"], 0,
                            entry["class_data_offset"], 0)
    blob += data

    blob[12:32] = hashlib.sha1(bytes(blob[32:])).digest()
    blob[8:12] = struct.pack("<I", zlib.adler32(bytes(blob[12:])) & 0xFFFFFFFF)

    endpoints = []
    for position, text in enumerate(string_list):
        family = endpoint_family(text)
        if family:
            endpoints.append({"value": text, "family": family, "string_index": position,
                              "data_offset": string_offsets[position]})

    truth = {
        "size": len(blob),
        "file_size_declared": file_size,
        "data_ends_at_eof": data_off + len(data) == len(blob),
        "counts": {
            "strings": len(string_list),
            "types": len(type_names),
            "protos": len(proto_keys),
            "fields": 0,
            "methods": len(method_entries),
            "classes": len(classes),
        },
        "defined_methods": sum(len(entry["methods"]) for entry in class_truth),
        "classes": class_truth,
        "class_names": [entry["name"] for entry in class_truth],
        "methods": [entry for class_entry in class_truth for entry in class_entry["methods"]],
        "method_names": sorted({entry["name"] for class_entry in class_truth for entry in class_entry["methods"]}),
        "strings": string_list,
        "string_offsets": string_offsets,
        "endpoints": endpoints,
        "referenced_only_methods": [
            {"class": owner, "name": name}
            for owner, name, _return, _parameters in referenced_only
        ],
        "sha256": hashlib.sha256(bytes(blob)).hexdigest(),
    }
    return bytes(blob), truth


def endpoint_family(text: str):
    """The family an endpoint string belongs to, or None.

    Two families and no third: an absolute URL with a scheme, and a host with an
    explicit port. A bare domain is not an endpoint here - half a string pool is
    a domain - and neither is a path on its own.
    """
    lowered = text.strip()
    if not lowered or " " in lowered:
        return None
    for scheme in ("https://", "http://", "wss://", "ws://", "ftp://", "rtsp://"):
        if lowered.startswith(scheme) and len(lowered) > len(scheme):
            return "url"
    host, _, port = lowered.partition(":")
    if port and port.isdigit() and 1 <= len(port) <= 5 and "." in host:
        return "host_port"
    return None


def _entry(name):
    info = zipfile.ZipInfo(name, date_time=FIXED_ENTRY_TIMESTAMP)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o600 << 16
    return info


def _archive(members):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, payload in members:
            archive.writestr(_entry(name), payload)
    return buffer.getvalue()


def build_index_apk(hermes=False):
    """The three-DEX fixture APK, with the truth for every DEX in it."""
    main_dex, main_truth = build_index_dex(
        MAIN_CLASSES, EXTRA_TYPES, REFERENCED_ONLY_METHODS,
        [value for value, _family in ENDPOINTS["classes.dex"]] + NOT_ENDPOINTS + PLAIN_STRINGS)
    second_dex, second_truth = build_index_dex(
        SECOND_CLASSES, [], [], [value for value, _family in ENDPOINTS["classes2.dex"]])
    third_dex, third_truth = build_index_dex(
        THIRD_CLASSES, [], [], [value for value, _family in ENDPOINTS["classes3.dex"]])
    members = [
        ("AndroidManifest.xml", MANIFEST.encode("utf-8")),
        ("classes.dex", main_dex),
        ("classes2.dex", second_dex),
        ("classes3.dex", third_dex),
        ("resources.arsc", b"ARSC" + bytes(range(0, 64))),
    ]
    if hermes:
        members.append(("assets/index.android.bundle", b"\xc6\x1f\xbc\x03" + bytes(60)))
    return _archive(members), {
        "classes.dex": main_truth,
        "classes2.dex": second_truth,
        "classes3.dex": third_truth,
    }


def build_corrupt_apk(kind):
    """An APK whose classes2.dex is corrupt in one named way.

    Every corruption is in the DEX that classes.dex is not, so a report that
    refuses the package has to name the file it refused.
    """
    members, truth = build_index_apk()
    archive = zipfile.ZipFile(io.BytesIO(members))
    payloads = {info.filename: archive.read(info) for info in archive.infolist()}
    blob = bytearray(payloads["classes2.dex"])
    string_ids_off = struct.unpack_from("<I", blob, 0x3C)[0]
    string_count = struct.unpack_from("<I", blob, 0x38)[0]
    class_defs_off = struct.unpack_from("<I", blob, 0x64)[0]
    if kind == "truncated_header":
        blob = blob[:0x40]
    elif kind == "table_past_end":
        # The string table claims more entries than the file holds.
        struct.pack_into("<I", blob, 0x38, string_count + (len(blob) // 4))
    elif kind == "string_offset_past_end":
        # One string_data item sits one byte past the last byte of the file.
        struct.pack_into("<I", blob, string_ids_off, len(blob))
    elif kind == "class_data_past_end":
        struct.pack_into("<I", blob, class_defs_off + 24, len(blob) + 4)
    else:
        raise ValueError("unknown corruption %r" % kind)
    payloads["classes2.dex"] = bytes(blob)
    return _archive([(name, payloads[name]) for name in payloads]), truth


def build_boundary_apk(kind):
    """An APK whose classes2.dex sits exactly on a boundary, or one byte past it.

    `last_byte_exact` is the fixture as the builder writes it: the data section
    ends with the last class's class_data item, so that item's final byte is the
    file's final byte. A reader that refuses an item ending at EOF refuses a
    well-formed DEX.

    `one_past` moves the same class_data item to the first byte past the file.
    There is nothing there, and the refusal has to name classes2.dex.
    """
    members, truth = build_index_apk()
    archive = zipfile.ZipFile(io.BytesIO(members))
    payloads = {info.filename: archive.read(info) for info in archive.infolist()}
    blob = bytearray(payloads["classes2.dex"])
    class_defs_off = struct.unpack_from("<I", blob, 0x64)[0]
    if kind == "last_byte_exact":
        class_data_offset = struct.unpack_from("<I", blob, class_defs_off + 24)[0]
        # The item's own last byte has to be the file's last byte for this
        # fixture to mean anything; the builder lays it out that way already.
        assert class_data_offset < len(blob), class_data_offset
        payloads["classes2.dex"] = bytes(blob)
    elif kind == "one_past":
        struct.pack_into("<I", blob, class_defs_off + 24, len(blob))
        payloads["classes2.dex"] = bytes(blob)
    else:
        raise ValueError("unknown boundary %r" % kind)
    return _archive([(name, payloads[name]) for name in payloads]), truth


def write_apk(directory, name, payload):
    from pathlib import Path

    path = Path(directory) / name
    path.write_bytes(payload)
    return path


# ---------------------------------------------------------------------------
# What each fixture must produce
# ---------------------------------------------------------------------------
#
# Written before the tool. `counts` are the DEX header's own tables; `defined`
# are the entries the class_data items declare; `endpoints` are the strings the
# classifier must name, with the DEX and the index they were written at.
EXPECTED = {
    "clean": {
        "status": "completed",
        "dex_names": ["classes.dex", "classes2.dex", "classes3.dex"],
        # Defined classes and referenced types are different denominators, and
        # the fixture is built so they cannot accidentally be equal.
        "defined_classes": 5,
        "referenced_types_at_least": 12,
        "defined_methods": 10,
        "referenced_methods_at_least": 12,
        "endpoint_count": 5,
        "endpoint_families": {"url": 3, "host_port": 2},
        "hermes": "absent",
    },
    "corrupt": {
        "truncated_header": "dex_malformed",
        "table_past_end": "dex_malformed",
        "string_offset_past_end": "dex_malformed",
        "class_data_past_end": "dex_malformed",
    },
    "boundary": {
        "last_byte_exact": "completed",
        "one_past": "dex_malformed",
    },
    "hermes": {
        "present_member": "assets/index.android.bundle",
        "state": "deferred",
    },
}
