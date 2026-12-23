"""Read an APK's code, not just its strings: which method loads which literal, which method it calls, which type it builds - and which of those literals is a credential.

`apk_surface` answers what a package carries. It says so in its own limits: every
string is attributed to the DEX that carries it and not to the class or the method
that uses it, because that needs the instruction stream and a decoder it does not
have. This is that decoder, and it is the difference between "this package contains
a Slack token somewhere" and "`SyncService.upload` loads it and hands it to an HTTP
client":

  * proto_ids, method_ids, field_ids, class_data and code_item, walked from the
    header the way the format lays them out;
  * the instruction stream of every method, decoded far enough to resolve the
    references it carries: const-string and const-string/jumbo, every invoke
    variant, every field access, and the type references (new-instance,
    const-class, check-cast, instance-of, new-array);
  * the walk has to land exactly on the last instruction the method declares. A
    decoder that loses the thread and keeps going produces a method nobody wrote,
    so a stream that does not end where the header says is refused rather than
    reported;
  * a sha256 per method over its own instruction bytes, so two builds can be
    compared method by method instead of by file hash;
  * the credential pass over the literals the code actually loads, through the
    same detector the rest of this catalogue uses (`engine/secrets.py`: provider
    shapes, assignment with entropy, a value that is code and not a credential),
    with each hit attributed to the method that loads it and its value redacted;
  * an inventory of the API families a hunt starts from: process execution,
    reflection, dynamic code loading, crypto, WebView bridges, SMS.

Nothing is installed, unpacked or executed and nothing is sent: the file on disk is
the whole input.

Declared limits: zero network requests and one local file; a DEX whose header,
tables, class data or instruction stream cannot be walked refuses the package with
`dex_malformed` rather than reporting the methods that happened to parse; the
decoder resolves references and does not decompile - there is no expression, no
control flow and no type inference here; a method with no code is reported as a
declaration with no instructions; debug information, annotations and tries are not
read; resources.arsc is not read; and a credential-shaped literal in a method is
reported redacted, because a report that carries the secret is a second leak.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import struct
import sys
import zipfile
import zlib

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports; the insert is for a caller that runs the file directly.
import os as _sibling_os
import sys as _sibling_sys

_sibling_sys.path.insert(0, _sibling_os.path.dirname(_sibling_os.path.abspath(__file__)))
import _contract  # noqa: E402

BASE_DIR = _sibling_os.path.dirname(_sibling_os.path.dirname(_sibling_os.path.dirname(
    _sibling_os.path.abspath(__file__))))
if BASE_DIR not in _sibling_sys.path:
    _sibling_sys.path.insert(0, BASE_DIR)
from engine import secrets as secret_engine  # noqa: E402

REFUSAL_CLASSES = (
    "not_a_local_file",
    "not_an_apk",
    "too_large",
    "dex_malformed",
    "unreadable",
)

ARCHIVE_LIMIT = 512 * 1024 * 1024
DEX_NAME = re.compile(r"^classes\d*\.dex$")
CLASS_SAMPLE = 40
METHOD_SAMPLE = 25
STRING_SAMPLE = 12
CALL_SAMPLE = 12
FULL_DOCUMENT_PREFIX = "dex_code-full-"
STRING_PREVIEW = 160

# Instruction formats and how many 16-bit units each one occupies. The walk needs
# the width of every instruction it meets, because the only way to the next
# instruction is over the last one.
FORMAT_WIDTH = {
    "10x": 1, "12x": 1, "11n": 1, "11x": 1, "10t": 1,
    "20t": 2, "22x": 2, "21t": 2, "21s": 2, "21h": 2, "21c": 2,
    "23x": 2, "22b": 2, "22t": 2, "22s": 2, "22c": 2,
    "30t": 3, "32x": 3, "31i": 3, "31t": 3, "31c": 3, "35c": 3, "3rc": 3,
    "45cc": 4, "4rcc": 4, "51l": 5,
}

OPCODES = {}


def _opcodes(opcodes, name, fmt):
    for opcode in opcodes:
        OPCODES[opcode] = (name, fmt)


_opcodes(range(0x00, 0x01), "nop", "10x")
_opcodes(range(0x01, 0x02), "move", "12x")
_opcodes(range(0x02, 0x03), "move/from16", "22x")
_opcodes(range(0x03, 0x04), "move/16", "32x")
_opcodes(range(0x04, 0x05), "move-wide", "12x")
_opcodes(range(0x05, 0x06), "move-wide/from16", "22x")
_opcodes(range(0x06, 0x07), "move-wide/16", "32x")
_opcodes(range(0x07, 0x08), "move-object", "12x")
_opcodes(range(0x08, 0x09), "move-object/from16", "22x")
_opcodes(range(0x09, 0x0a), "move-object/16", "32x")
_opcodes(range(0x0a, 0x0e), "move-result", "11x")
_opcodes(range(0x0e, 0x0f), "return-void", "10x")
_opcodes(range(0x0f, 0x12), "return", "11x")
_opcodes(range(0x12, 0x13), "const/4", "11n")
_opcodes(range(0x13, 0x14), "const/16", "21s")
_opcodes(range(0x14, 0x15), "const", "31i")
_opcodes(range(0x15, 0x16), "const/high16", "21h")
_opcodes(range(0x16, 0x17), "const-wide/16", "21s")
_opcodes(range(0x17, 0x18), "const-wide/32", "31i")
_opcodes(range(0x18, 0x19), "const-wide", "51l")
_opcodes(range(0x19, 0x1a), "const-wide/high16", "21h")
_opcodes(range(0x1a, 0x1b), "const-string", "21c")
_opcodes(range(0x1b, 0x1c), "const-string/jumbo", "31c")
_opcodes(range(0x1c, 0x1d), "const-class", "21c")
_opcodes(range(0x1d, 0x1f), "monitor", "11x")
_opcodes(range(0x1f, 0x20), "check-cast", "21c")
_opcodes(range(0x20, 0x21), "instance-of", "22c")
_opcodes(range(0x21, 0x22), "array-length", "12x")
_opcodes(range(0x22, 0x23), "new-instance", "21c")
_opcodes(range(0x23, 0x24), "new-array", "22c")
_opcodes(range(0x24, 0x25), "filled-new-array", "35c")
_opcodes(range(0x25, 0x26), "filled-new-array/range", "3rc")
_opcodes(range(0x26, 0x27), "fill-array-data", "31t")
_opcodes(range(0x27, 0x28), "throw", "11x")
_opcodes(range(0x28, 0x29), "goto", "10t")
_opcodes(range(0x29, 0x2a), "goto/16", "20t")
_opcodes(range(0x2a, 0x2b), "goto/32", "30t")
_opcodes(range(0x2b, 0x2c), "packed-switch", "31t")
_opcodes(range(0x2c, 0x2d), "sparse-switch", "31t")
_opcodes(range(0x2d, 0x32), "cmp", "23x")
_opcodes(range(0x32, 0x38), "if-test", "22t")
_opcodes(range(0x38, 0x3e), "if-testz", "21t")
_opcodes(range(0x44, 0x52), "arrayop", "23x")
_opcodes(range(0x52, 0x60), "fieldop", "22c")
_opcodes(range(0x60, 0x6e), "staticop", "21c")
_opcodes(range(0x6e, 0x73), "invoke", "35c")
_opcodes(range(0x74, 0x79), "invoke/range", "3rc")
_opcodes(range(0x7b, 0x90), "unop", "12x")
_opcodes(range(0x90, 0xb0), "binop", "23x")
_opcodes(range(0xb0, 0xd0), "binop/2addr", "12x")
_opcodes(range(0xd0, 0xd8), "binop/lit16", "22s")
_opcodes(range(0xd8, 0xe3), "binop/lit8", "22b")
_opcodes(range(0xfa, 0xfb), "invoke-polymorphic", "45cc")
_opcodes(range(0xfb, 0xfc), "invoke-polymorphic/range", "4rcc")
_opcodes(range(0xfc, 0xfd), "invoke-custom", "35c")
_opcodes(range(0xfd, 0xfe), "invoke-custom/range", "3rc")
_opcodes(range(0xfe, 0xff), "const-method-handle", "21c")
_opcodes(range(0xff, 0x100), "const-method-type", "21c")

PAYLOAD_PACKED = 0x0100
PAYLOAD_SPARSE = 0x0200
PAYLOAD_ARRAY = 0x0300

# The API families a hunt starts from. Each entry is (family, owner descriptor,
# member name, severity, why). A member name of None matches any member of the
# class, which is how a family that is entirely worth naming is written.
API_FAMILIES = (
    ("process_exec", "Ljava/lang/Runtime;", "exec", "high",
     "a process started from an app runs with the app's own uid: the command and its arguments are a shell on the device"),
    ("process_exec", "Ljava/lang/ProcessBuilder;", "start", "high",
     "a process started from an app runs with the app's own uid: the command and its arguments are a shell on the device"),
    ("reflection", "Ljava/lang/Class;", "forName", "medium",
     "a class name chosen at run time is a string that can come from the server, and the method behind it is reached without a compile-time reference"),
    ("reflection", "Ljava/lang/reflect/Method;", "invoke", "medium",
     "a method invoked reflectively is a call no static reader can follow to its target"),
    ("dynamic_code", "Ldalvik/system/DexClassLoader;", None, "high",
     "a DEX loaded at run time is code the package's own signature does not cover"),
    ("dynamic_code", "Ldalvik/system/PathClassLoader;", None, "medium",
     "a class loader pointed at a writable path loads code the signature does not cover"),
    ("webview_bridge", "Landroid/webkit/WebView;", "addJavascriptInterface", "high",
     "every method exposed to the WebView's JavaScript is reachable from any page that loads in it"),
    ("webview_bridge", "Landroid/webkit/WebSettings;", "setJavaScriptEnabled", "medium",
     "JavaScript enabled in a WebView is the precondition for a bridge or a loaded page reaching the app"),
    ("crypto", "Ljavax/crypto/Cipher;", "getInstance", "low",
     "the transform named here decides whether the app's encryption is a real one"),
    ("crypto", "Ljava/security/MessageDigest;", "getInstance", "low",
     "the digest named here decides whether a stored hash is worth storing"),
    ("sms", "Landroid/telephony/SmsManager;", "sendTextMessage", "high",
     "a message sent from the app is billed to the person holding the phone"),
    ("file_write", "Ljava/io/FileOutputStream;", None, "low",
     "where a file is written decides whether another app can read it"),
)

SEVERITY_BY_SHAPE = {
    "private_key": "critical",
    "slack_token": "critical",
    "stripe_live": "critical",
    "github_token": "critical",
    "aws_access_key_id": "high",
    "google_api_key": "high",
    "jwt": "high",
    "stripe_test": "medium",
    "assignment": "medium",
}


class DexError(Exception):
    """A DEX this tool cannot walk, with the class a refusal is reported under."""

    def __init__(self, kind, detail):
        super().__init__(detail)
        self.kind = kind
        self.detail = detail


def _refuse(kind, detail):
    print(json.dumps({"tool": "dex_code", "status": "refused",
                      "refusal": {"class": kind, "detail": detail}}, indent=1))
    return 2


def _uleb128(blob, offset):
    result = 0
    shift = 0
    while True:
        if offset >= len(blob):
            raise DexError("dex_malformed", "a length field runs past the end of the file")
        byte = blob[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, offset
        shift += 7
        if shift > 35:
            raise DexError("dex_malformed", "a length field is longer than the format allows")


def _u16(blob, unit):
    return struct.unpack_from("<H", blob, unit * 2)[0]


def _u32(blob, unit):
    return struct.unpack_from("<I", blob, unit * 2)[0]


def parse_dex(name, blob):
    """The tables and the code of one DEX, or the reason it cannot be walked."""
    if len(blob) < 0x70 or blob[:4] != b"dex\n":
        raise DexError("dex_malformed", "%s does not start with a DEX header" % name)
    version = blob[4:8].decode("ascii", "replace").rstrip("\x00")
    file_size, header_size, endian_tag = struct.unpack_from("<III", blob, 32)
    if header_size != 0x70:
        raise DexError("dex_malformed", "%s declares a header of %d bytes, not 112" % (name, header_size))
    if endian_tag != 0x12345678:
        raise DexError("dex_malformed", "%s declares endian tag %#x; a reverse-endian DEX is not read"
                       % (name, endian_tag))
    if file_size != len(blob):
        raise DexError("dex_malformed", "%s declares %d bytes and carries %d"
                       % (name, file_size, len(blob)))

    tables = {}
    for label, offset_at in (("string_ids", 56), ("type_ids", 64), ("proto_ids", 72),
                             ("field_ids", 80), ("method_ids", 88), ("class_defs", 96)):
        size, offset = struct.unpack_from("<II", blob, offset_at)
        tables[label] = (size, offset)
    widths = {"string_ids": 4, "type_ids": 4, "proto_ids": 12, "field_ids": 8,
              "method_ids": 8, "class_defs": 32}
    for label, (size, offset) in tables.items():
        if size and offset + size * widths[label] > len(blob):
            raise DexError("dex_malformed", "%s: the %s table ends past the end of the file (%d entries at %d)"
                           % (name, label, size, offset))

    string_ids_size, string_ids_off = tables["string_ids"]
    strings = []
    for position in range(string_ids_size):
        offset = struct.unpack_from("<I", blob, string_ids_off + 4 * position)[0]
        length, cursor = _uleb128(blob, offset)
        end = blob.find(b"\x00", cursor)
        if end < 0:
            raise DexError("dex_malformed", "%s: string %d has no terminator" % (name, position))
        raw = blob[cursor:end]
        text = raw.decode("utf-8", "replace")
        strings.append(text)
        if raw.isascii() and length != len(raw):
            raise DexError("dex_malformed", "%s: string %d declares %d characters and carries %d"
                           % (name, position, length, len(raw)))

    def string_at(index):
        if index >= len(strings):
            raise DexError("dex_malformed", "%s: a reference names string %d of %d"
                           % (name, index, len(strings)))
        return strings[index]

    type_ids_size, type_ids_off = tables["type_ids"]
    types = [string_at(struct.unpack_from("<I", blob, type_ids_off + 4 * position)[0])
             for position in range(type_ids_size)]

    def type_at(index):
        if index >= len(types):
            raise DexError("dex_malformed", "%s: a reference names type %d of %d"
                           % (name, index, len(types)))
        return types[index]

    proto_ids_size, proto_ids_off = tables["proto_ids"]
    protos = []
    for position in range(proto_ids_size):
        shorty, returns, _params = struct.unpack_from("<III", blob, proto_ids_off + 12 * position)
        protos.append({"shorty": string_at(shorty), "returns": type_at(returns), "params": []})

    field_ids_size, field_ids_off = tables["field_ids"]
    fields = []
    for position in range(field_ids_size):
        class_idx, type_idx, name_idx = struct.unpack_from("<HHI", blob, field_ids_off + 8 * position)
        fields.append({"owner": type_at(class_idx), "type": type_at(type_idx),
                       "name": string_at(name_idx)})

    method_ids_size, method_ids_off = tables["method_ids"]
    methods = []
    for position in range(method_ids_size):
        class_idx, proto_idx, name_idx = struct.unpack_from("<HHI", blob, method_ids_off + 8 * position)
        if proto_idx >= len(protos):
            raise DexError("dex_malformed", "%s: method %d names proto %d of %d"
                           % (name, position, proto_idx, len(protos)))
        methods.append({"owner": type_at(class_idx), "proto": protos[proto_idx],
                        "name": string_at(name_idx)})

    class_defs_size, class_defs_off = tables["class_defs"]
    classes = []
    for position in range(class_defs_size):
        base = class_defs_off + 32 * position
        class_idx, access, superclass, interfaces, source, annotations, class_data_off, values = \
            struct.unpack_from("<IIIIIIII", blob, base)
        classes.append({
            "descriptor": type_at(class_idx),
            "access_flags": access,
            "class_data_off": class_data_off,
            "methods": [],
        })

    for klass in classes:
        if not klass["class_data_off"]:
            continue
        cursor = klass["class_data_off"]
        counts = []
        for _ in range(4):
            value, cursor = _uleb128(blob, cursor)
            counts.append(value)
        static_fields, instance_fields, direct_methods, virtual_methods = counts
        for _ in range(static_fields + instance_fields):
            _, cursor = _uleb128(blob, cursor)
            _, cursor = _uleb128(blob, cursor)
        for group, is_direct in ((direct_methods, True), (virtual_methods, False)):
            method_index = 0
            for _ in range(group):
                diff, cursor = _uleb128(blob, cursor)
                access, cursor = _uleb128(blob, cursor)
                code_off, cursor = _uleb128(blob, cursor)
                method_index += diff
                if method_index >= len(methods):
                    raise DexError("dex_malformed", "%s: %s declares method %d of %d"
                                   % (name, klass["descriptor"], method_index, len(methods)))
                record = dict(methods[method_index])
                record["access_flags"] = access
                record["direct"] = is_direct
                record["code"] = _read_code(name, blob, code_off) if code_off else None
                klass["methods"].append(record)

    checksum_declared = struct.unpack_from("<I", blob, 8)[0]
    return {
        "name": name,
        "sha256": hashlib.sha256(blob).hexdigest(),
        "size": len(blob),
        "version": version,
        "checksum": {
            "declared": "%08x" % checksum_declared,
            "computed": "%08x" % (zlib.adler32(blob[12:]) & 0xFFFFFFFF),
        },
        "signature": {
            "declared": blob[12:32].hex(),
            "computed": hashlib.sha1(blob[32:]).hexdigest(),
        },
        "counts": {"strings": len(strings), "types": len(types), "protos": len(protos),
                   "fields": len(fields), "methods": len(methods), "classes": len(classes)},
        "classes": classes,
        "strings": strings,
        # The resolution tables, kept beside the walk so a reference index is
        # always checked against the table the header named.
        "_methods": methods,
        "_fields": fields,
        "_types": types,
    }


def _read_code(name, blob, code_off):
    """One code_item, its instructions decoded far enough to resolve its references."""
    if code_off + 16 > len(blob):
        raise DexError("dex_malformed", "%s: a code_item at %d starts past the end of the file"
                       % (name, code_off))
    registers, ins, outs, tries, debug, units = struct.unpack_from("<HHHHII", blob, code_off)
    start = code_off + 16
    end = start + units * 2
    if end > len(blob):
        raise DexError("dex_malformed", "%s: the instructions at %d claim %d units and the file ends"
                       % (name, code_off, units))
    insns = blob[start:end]
    references = _walk(name, insns, units, code_off)
    references.update({
        "registers": registers, "ins": ins, "outs": outs, "tries": tries,
        "units": units,
        "digest": hashlib.sha256(insns).hexdigest(),
    })
    return references


def _walk(name, insns, units, code_off):
    """Walk one method's instruction stream and collect what it refers to.

    The walk is the check: every instruction's width comes from its format, so a
    stream that does not end exactly at the declared unit count is a stream this
    decoder lost, and that refuses the package instead of reporting a method that
    was never written.
    """
    found = {"strings": [], "calls": [], "fields": [], "types": [], "call_sites": [],
             "instructions": 0}
    position = 0
    while position < units:
        unit = _u16(insns, position)
        opcode = unit & 0xFF
        if opcode == 0x00 and unit != 0x0000:
            if unit == PAYLOAD_PACKED:
                size = _u16(insns, position + 1)
                width = 4 + 2 * size
            elif unit == PAYLOAD_SPARSE:
                size = _u16(insns, position + 1)
                width = 2 + 4 * size
            elif unit == PAYLOAD_ARRAY:
                # A fill-array-data payload is its 4-unit header plus the array's own
                # bytes, padded to the next unit and no further. Rounding the padding
                # to four bytes instead of two made a five-byte array one unit too
                # wide, and the walk then ended past the units the method declares:
                # the whole package was refused on a payload ART writes every day
                # (Capital.com 1.66.0, code_item 3860276, 17 units, element_width 1,
                # size 5).
                element_width = _u16(insns, position + 1)
                size = _u32(insns, position + 2)
                width = 4 + (element_width * size + 1) // 2
            else:
                raise DexError("dex_malformed",
                               "%s: at %d a nop carries %#06x, which is not a payload this format defines"
                               % (name, code_off + position * 2, unit))
            position += width
            continue
        record = OPCODES.get(opcode)
        if record is None:
            raise DexError("dex_malformed",
                           "%s: at %d the opcode %#04x is not one this format defines"
                           % (name, code_off + position * 2, opcode))
        label, fmt = record
        width = FORMAT_WIDTH[fmt]
        if position + width > units:
            raise DexError("dex_malformed",
                           "%s: the %s at %d runs past the %d units the method declares"
                           % (name, label, code_off + position * 2, units))
        if opcode == 0x1a:
            found["strings"].append(_u16(insns, position + 1))
        elif opcode == 0x1b:
            found["strings"].append(_u32(insns, position + 1))
        elif opcode in (0x1c, 0x22, 0xfe, 0xff):
            found["types"].append(_u16(insns, position + 1))
        elif opcode in (0x20, 0x23):
            found["types"].append(_u16(insns, position + 1))
        elif 0x52 <= opcode <= 0x5f or 0x60 <= opcode <= 0x6d:
            found["fields"].append(_u16(insns, position + 1))
        elif 0x6e <= opcode <= 0x72 or 0x74 <= opcode <= 0x78 or opcode in (0xfa, 0xfb):
            found["calls"].append(_u16(insns, position + 1))
        elif opcode in (0x24, 0x25):
            found["types"].append(_u16(insns, position + 1))
        elif opcode in (0xfc, 0xfd):
            found["call_sites"].append(_u16(insns, position + 1))
        found["instructions"] += 1
        position += width
    if position != units:
        raise DexError("dex_malformed",
                       "%s: the instructions at %d end at unit %d of the %d the method declares"
                       % (name, code_off, position, units))
    return found


def _resolve(dex, references):
    """Every reference index turned into the name a reader can act on."""
    strings = dex["strings"]
    calls = []
    for index in references["calls"]:
        if index >= dex["counts"]["methods"]:
            raise DexError("dex_malformed", "%s: an invoke names method %d of %d"
                           % (dex["name"], index, dex["counts"]["methods"]))
        record = dex["_methods"][index]
        calls.append({"owner": record["owner"], "name": record["name"],
                      "returns": record["proto"]["returns"]})
    fields = []
    for index in references["fields"]:
        if index >= dex["counts"]["fields"]:
            raise DexError("dex_malformed", "%s: a field access names field %d of %d"
                           % (dex["name"], index, dex["counts"]["fields"]))
        record = dex["_fields"][index]
        fields.append({"owner": record["owner"], "name": record["name"],
                       "type": record["type"]})
    types = []
    for index in references["types"]:
        if index >= dex["counts"]["types"]:
            raise DexError("dex_malformed", "%s: a type reference names type %d of %d"
                           % (dex["name"], index, dex["counts"]["types"]))
        types.append(dex["_types"][index])
    literals = []
    for index in references["strings"]:
        if index >= len(strings):
            raise DexError("dex_malformed", "%s: a const-string names string %d of %d"
                           % (dex["name"], index, len(strings)))
        literals.append(strings[index])
    return {"calls": calls, "fields": fields, "types": types, "literals": literals}


def _families(calls):
    """Which API families this method reaches, and the call that reaches each."""
    hits = []
    for family, owner, member, severity, why in API_FAMILIES:
        for call in calls:
            if call["owner"] == owner and (member is None or call["name"] == member):
                hits.append({"family": family, "owner": owner, "member": call["name"],
                             "severity": severity, "why": why})
                break
    return hits


def _credentials(literals):
    """The credential-shaped literals in a method's own string loads, redacted."""
    found = []
    for text in literals:
        for hit in secret_engine.scan_text(text, path="<dex literal>"):
            found.append({
                "shape": hit["shape"],
                "what": hit["what"],
                "entropy": hit["entropy"],
                "value_redacted": hit["value_redacted"],
                "severity": SEVERITY_BY_SHAPE.get(hit["shape"], "medium"),
                "literal": text[:STRING_PREVIEW],
            })
    return found


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--apk", required=True, help="local .apk file; nothing is installed or run")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--no-full-document", action="store_true",
                        help="do not write the full document; the report then says so")
    args = parser.parse_args(argv)

    _contract.count_reads()

    path = args.apk
    if re.match(r"^[a-z]+://", path, re.I):
        return _refuse("not_a_local_file", "%r is a remote target; this tool reads a file on disk" % path)
    if not os.path.isfile(path):
        return _refuse("not_a_local_file", "%r is not a file this tool can read" % path)
    if os.path.getsize(path) > ARCHIVE_LIMIT:
        return _refuse("too_large", "%r is larger than the %d byte limit" % (path, ARCHIVE_LIMIT))
    try:
        with open(path, "rb") as handle:
            blob = handle.read()
    except OSError as exc:
        return _refuse("unreadable", str(exc))

    apk_sha256 = hashlib.sha256(blob).hexdigest()
    try:
        archive = zipfile.ZipFile(io.BytesIO(blob))
    except zipfile.BadZipFile as exc:
        return _refuse("not_an_apk", "%r is not a zip archive: %s" % (path, exc))

    dexes = []
    with archive:
        names = archive.namelist()
        if "AndroidManifest.xml" not in names:
            return _refuse("not_an_apk", "%r has no AndroidManifest.xml at the root" % path)
        dex_names = sorted((name for name in names if DEX_NAME.match(name)),
                           key=lambda name: (len(name), name))
        if not dex_names:
            return _refuse("not_an_apk", "%r carries no classes.dex" % path)
        for name in dex_names:
            try:
                dexes.append(parse_dex(name, archive.read(name)))
            except DexError as failure:
                return _refuse(failure.kind, failure.detail)

    diagnostics = []
    inventory = []
    findings = []
    totals = {"classes": 0, "methods": 0, "methods_with_code": 0, "instructions": 0,
              "units": 0, "literals_loaded": 0, "calls": 0, "credentials": 0, "api_hits": 0}

    for dex in dexes:
        for klass in dex["classes"]:
            for method in klass["methods"]:
                totals["methods"] += 1
                if not method["code"]:
                    continue
                totals["methods_with_code"] += 1
                try:
                    resolved = _resolve(dex, method["code"])
                except DexError as failure:
                    return _refuse(failure.kind, failure.detail)
                families = _families(resolved["calls"])
                credentials = _credentials(resolved["literals"])
                totals["instructions"] += method["code"]["instructions"]
                totals["units"] += method["code"]["units"]
                totals["literals_loaded"] += len(resolved["literals"])
                totals["calls"] += len(resolved["calls"])
                totals["credentials"] += len(credentials)
                totals["api_hits"] += len(families)
                record = {
                    "class": klass["descriptor"],
                    "method": method["name"],
                    "returns": method["proto"]["returns"],
                    "access_flags": method["access_flags"],
                    "direct": method["direct"],
                    "units": method["code"]["units"],
                    "instructions": method["code"]["instructions"],
                    "digest": method["code"]["digest"],
                    "literals": resolved["literals"],
                    "calls": resolved["calls"],
                    "fields": resolved["fields"],
                    "types": resolved["types"],
                    "api": families,
                    "credentials": credentials,
                }
                inventory.append(record)
                for hit in credentials:
                    findings.append(_contract.finding(
                        title="%s loaded by %s.%s" % (hit["shape"], klass["descriptor"],
                                                      method["name"]),
                        severity=hit["severity"],
                        confidence="firm",
                        kind="android_hardcoded_secret",
                        detail="%s.%s loads a literal whose %s-shaped value is %s: %s"
                               % (klass["descriptor"], method["name"], hit["shape"],
                                  hit["value_redacted"], hit["what"]),
                        checked="walked the code_item of %s.%s in %s (%s) and read the "
                                "const-string it executes"
                                % (klass["descriptor"], method["name"], dex["name"], dex["sha256"]),
                        evidence_items=[_contract.evidence("dex_const_string", hit["shape"],
                                                           hit["value_redacted"])],
                        why_it_matters=hit["what"],
                        remediation="treat the credential as exposed: rotate it, and fetch it "
                                    "at run time instead of compiling it in.",
                    ))
                for hit in families:
                    findings.append(_contract.finding(
                        title="%s reached from %s.%s" % (hit["family"], klass["descriptor"],
                                                         method["name"]),
                        severity=hit["severity"],
                        confidence="firm",
                        kind="android_api_%s" % hit["family"],
                        detail="%s.%s calls %s->%s" % (klass["descriptor"], method["name"],
                                                       hit["owner"], hit["member"]),
                        checked="resolved the invoke in the code_item of %s.%s in %s"
                                % (klass["descriptor"], method["name"], dex["name"]),
                        evidence_items=[_contract.evidence("dex_invoke", hit["family"],
                                                           "%s->%s" % (hit["owner"], hit["member"]))],
                        why_it_matters=hit["why"],
                        remediation="read the call site before deciding whether it is the app's "
                                    "own use or a path an attacker can reach.",
                    ))
        totals["classes"] += len(dex["classes"])

    unrecovered = None
    if not inventory:
        unrecovered = ("no class in any DEX carries class_data with code: the instruction "
                       "stream was not walked, and nothing here says what the code does")

    full = {
        "tool": "dex_code",
        "status": "completed",
        "apk": {"path": path, "sha256": apk_sha256, "size": len(blob)},
        "dex": [{"name": dex["name"], "sha256": dex["sha256"], "version": dex["version"],
                 "counts": dex["counts"]} for dex in dexes],
        "methods": inventory,
        "counts": totals,
    }
    full_block = None
    if not args.no_full_document:
        name = "%s%s.json" % (FULL_DOCUMENT_PREFIX, apk_sha256[:12])
        try:
            text = json.dumps(full, separators=(",", ":"), ensure_ascii=False)
            with open(name, "w", encoding="utf-8") as handle:
                handle.write(text)
            full_block = {
                "name": name,
                "path": os.path.abspath(name),
                "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                "size": len(text.encode("utf-8")),
                "holds": "every method, its literals, its calls, its fields, its types and "
                         "its digest, including the literals the payload redacts",
            }
        except OSError as failure:
            diagnostics.append("the full document could not be written: %s" % failure)

    classes = {}
    for record in inventory:
        # A literal that carried a credential is shown redacted here: this payload
        # is the part of the report that travels, and a report that carries the
        # secret is a second leak. The full document, which stays on this machine,
        # keeps the literal.
        redacted = {hit["literal"] for hit in record["credentials"]}
        classes.setdefault(record["class"], []).append({
            "method": record["method"], "returns": record["returns"],
            "units": record["units"], "instructions": record["instructions"],
            "digest": record["digest"],
            "literals": [(secret_engine.redact(text) if text in redacted
                          else text[:STRING_PREVIEW]) for text in record["literals"][:STRING_SAMPLE]],
            "calls": ["%s->%s" % (call["owner"], call["name"])
                      for call in record["calls"][:CALL_SAMPLE]],
            "api": [hit["family"] for hit in record["api"]],
            "credentials": [hit["shape"] for hit in record["credentials"]],
        })

    document = {
        "tool": "dex_code",
        "status": "completed",
        "apk": full["apk"],
        "dex": full["dex"],
        "classes": {name: methods[:METHOD_SAMPLE] for name, methods in classes.items()},
        "class_counts": {name: len(methods) for name, methods in classes.items()},
        "methods_with_code": totals["methods_with_code"],
        "api_inventory": [{"family": family, "owner": owner, "member": member,
                           "severity": severity, "why": why}
                          for family, owner, member, severity, why in API_FAMILIES],
        "credentials": {"found": totals["credentials"],
                        "shapes": sorted({name for name, _, _ in secret_engine.SHAPES}
                                         | {"assignment"}),
                        "note": "every value is redacted in this payload; the full document "
                                "holds the literals this run read"},
        "counts": totals,
        "report": {
            "complete": True,
            "findings": "every finding this tool produced is in this payload",
            "sampled": {"classes": len(classes), "methods_per_class": METHOD_SAMPLE,
                        "literals_per_method": STRING_SAMPLE, "calls_per_method": CALL_SAMPLE,
                        "literal_preview_chars": STRING_PREVIEW},
            "full_document": full_block,
            "note": ("the tables above are samples of the counts beside them; the full "
                     "document holds every method and its references, and its sha256 is in "
                     "full_document"
                     if full_block else
                     "the tables above are samples of the counts beside them, and no full "
                     "document was written for this run (--no-full-document)"),
        },
        "unrecovered": unrecovered,
    }

    payload = _contract.report(
        tool="dex_code",
        target=os.path.basename(path),
        status="completed",
        summary="%s: %d finding(s); %d DEX, %d classes, %d methods (%d with code), "
                "%d instruction(s) walked, %d literal(s) loaded, %d credential-shaped, "
                "%d API hit(s)."
                % (os.path.basename(path), len(findings), len(dexes), totals["classes"],
                   totals["methods"], totals["methods_with_code"], totals["instructions"],
                   totals["literals_loaded"], totals["credentials"], totals["api_hits"]),
        findings=findings,
        results=document,
        diagnostics=diagnostics,
        extra={"apk_sha256": apk_sha256, "version": "1.0.0"},
    )

    if args.json:
        print(json.dumps(payload, indent=1))
        return 0

    print("%s  %s" % (path, apk_sha256))
    for dex in dexes:
        print("%s: %d classes, %d methods" % (dex["name"], len(dex["classes"]),
                                              dex["counts"]["methods"]))
    for record in inventory:
        print("  %s.%s  %d units, %d call(s), %d literal(s)%s"
              % (record["class"], record["method"], record["units"], len(record["calls"]),
                 len(record["literals"]),
                 "" if not record["credentials"] else
                 "  credential: " + ", ".join(hit["shape"] for hit in record["credentials"])))
    for note in diagnostics:
        print("  diagnostic: %s" % note)
    return 0


if __name__ == "__main__":
    sys.exit(main())
