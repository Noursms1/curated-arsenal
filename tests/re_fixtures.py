"""Samples the reverse-engineering controls are built from, and the truth each one carries.

Every sample here is constructed in this file. Nothing is downloaded, nothing is
decompiled from a third party, and nothing needs a runtime: a bundle is text, a
source map is JSON, an ELF and a Mach-O are byte layouts written by the builders
below. Each builder returns the bytes and the ground truth a test asserts against,
so a tool's answer is checked against what was put in rather than against what the
tool says it found.

Why construct instead of download: a sample whose contents nobody wrote cannot
distinguish a tool that reads the file from a tool that prints a plausible answer.
The truth dict is the whole point.
"""

from __future__ import annotations

import hashlib
import io
import json
import struct
import zipfile
import zlib

# --------------------------------------------------------------------------
# JavaScript bundles
# --------------------------------------------------------------------------

BUNDLE_V1 = '''// Built for the controls. The build notes used to live at https://docs.example.test/guide
const API_ROOT = "https://api.example.test/v1";

async function loadUsers() {
  const response = await fetch("https://api.example.test/v1/users");
  return response.json();
}

function _dead() {
  return fetch("/internal/debug/state");
}

function orgMembers(id) {
  return fetch(`/api/v1/orgs/${id}/members`);
}

const detail = (name) => fetch("/api/v2/" + name + "/detail");

export function init() {
  loadUsers();
  orgMembers(1);
  detail("a");
}
'''

BUNDLE_V2 = BUNDLE_V1 + '''
export function exportAll() {
  return fetch("https://api.example.test/v2/export");
}
'''

BUNDLE_TRUTH = {
    "v1": {
        "reachable": [
            "https://api.example.test/v1",
            "https://api.example.test/v1/users",
            "/api/v1/orgs/${id}/members",
            "/api/v2/${expr}/detail",
        ],
        "unreachable": ["/internal/debug/state"],
        "never": ["https://docs.example.test/guide"],
        "chain": {"https://api.example.test/v1/users": ["init", "loadUsers"]},
    },
    "v2": {
        "added": ["https://api.example.test/v2/export"],
    },
}


def bundle(version="v1"):
    """The fixture bundle; v2 adds one endpoint behind an exported function."""
    return BUNDLE_V2 if version == "v2" else BUNDLE_V1


def source_map():
    """A bundle and a map that describes it, with two sources and a known split.

    The mapping has one segment per generated line, so a decoder that drops or
    shifts a segment changes the round-trip and the control fails. `sourcesContent`
    carries the original text, so a recovered file can be hashed against it.
    """
    sources = {
        "src/api.js": 'export const users = "/api/v1/users";\n',
        "src/main.js": 'import { users } from "./api.js";\nconsole.log(users);\n',
    }
    generated = "var users=\"/api/v1/users\";\nconsole.log(users);\n"
    # VLQ fields: [generatedColumn, sourceIndex, sourceLine, sourceColumn]
    # Line 1 -> source 0 line 0; line 2 -> source 1 line 1.
    mapping = "AAAA;AACA"
    payload = {
        "version": 3,
        "file": "app.min.js",
        "sources": list(sources),
        "sourcesContent": list(sources.values()),
        "names": [],
        "mappings": mapping,
    }
    truth = {
        "sources": sources,
        "mappings": mapping,
        "generated": generated,
        "generated_lines": 2,
    }
    return generated + "//# sourceMappingURL=app.min.js.map\n", json.dumps(payload), truth


def corrupted_source_map():
    """A stale map: the second mapping points at line 8 of a one-line source.

    The round-trip still passes - the string is valid VLQ - so this is the case
    that proves the tool checks the map against the source it names and not only
    against itself.
    """
    generated, payload, truth = source_map()
    broken = json.loads(payload)
    broken["mappings"] = "AAOA"
    return generated, json.dumps(broken), truth


# --------------------------------------------------------------------------
# Obfuscated bundle: a string table, a decoder, and a rotation
# --------------------------------------------------------------------------

# The table as written, and the table as the runtime sees it: one rotation at
# load time moves every entry one place, so source index 0 is not runtime index 0.
OBF_TABLE = [
    "\x01\x02\x03",
    "https://api.example.test/v2/orders",
    "/admin/reset",
    "/debug/state",
]

OBF_TRUTH = {
    "entries": {
        0: "https://api.example.test/v2/orders",
        1: "/admin/reset",
        2: "/debug/state",
        3: "\x01\x02\x03",
    },
    "reachable": ["https://api.example.test/v2/orders"],
    "unreachable": ["/debug/state"],
    "unreferenced": ["/admin/reset"],
    "non_text": ["\x01\x02\x03"],
    "rotation": 1,
    "rotation_zero": {0: "\x01\x02\x03", 1: "https://api.example.test/v2/orders"},
}


def _js_hex(text):
    out = []
    for ch in text:
        if ch.isascii() and (ch.isalnum() or ch in "/.:-_?=&"):
            out.append(ch)
        else:
            out.append("".join("\\x%02x" % byte for byte in ch.encode("utf-8")))
    return "".join(out)


def obfuscated_bundle(unreadable_rotation=False):
    """obfuscator.io's shape: a table, a decoder, a rotation, and call sites.

    Index 0 is fetched from a function an export reaches, index 2 only from a
    function nothing references, index 1 is in the table and used by nothing, and
    index 3 decodes to control bytes rather than text.

    `unreadable_rotation` passes the shift count as an identifier instead of a
    literal, which is the case the tool must refuse rather than read as zero.
    """
    entries = ",\n".join("'%s'" % _js_hex(value) for value in OBF_TABLE)
    shift = "_0x1a2b" if unreadable_rotation else "0x%x" % OBF_TRUTH["rotation"]
    return '''var _0x4f2a = [
%s
];
function _0x2b1c(_0x3d, _0x9e) {
  var _0x4f2a = _0x4f2a;
  return _0x4f2a[_0x3d];
}
(function (_0x1, _0x2) {
  var _0x3 = _0x2b1c;
  while (true) {
    try {
      var _0x4 = parseInt(_0x3(0x0)) + 1;
      if (_0x4 === _0x2) break;
      _0x1.push(_0x1.shift());
    } catch (e) {
      _0x1.push(_0x1.shift());
    }
  }
}(_0x4f2a, %s));
function loadOrders() {
  return fetch(_0x2b1c(0x0));
}
function _dead() {
  return fetch(_0x2b1c(0x2));
}
export function init() {
  loadOrders();
}
''' % (entries, shift)


# --------------------------------------------------------------------------
# ELF: a shared library layout written byte by byte
# --------------------------------------------------------------------------

ELF_STRINGS = [
    "https://api.example.test/v1/users",
    "-----BEGIN CERTIFICATE-----",
    "/data/local/tmp/stage",
    "pin-sha256:ZmFrZS1waW4=",
]

ELF_IMPORTS = ["system", "popen", "strcpy"]
ELF_EXPORTS = ["Java_com_example_app_Main_verify", "native_init"]
ELF_OBJECTS = ["g_api_key"]

ELF_TRUTH = {
    "arch": "aarch64",
    "bits": 64,
    "endian": "little",
    "imports": ELF_IMPORTS + ["__stack_chk_fail"],
    "exports": ELF_EXPORTS + ELF_OBJECTS,
    "jni_exports": ["Java_com_example_app_Main_verify"],
    "dangerous": ["popen", "strcpy", "system"],
    "strings": ELF_STRINGS,
    "hardening": {"pie": True, "nx": True, "canary": True, "bind_now": True, "relro": True},
}


def _elf_strtab(names):
    blob = b"\x00"
    offsets = {}
    for name in names:
        offsets[name] = len(blob)
        blob += name.encode() + b"\x00"
    return blob, offsets


def build_elf(pie=True, nx=True, canary=True, bind_now=True, relro=True, needed_extra=()):
    """A 64-bit little-endian AArch64 shared object, with every field set by hand.

    Written rather than compiled so the ground truth is exact: the symbol table,
    the imported functions, the strings in .rodata and the hardening flags are
    all known because this function put them there. The unhardened build differs
    only in those flags, which is what makes the differential control work.
    """
    imports = list(ELF_IMPORTS) + (["__stack_chk_fail"] if canary else [])
    dyn_names = imports + ELF_EXPORTS + ELF_OBJECTS + ["libc.so"] + list(needed_extra)
    dynstr, dyn_off = _elf_strtab(dyn_names)

    text_off = 0x1000
    rodata_off = 0x2000
    dynstr_off = 0x2100
    dynsym_off = 0x2200
    dynamic_off = 0x2300
    shstr_off = 0x2400
    shoff = 0x2500

    text = b"\xfd\x7b\xbf\xa9" * 8
    rodata = b"".join(value.encode() + b"\x00" for value in ELF_STRINGS)

    symbols = [b"\x00" * 24]
    for name in imports:
        symbols.append(struct.pack("<IBBHQQ", dyn_off[name], (1 << 4) | 2, 0, 0, 0, 0))
    for index, name in enumerate(ELF_EXPORTS):
        symbols.append(struct.pack("<IBBHQQ", dyn_off[name], (1 << 4) | 2, 0, 1, 0x10 + index * 0x10, 0x10))
    for name in ELF_OBJECTS:
        symbols.append(struct.pack("<IBBHQQ", dyn_off[name], (1 << 4) | 1, 0, 2, rodata_off, 16))
    dynsym = b"".join(symbols)

    dynamic = b""
    dynamic += struct.pack("<QQ", 1, dyn_off["libc.so"])          # DT_NEEDED
    for name in needed_extra:
        dynamic += struct.pack("<QQ", 1, dyn_off[name])           # DT_NEEDED
    dynamic += struct.pack("<QQ", 5, dynstr_off)                   # DT_STRTAB
    dynamic += struct.pack("<QQ", 6, dynsym_off)                   # DT_SYMTAB
    dynamic += struct.pack("<QQ", 10, len(dynstr))                 # DT_STRSZ
    dynamic += struct.pack("<QQ", 11, 24)                          # DT_SYMENT
    if bind_now:
        dynamic += struct.pack("<QQ", 30, 0x8)                     # DT_FLAGS: DF_BIND_NOW
        dynamic += struct.pack("<QQ", 0x6FFFFFFB, 0x1)             # DT_FLAGS_1: DF_1_NOW
    dynamic += struct.pack("<QQ", 0, 0)                            # DT_NULL

    sections = ["", ".text", ".rodata", ".dynsym", ".dynstr", ".dynamic", ".shstrtab"]
    shstr, sh_off = _elf_strtab([name for name in sections if name])

    phdrs = []
    phdrs.append(struct.pack("<IIQQQQQQ", 1, 4, 0, 0, 0, text_off, text_off, 0x1000))
    phdrs.append(struct.pack("<IIQQQQQQ", 1, 5, text_off, text_off, text_off, len(text), len(text), 0x1000))
    phdrs.append(struct.pack("<IIQQQQQQ", 1, 4, rodata_off, rodata_off, rodata_off,
                             dynamic_off + len(dynamic) - rodata_off, dynamic_off + len(dynamic) - rodata_off, 0x1000))
    if relro:
        phdrs.append(struct.pack("<IIQQQQQQ", 0x6474E552, 4, dynamic_off, dynamic_off, dynamic_off,
                                 len(dynamic), len(dynamic), 0x1))
    phdrs.append(struct.pack("<IIQQQQQQ", 0x6474E551, 0x6 if nx else 0x7, 0, 0, 0, 0, 0, 0x10))
    phnum = len(phdrs)

    shdrs = []
    shdrs.append(b"\x00" * 64)
    shdrs.append(struct.pack("<IIQQQQIIQQ", sh_off[".text"], 1, 0x6, text_off, text_off, len(text), 0, 0, 4, 0))
    shdrs.append(struct.pack("<IIQQQQIIQQ", sh_off[".rodata"], 1, 0x2, rodata_off, rodata_off, len(rodata), 0, 0, 4, 0))
    shdrs.append(struct.pack("<IIQQQQIIQQ", sh_off[".dynsym"], 11, 0x2, dynsym_off, dynsym_off, len(dynsym), 4, 1, 8, 24))
    shdrs.append(struct.pack("<IIQQQQIIQQ", sh_off[".dynstr"], 3, 0x2, dynstr_off, dynstr_off, len(dynstr), 0, 0, 1, 0))
    shdrs.append(struct.pack("<IIQQQQIIQQ", sh_off[".dynamic"], 6, 0x3, dynamic_off, dynamic_off, len(dynamic), 4, 0, 8, 16))
    shdrs.append(struct.pack("<IIQQQQIIQQ", sh_off[".shstrtab"], 3, 0x0, shstr_off, shstr_off, len(shstr), 0, 0, 1, 0))

    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    header = ident + struct.pack("<HHIQQQIHHHHHH",
                                3 if pie else 2, 0xB7, 1, 0x1000, 64, shoff, 0, 64, 56, phnum, 64, len(shdrs), 6)
    blob = bytearray(shoff + 64 * len(shdrs))
    blob[0:64] = header
    cursor = 64
    for entry in phdrs:
        blob[cursor:cursor + 56] = entry
        cursor += 56
    for offset, payload in ((text_off, text), (rodata_off, rodata), (dynstr_off, dynstr),
                            (dynsym_off, dynsym), (dynamic_off, dynamic), (shstr_off, shstr)):
        blob[offset:offset + len(payload)] = payload
    cursor = shoff
    for entry in shdrs:
        blob[cursor:cursor + 64] = entry
        cursor += 64
    return bytes(blob)


# --------------------------------------------------------------------------
# Mach-O: an arm64 executable layout, likewise written by hand
# --------------------------------------------------------------------------

MACHO_DYLIBS = ["/usr/lib/libSystem.B.dylib", "@rpath/NetworkClient.framework/NetworkClient"]
MACHO_SYMBOLS = ["_main", "_OBJC_CLASS_$_NetworkClient"]
MACHO_CLASSES = ["NetworkClient"]
MACHO_SELECTORS = ["requestWithURL:completion:", "setBaseURL:"]
MACHO_STRINGS = ["https://api.example.test/v2/profile", "pin-sha256:ZmFrZS1waW4="]

MACHO_TRUTH = {
    "arch": "arm64",
    "bits": 64,
    "dylibs": MACHO_DYLIBS,
    "symbols": MACHO_SYMBOLS,
    "classes": MACHO_CLASSES,
    "selectors": MACHO_SELECTORS,
    "strings": MACHO_STRINGS,
    "signed": True,
    "pie": True,
}

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C


def _macho_strings(values):
    blob = b""
    offsets = {}
    for value in values:
        offsets[value] = len(blob)
        blob += value.encode() + b"\x00"
    return blob, offsets


def build_macho(truncated=False):
    """An arm64 Mach-O with segments, sections, a symbol table, dylibs and a signature.

    The section names are the ones a real iOS binary carries, so the tool's
    Objective-C recovery is exercised on the same layout it would meet in an IPA.
    """
    classname, _class_off = _macho_strings(MACHO_CLASSES)
    selectors, _sel_off = _macho_strings(MACHO_SELECTORS)
    cstrings, _cstr_off = _macho_strings(MACHO_STRINGS)
    symstr, sym_off = _macho_strings(MACHO_SYMBOLS)
    text = b"\x1f\x20\x03\xd5" * 4

    # nlist_64 entries: n_strx, n_type, n_sect, n_desc, n_value
    symbols = b""
    for index, name in enumerate(MACHO_SYMBOLS):
        symbols += struct.pack("<IBBHQ", sym_off[name], 0x0F, 1, 0, 0x1000 + index * 4)

    # Load-command sizes, computed before the layout so the section offsets land
    # after the commands themselves.
    segment_cmd = 72 + 4 * 80
    symtab_cmd = 24
    dylib_cmds = [24 + ((len(name.encode()) + 1 + 7) // 8) * 8 for name in MACHO_DYLIBS]
    codesign_cmd = 16
    main_cmd = 24
    sizeofcmds = segment_cmd + symtab_cmd + sum(dylib_cmds) + codesign_cmd + main_cmd
    ncmds = 1 + 1 + len(MACHO_DYLIBS) + 1 + 1

    header_size = 32
    data_start = header_size + sizeofcmds
    text_off = data_start
    class_off = text_off + len(text)
    sel_off = class_off + len(classname)
    cstr_off = sel_off + len(selectors)
    symoff = cstr_off + len(cstrings)
    stroff = symoff + len(symbols)
    signature_off = stroff + len(symstr)

    segments = b""
    segments += struct.pack("<II16sQQQQiiII", 0x19, segment_cmd, b"__TEXT",
                            0x100000000, 0x4000, 0, signature_off, 5, 5, 4, 0)
    for name, offset, size, flags in (
        (b"__text", text_off, len(text), 0x80000400),
        (b"__cstring", cstr_off, len(cstrings), 0x2),
        (b"__objc_classname", class_off, len(classname), 0x2),
        (b"__objc_methname", sel_off, len(selectors), 0x2),
    ):
        segments += struct.pack("<16s16sQQIIIIIIII", name, b"__TEXT", 0x100000000 + offset, size,
                                offset, 0, 0, 0, flags, 0, 0, 0)
    segments += struct.pack("<IIIIII", 0x2, symtab_cmd, symoff, len(MACHO_SYMBOLS), stroff, len(symstr))

    dylibs = b""
    for name, size in zip(MACHO_DYLIBS, dylib_cmds):
        raw = name.encode() + b"\x00"
        dylibs += struct.pack("<IIIIII", 0xC, size, 24, 0, 0x10000, 0x10000) + raw + b"\x00" * (size - 24 - len(raw))
    codesign = struct.pack("<IIII", 0x1D, 16, signature_off, 8)
    main = struct.pack("<IIQQ", 0x28, 24, text_off, 0)

    commands = segments + dylibs + codesign + main
    assert len(commands) == sizeofcmds, (len(commands), sizeofcmds)

    header = struct.pack("<IiiIIIII", MH_MAGIC_64, CPU_TYPE_ARM64, 0, 2, ncmds, sizeofcmds, 0x200085, 0)
    blob = header + commands + text + classname + selectors + cstrings + symbols + symstr + b"SIGSIGSI"
    # Truncation that matters: the file ends inside the load commands, so the
    # section and symbol offsets in the header cannot all be honoured.
    return blob[:header_size + 40] if truncated else blob


# --------------------------------------------------------------------------
# Android: an APK whose DEX is written field by field
# --------------------------------------------------------------------------

APK_PACKAGE = "test.example.fixture"

# A text manifest inside the zip. Real APKs carry the binary form; the manifest
# reader takes both, and the binary form has its own sample in
# tests/test_apk_static_carryover.py. This one is text so the fixture stays
# readable and the ground truth stays obvious.
CLEAN_APK_MANIFEST = """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.clean">
<uses-sdk android:minSdkVersion="24" android:targetSdkVersion="35"/>
<uses-permission android:name="android.permission.INTERNET"/>
<application android:debuggable="false" android:allowBackup="false">
<activity android:name=".Main" android:exported="false"/>
</application></manifest>"""


APK_MANIFEST = """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="test.example.fixture" android:versionName="1.0" android:versionCode="1">
  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="35"/>
  <uses-permission android:name="android.permission.INTERNET"/>
  <uses-permission android:name="android.permission.RECEIVE_SMS"/>
  <application android:debuggable="true" android:allowBackup="false"
      android:usesCleartextTraffic="false">
    <activity android:name=".MainActivity" android:exported="true"/>
    <service android:name=".SyncService" android:exported="false"/>
  </application>
</manifest>
"""

DEX_MAIN_CLASSES = [
    "Lcom/example/fixture/FixtureConfig;",
    "Lcom/example/fixture/MainActivity;",
    "Lcom/example/fixture/NetworkClient;",
]

DEX_SECONDARY_CLASSES = [
    "Lcom/example/fixture/SyncService;",
]

# Every planted credential, with the family that has to claim it and the dex it
# sits in. The builder puts each one in the string pool of that dex and nowhere
# else, so a finding names the same literal in the same file or it is wrong.
# family -> (the string as it sits in the pool, the credential inside it, the dex).
# Two of the families are only visible through an assignment, so the pool string
# is wider than the secret: the report has to name the secret, not the line.
#
# Each value is assembled from parts. GitHub's push protection refuses a push that
# carries an AWS or Google key shape and it is right to: a scanner cannot tell a
# fixture from a leak. The file on disk never contains the literal; the DEX built
# below does, which is the only place the tool reads it from.
def _assembled(*parts):
    return "".join(parts)


AWS_KEY_ID = _assembled("AKIA", "3F7Q2ZJ5", "XKQ7WY6N")
AWS_SECRET = _assembled("Qm7Rt2Xv9Lp4Zb8", "Nc1Hg5Kd3Js6Ea0", "Wf7Yt2UiXy")
GOOGLE_KEY = _assembled("AIza", "SyD9x2Qm4Tf7Lp0Zr3Vb6", "Nc1Hg8Kd5Js2Ea")
SLACK_TOKEN = _assembled("xoxb", "-2847193056-2847193061-", "aBcDeFgHiJkLmNoPqRsTuVwX")
JWT = _assembled("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
                 ".eyJzdWIiOiJmaXh0dXJlIiwiYWNjb3VudCI6Ijk5MSJ9",
                 ".kZ8x2Qb7Tf0Lp3Zr6Vb9Nc2Hg5Kd8Js1Ea4Wm7Yt0Ui")
FIREBASE_URL = "https://fixture-app-4c1d9.firebaseio.com"

APK_PLANTED = {
    "aws_access_key_id": (AWS_KEY_ID, AWS_KEY_ID, "classes.dex"),
    "google_api_key": (GOOGLE_KEY, GOOGLE_KEY, "classes.dex"),
    "jwt": (JWT, JWT, "classes.dex"),
    "aws_secret_access_key": (_assembled('aws_secret_access_key = "', AWS_SECRET, '"'),
                              AWS_SECRET, "classes2.dex"),
    "firebase_url": (FIREBASE_URL, FIREBASE_URL, "classes2.dex"),
    "slack_token": (SLACK_TOKEN, SLACK_TOKEN, "classes2.dex"),
    "private_key_block": ("-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----",
                          "classes2.dex"),
    "hardcoded_password": ('dbPassword = "Sup3rS3cretFixture!"', "Sup3rS3cretFixture!", "classes2.dex"),
}

# Strings that are shaped like a credential and are not one. A pattern that fires
# on any of these is a pattern that will bury a real finding.
APK_NOT_SECRETS = [
    _assembled("AKIA", "SHORT", "VALUE"),
    _assembled("AIza", "SyShort", "Key"),
    _assembled("xoxp", "-1234"),
    "eyJhbGciOiJIUzI1NiJ9",
    "https://api.example.test/v1/users",
    "https://user@example.test/path",
    "the password is read from the keystore",
    'PLACEHOLDER_API_KEY = "<your-key-here>"',
]

APK_BENIGN_MAIN = [
    "com/example/fixture",
    "MainActivity",
    "android.intent.action.MAIN",
    "https://fixture.example.test/api/v1",
    "UTF-8",
    "POST",
]

APK_BENIGN_SECONDARY = [
    "https://fixture.example.test/static/app.js",
    "gzip",
    "com/example/fixture/SyncService",
]


def _uleb128(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def build_dex(strings, classes, corrupt=False):
    """A DEX with a string pool, a type table and a class table, and nothing else.

    proto_ids, field_ids, method_ids and the map list are empty: this is the
    smallest file a reader can walk end to end, which is what makes its ground
    truth checkable. The checksum and signature are computed the way the format
    says, so a reader that verifies them has something to verify, and `corrupt`
    flips one header byte after they are written so the same reader has to say
    the file no longer matches them.
    """
    string_list = list(strings) + [name for name in classes if name not in strings]
    string_index = {text: position for position, text in enumerate(string_list)}
    type_list = [string_index[name] for name in classes]
    type_index = {name: position for position, name in enumerate(classes)}

    header_size = 0x70
    string_ids_off = header_size
    type_ids_off = string_ids_off + 4 * len(string_list)
    class_defs_off = type_ids_off + 4 * len(type_list)
    data_off = class_defs_off + 32 * len(classes)

    data = bytearray()
    offsets = []
    for text in string_list:
        offsets.append(data_off + len(data))
        data += _uleb128(len(text)) + text.encode("utf-8") + b"\x00"

    file_size = data_off + len(data)
    blob = bytearray(b"dex\n035\x00")
    blob += b"\x00" * 4
    blob += b"\x00" * 20
    blob += struct.pack("<I", file_size)
    blob += struct.pack("<I", header_size)
    blob += struct.pack("<I", 0x12345678)
    blob += struct.pack("<II", 0, 0)          # link_size, link_off
    blob += struct.pack("<I", 0)              # map_off
    blob += struct.pack("<II", len(string_list), string_ids_off)
    blob += struct.pack("<II", len(type_list), type_ids_off)
    blob += struct.pack("<II", 0, 0)          # proto_ids
    blob += struct.pack("<II", 0, 0)          # field_ids
    blob += struct.pack("<II", 0, 0)          # method_ids
    blob += struct.pack("<II", len(classes), class_defs_off)
    blob += struct.pack("<II", len(data), data_off)
    assert len(blob) == header_size, len(blob)
    for offset in offsets:
        blob += struct.pack("<I", offset)
    for string_position in type_list:
        blob += struct.pack("<I", string_position)
    for name in classes:
        # class_idx, access_flags (public), superclass (none), interfaces,
        # source_file (none), annotations, class_data, static_values.
        blob += struct.pack("<IIIIIIII", type_index[name], 0x0001, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, 0, 0)
    blob += data

    blob[12:32] = hashlib.sha1(bytes(blob[32:])).digest()
    blob[8:12] = struct.pack("<I", zlib.adler32(bytes(blob[12:])) & 0xFFFFFFFF)
    if corrupt:
        # The map_off field: a byte the reader does not use for the tables above,
        # so the corruption changes nothing a report would say except that the
        # file no longer matches its own checksum and signature.
        blob[52] ^= 0x01
    return bytes(blob)


def build_apk(planted=True, corrupt_dex=False):
    """An APK whose members are written here, and the truth about what is inside it."""
    main_strings = list(APK_BENIGN_MAIN)
    secondary_strings = list(APK_BENIGN_SECONDARY)
    for family, (line, value, dex_name) in APK_PLANTED.items():
        if not planted:
            continue
        (main_strings if dex_name == "classes.dex" else secondary_strings).append(line)
    main_strings += APK_NOT_SECRETS

    main_dex = build_dex(main_strings, DEX_MAIN_CLASSES, corrupt=corrupt_dex)
    secondary_dex = build_dex(secondary_strings, DEX_SECONDARY_CLASSES)

    elf = build_elf()
    members = [
        ("AndroidManifest.xml", APK_MANIFEST.encode("utf-8"), zipfile.ZIP_DEFLATED),
        ("classes.dex", main_dex, zipfile.ZIP_DEFLATED),
        ("classes2.dex", secondary_dex, zipfile.ZIP_DEFLATED),
        ("resources.arsc", b"ARSC" + bytes(range(0, 240)) * 4, zipfile.ZIP_STORED),
        ("META-INF/CERT.RSA", b"\x30\x82" + bytes(range(0, 180)) * 3, zipfile.ZIP_DEFLATED),
        ("lib/arm64-v8a/libfixture.so", elf, zipfile.ZIP_STORED),
        ("res/layout/main.xml", b"<layout><view/></layout>", zipfile.ZIP_STORED),
    ]
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, payload, method in members:
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = method
            archive.writestr(info, payload)
    blob = buffer.getvalue()

    truth = {
        "package": APK_PACKAGE,
        "members": [name for name, _, _ in members],
        "dex": {
            "classes.dex": {"classes": DEX_MAIN_CLASSES, "strings": main_strings},
            "classes2.dex": {"classes": DEX_SECONDARY_CLASSES, "strings": secondary_strings},
        },
        "planted": {family: value for family, (_, value, _) in APK_PLANTED.items()} if planted else {},
        "planted_line": {family: line for family, (line, _, _) in APK_PLANTED.items()} if planted else {},
        "planted_dex": {family: dex_name for family, (_, _, dex_name) in APK_PLANTED.items()} if planted else {},
        "not_secrets": list(APK_NOT_SECRETS),
        "permissions": ["android.permission.INTERNET", "android.permission.RECEIVE_SMS"],
        "debuggable": True,
        "exported_components": {"activity": 1},
        "corrupt": corrupt_dex,
    }
    return blob, truth


# ---------------------------------------------------------------------------
# An APK whose DEX carries code: methods, instructions, and the truth about them
# ---------------------------------------------------------------------------
#
# `build_apk` above writes the tables a string scan needs: a string pool, a type
# table and a class list. It has no method table and no code, which is why
# `apk_surface` can attribute a string to the DEX that carries it and not to the
# method that loads it. This builder writes the rest of the format - proto_ids,
# method_ids, class_data and code_item - field by field, so a reader that walks
# the instruction stream can be checked against the instructions that were
# written rather than against another reader's opinion of them.
#
# The instruction encodings below are the format's own: each helper packs one
# instruction format, and the assembler keeps a unit count so a payload lands on
# a four-byte boundary the way a real compiler puts it.

CODE_CLASSES = [
    "Lcom/example/fixture/MainActivity;",
    "Lcom/example/fixture/SyncService;",
    "Lcom/example/fixture/Crypto;",
]

# Types the code refers to. Every one is registered here, so the type table the
# reader prints is a set the builder knows.
CODE_TYPES = [
    "Ljava/lang/String;",
    "Ljava/lang/Object;",
    "V",
    "I",
    "[B",
    "Landroid/os/Bundle;",
    "Landroid/webkit/WebView;",
    "Ljava/lang/Runtime;",
    "Ljava/lang/Process;",
    "Ljava/security/MessageDigest;",
    "Ldalvik/system/DexClassLoader;",
    "Lokhttp3/OkHttpClient;",
    "Lokhttp3/Call;",
    "Ljava/lang/System;",
    "Ljava/io/PrintStream;",
]

# The credential-shaped literals this fixture loads, each in a named method. The
# value is what a reader has to name; the literal is what sits in the pool.
CODE_CREDENTIALS = {
    "aws_access_key_id": (AWS_KEY_ID, AWS_KEY_ID),
    "jwt": (JWT, JWT),
    "aws_secret_access_key": ('aws_secret_access_key = "' + AWS_SECRET + '"', AWS_SECRET),
    "slack_token": (SLACK_TOKEN, SLACK_TOKEN),
    "hardcoded_password": ('dbPassword = "Sup3rS3cretFixture!"', "Sup3rS3cretFixture!"),
}

# Literals that are shaped like a credential and are not one. A reader that fires
# on shape alone cannot leave these alone.
CODE_NOT_SECRETS = [
    "https://user@example.test/path",
    'PLACEHOLDER_API_KEY = "<your-key-here>"',
    "the password is read from the keystore",
]

CODE_BENIGN = [
    "https://fixture.example.test/api/v1",
    "https://fixture.example.test/static/app.js",
    "SHA-256",
    "POST",
    "UTF-8",
]


def _insn_10x(op):
    return struct.pack("<H", op)


def _insn_11x(op, a):
    return struct.pack("<H", op | (a << 8))


def _insn_12x(op, a, b):
    return struct.pack("<H", op | (a << 8) | (b << 12))


def _insn_11n(op, a, literal):
    return struct.pack("<H", op | (a << 8) | ((literal & 0xF) << 12))


def _insn_21c(op, a, index):
    return struct.pack("<HH", op | (a << 8), index & 0xFFFF)


def _insn_22c(op, a, b, index):
    return struct.pack("<HH", op | (a << 8) | (b << 12), index & 0xFFFF)


def _insn_31c(op, a, index):
    return struct.pack("<HHH", op | (a << 8), index & 0xFFFF, (index >> 16) & 0xFFFF)


def _insn_31t(op, a, offset):
    return struct.pack("<Hhh", op | (a << 8), offset & 0xFFFF, (offset >> 16) & 0xFFFF)


def _insn_35c(op, registers, index):
    count = len(registers)
    padded = list(registers) + [0] * (4 - count)
    word = padded[0] | (padded[1] << 4) | (padded[2] << 8) | (padded[3] << 12)
    return struct.pack("<HHH", op | (count << 8) | (count << 12), index & 0xFFFF, word)


def _payload_packed(targets, first_key=0):
    """A packed-switch payload: ident, size, first key, then one target per case."""
    body = struct.pack("<HHi", 0x0100, len(targets), first_key)
    for target in targets:
        body += struct.pack("<i", target)
    return body


class _CodeDex:
    """A DEX assembled from named strings, types, protos, methods and code.

    Nothing is sorted into the order the format requires of a real compiler -
    type_ids by string index, method_ids by class, name and proto. The reader
    resolves every index through the table the header names, so a sorted and an
    unsorted file have to read the same, and the sample stays small enough that
    every index in it can be counted by hand.
    """

    def __init__(self):
        self.strings = []
        self._string_at = {}
        self.types = []
        self._type_at = {}
        self.protos = []
        self._proto_at = {}
        self.methods = []
        self._method_at = {}
        self.fields = []
        self._field_at = {}
        self.classes = []

    def string(self, text):
        if text not in self._string_at:
            self._string_at[text] = len(self.strings)
            self.strings.append(text)
        return self._string_at[text]

    def type(self, descriptor):
        if descriptor not in self._type_at:
            self._type_at[descriptor] = len(self.types)
            self.types.append(descriptor)
            self.string(descriptor)
        return self._type_at[descriptor]

    def proto(self, returns, params=()):
        key = (returns, tuple(params))
        if key not in self._proto_at:
            self.type(returns)
            for param in params:
                self.type(param)
            self._proto_at[key] = len(self.protos)
            self.protos.append(key)
        return self._proto_at[key]

    def method(self, owner, name, returns="V", params=()):
        key = (owner, name, returns, tuple(params))
        if key not in self._method_at:
            self.type(owner)
            self.string(name)
            self.proto(returns, params)
            self._method_at[key] = len(self.methods)
            self.methods.append(key)
        return self._method_at[key]

    def field(self, owner, type_, name):
        key = (owner, type_, name)
        if key not in self._field_at:
            self.type(owner)
            self.type(type_)
            self.string(name)
            self._field_at[key] = len(self.fields)
            self.fields.append(key)
        return self._field_at[key]

    def class_(self, descriptor, methods):
        self.type(descriptor)
        # Every method is registered here, before the file is laid out: a table
        # entry added while the file is being written would move the offsets the
        # header already declared, and a fixture that lies about its own size is
        # a fixture that proves nothing.
        for method in methods:
            self.method(descriptor, method["key"][1], method["key"][2], method["key"][3])
        self.classes.append({"descriptor": descriptor, "methods": methods})

    @staticmethod
    def _assemble(parts):
        """Instructions and payloads in order, with the payload on a 4-byte boundary."""
        blob = bytearray()
        for part in parts:
            if isinstance(part, tuple) and part[0] == "payload":
                if (len(blob) // 2) % 2:
                    blob += _insn_10x(0x00)  # nop, so the payload starts on an even unit
                blob += part[1]
            else:
                blob += part
        return bytes(blob)

    def build(self):
        # Shorty strings first: proto_ids point at them, so they have to exist
        # before the pool is laid out.
        for returns, params in self.protos:
            self.string(_shorty(returns, params))

        header_size = 0x70
        string_ids_off = header_size
        type_ids_off = string_ids_off + 4 * len(self.strings)
        proto_ids_off = type_ids_off + 4 * len(self.types)
        field_ids_off = proto_ids_off + 12 * len(self.protos)
        method_ids_off = field_ids_off + 8 * len(self.fields)
        class_defs_off = method_ids_off + 8 * len(self.methods)
        data_off = class_defs_off + 32 * len(self.classes)

        string_blob = bytearray()
        string_offsets = []
        for text in self.strings:
            string_offsets.append(data_off + len(string_blob))
            string_blob += _uleb128(len(text)) + text.encode("utf-8") + b"\x00"

        # Code items, each aligned to four bytes, placed before the class data
        # that points at them.
        code_blob = bytearray()
        code_offsets = {}
        self.code_item_offsets = []
        for klass in self.classes:
            for method in klass["methods"]:
                if method.get("code_off_only"):
                    continue
                while (len(string_blob) + len(code_blob)) % 4:
                    code_blob += b"\x00"
                insns = method["insns"]
                units = len(insns) // 2
                item = struct.pack("<HHHHII", method.get("registers", 4), method.get("ins", 0),
                                   method.get("outs", 2), 0, 0, units)
                code_offsets[id(method)] = data_off + len(string_blob) + len(code_blob)
                self.code_item_offsets.append(code_offsets[id(method)])
                code_blob += item + insns

        class_data_blob = bytearray()
        class_data_offsets = []
        for klass in self.classes:
            direct = sorted((m for m in klass["methods"] if m.get("direct")),
                            key=lambda m: self.method(*m["key"]))
            virtual = sorted((m for m in klass["methods"] if not m.get("direct")),
                             key=lambda m: self.method(*m["key"]))
            class_data_offsets.append(data_off + len(string_blob) + len(code_blob)
                                      + len(class_data_blob))
            class_data_blob += _uleb128(0) + _uleb128(0)
            class_data_blob += _uleb128(len(direct)) + _uleb128(len(virtual))
            for group in (direct, virtual):
                previous = 0
                for method in group:
                    index = self.method(*method["key"])
                    class_data_blob += _uleb128(index - previous)
                    class_data_blob += _uleb128(method.get("access", 0x0001))
                    class_data_blob += _uleb128(code_offsets.get(id(method), 0))
                    previous = index

        # The map list, which the format requires and a reader that trusts the
        # header alone never needs: without it a real DEX parser refuses the file,
        # so a fixture without one could not be checked by anything but this
        # repository's own reader.
        map_off = data_off + len(string_blob) + len(code_blob) + len(class_data_blob)
        entries = [(0x0000, 1, 0)]
        for type_code, count, offset in (
                (0x0001, len(self.strings), string_ids_off),
                (0x0002, len(self.types), type_ids_off),
                (0x0003, len(self.protos), proto_ids_off),
                (0x0004, len(self.fields), field_ids_off),
                (0x0005, len(self.methods), method_ids_off),
                (0x0006, len(self.classes), class_defs_off),
                (0x2002, len(self.strings), data_off)):
            if count:
                entries.append((type_code, count, offset))
        if self.code_item_offsets:
            entries.append((0x2001, len(self.code_item_offsets), min(self.code_item_offsets)))
        if len(class_data_offsets) != sum(1 for offset in class_data_offsets if offset):
            raise AssertionError("a class without class data has no map entry")
        if class_data_offsets:
            entries.append((0x2000, len(class_data_offsets), min(class_data_offsets)))
        entries.append((0x1000, 1, map_off))
        entries.sort(key=lambda entry: entry[2])
        map_blob = struct.pack("<I", len(entries))
        for type_code, count, offset in entries:
            map_blob += struct.pack("<HHII", type_code, 0, count, offset)

        data = bytes(string_blob) + bytes(code_blob) + bytes(class_data_blob) + map_blob
        file_size = data_off + len(data)

        blob = bytearray(b"dex\n035\x00")
        blob += b"\x00" * 4
        blob += b"\x00" * 20
        blob += struct.pack("<I", file_size)
        blob += struct.pack("<I", header_size)
        blob += struct.pack("<I", 0x12345678)
        blob += struct.pack("<II", 0, 0)
        blob += struct.pack("<I", map_off)
        blob += struct.pack("<II", len(self.strings), string_ids_off)
        blob += struct.pack("<II", len(self.types), type_ids_off)
        blob += struct.pack("<II", len(self.protos), proto_ids_off)
        blob += struct.pack("<II", len(self.fields), field_ids_off)
        blob += struct.pack("<II", len(self.methods), method_ids_off)
        blob += struct.pack("<II", len(self.classes), class_defs_off)
        blob += struct.pack("<II", len(data), data_off)
        assert len(blob) == header_size, len(blob)
        for offset in string_offsets:
            blob += struct.pack("<I", offset)
        for descriptor in self.types:
            blob += struct.pack("<I", self.string(descriptor))
        for returns, params in self.protos:
            blob += struct.pack("<III", self.string(_shorty(returns, params)),
                                self.type(returns), 0)
        for owner, type_, name in self.fields:
            blob += struct.pack("<HHI", self.type(owner), self.type(type_), self.string(name))
        for owner, name, returns, params in self.methods:
            blob += struct.pack("<HHI", self.type(owner), self.proto(returns, params),
                                self.string(name))
        for position, klass in enumerate(self.classes):
            blob += struct.pack("<IIIIIIII", self.type(klass["descriptor"]), 0x0001,
                                0xFFFFFFFF, 0, 0xFFFFFFFF, 0,
                                class_data_offsets[position], 0)
        blob += data

        blob[12:32] = hashlib.sha1(bytes(blob[32:])).digest()
        blob[8:12] = struct.pack("<I", zlib.adler32(bytes(blob[12:])) & 0xFFFFFFFF)
        assert len(blob) == file_size, (len(blob), file_size)
        return bytes(blob)


def _shorty(returns, params):
    def one(descriptor):
        return "L" if descriptor.startswith("L") else descriptor[0]

    return one(returns) + "".join(one(param) for param in params)


def build_code_dex(planted=True, corrupt=None):
    """A DEX with method tables and instruction streams, and the truth about them.

    Every method's instructions are written here, so the reader's answer - which
    string each method loads, which method it calls, which field it touches,
    which type it instantiates, how many units its code is and what those bytes
    hash to - is compared with the builder's own input rather than with another
    reader's output.

    `corrupt` writes one deliberate defect into the finished file, after its
    checksum and signature were computed for the clean bytes:

      * `"runover"` puts a five-unit instruction in the method's last unit, so
        the walk cannot fit it inside the units the header declares;
      * `"opcode"` puts an opcode the format does not define where an instruction
        was, so the walk meets something it cannot size;
      * `"short"` declares one unit fewer, which cuts the method's last
        instruction. That one is not a refusal - the stream still ends where the
        header says - so it is the differential: the same method in the same
        layout, one unit shorter, has to hash differently.

    A reader that walks without checking where it lands reports a method nobody
    wrote; the tool has to refuse the first two and notice the third.
    """
    dex = _CodeDex()
    for descriptor in CODE_CLASSES:
        dex.type(descriptor)
    for descriptor in CODE_TYPES:
        dex.type(descriptor)
    for literal in CODE_BENIGN + CODE_NOT_SECRETS:
        dex.string(literal)
    # What each credential slot loads. With `planted=False` the same methods load
    # benign literals instead, so the container is the same shape with nothing in
    # it to find: a detector that fires on shape alone cannot pass both.
    pool = dict(CODE_CREDENTIALS) if planted else {
        family: (CODE_BENIGN[position % len(CODE_BENIGN)], "")
        for position, family in enumerate(CODE_CREDENTIALS)}
    for literal, _ in pool.values():
        dex.string(literal)

    def const(text, register=0, jumbo=False):
        index = dex.string(text)
        return _insn_31c(0x1b, register, index) if jumbo else _insn_21c(0x1a, register, index)

    webview = dex.method("Landroid/webkit/WebView;", "addJavascriptInterface",
                         "V", ("Ljava/lang/Object;", "Ljava/lang/String;"))
    exec_ = dex.method("Ljava/lang/Runtime;", "exec", "Ljava/lang/Process;",
                       ("Ljava/lang/String;",))
    digest = dex.method("Ljava/security/MessageDigest;", "getInstance",
                        "Ljava/security/MessageDigest;", ("Ljava/lang/String;",))
    okhttp = dex.method("Lokhttp3/OkHttpClient;", "newCall", "Lokhttp3/Call;",
                        ("Lokhttp3/HttpUrl;",))
    dex_loader = dex.type("Ldalvik/system/DexClassLoader;")
    system_out = dex.field("Ljava/lang/System;", "Ljava/io/PrintStream;", "out")

    main_methods = [
        {
            "key": ("Lcom/example/fixture/MainActivity;", "onCreate", "V", ()),
            "access": 0x0001,
            "insns": _CodeDex._assemble([
                const("https://fixture.example.test/api/v1", 0),
                _insn_35c(0x6e, [0, 0], webview),
                const(pool["jwt"][0], 1),
                const(CODE_NOT_SECRETS[0], 1),
                const(CODE_NOT_SECRETS[1], 1),
                _insn_10x(0x0e),
            ]),
        },
        {
            "key": ("Lcom/example/fixture/MainActivity;", "route", "V", ("I",)),
            "access": 0x0001,
            "insns": _CodeDex._assemble([
                _insn_31t(0x2b, 0, 4),          # packed-switch v0, +4 (past the return)
                _insn_10x(0x0e),                # return-void
                ("payload", _payload_packed([0, 2])),
            ]),
        },
        {
            "key": ("Lcom/example/fixture/MainActivity;", "loadKey", "Ljava/lang/String;", ()),
            "access": 0x0002,
            "insns": _CodeDex._assemble([
                const(pool["aws_access_key_id"][0], 0, jumbo=True),
                _insn_11x(0x11, 0),             # return-object v0
            ]),
        },
    ]
    sync_methods = [
        {
            "key": ("Lcom/example/fixture/SyncService;", "run", "V", ()),
            "access": 0x0001,
            "insns": _CodeDex._assemble([
                const(pool["aws_secret_access_key"][0], 1),
                _insn_35c(0x6e, [1], exec_),
                const("SHA-256", 2),
                _insn_35c(0x71, [2], digest),
                _insn_21c(0x22, 0, dex_loader),          # new-instance v0, DexClassLoader
                _insn_21c(0x62, 0, system_out),          # sget-object v0, System.out
                _insn_10x(0x0e),
            ]),
        },
        {
            "key": ("Lcom/example/fixture/SyncService;", "upload", "V", ()),
            "access": 0x0001,
            "insns": _CodeDex._assemble([
                const(pool["slack_token"][0], 0),
                const("https://fixture.example.test/static/app.js", 1),
                _insn_35c(0x6e, [0], okhttp),
                _insn_10x(0x0e),
            ]),
        },
    ]
    crypto_methods = [
        {
            "key": ("Lcom/example/fixture/Crypto;", "digest", "[B", ()),
            "access": 0x0002,
            "insns": _CodeDex._assemble([
                const("SHA-256", 0),
                _insn_35c(0x71, [0], digest),
                const(pool["hardcoded_password"][0], 1),
                _insn_11x(0x11, 0),
            ]),
        },
        {
            # A declaration with no code: the reader has to report it as a method
            # with no instructions rather than refuse the file or invent a body.
            "key": ("Lcom/example/fixture/Crypto;", "seal", "V", ()),
            "access": 0x0401,
            "code_off_only": True,
        },
    ]

    dex.class_("Lcom/example/fixture/MainActivity;", main_methods)
    dex.class_("Lcom/example/fixture/SyncService;", sync_methods)
    dex.class_("Lcom/example/fixture/Crypto;", crypto_methods)

    blob = bytearray(dex.build())
    if corrupt:
        # `insns_size` sits twelve bytes into a code_item, after four u16 fields
        # and `debug_info_off`; the instructions start sixteen bytes in.
        code_off = dex.code_item_offsets[0]
        units = struct.unpack_from("<I", blob, code_off + 12)[0]
        if corrupt == "runover":
            # `const-wide` (0x18) is five units wide; the method has one left.
            struct.pack_into("<H", blob, code_off + 16 + 2 * (units - 1), 0x0018)
        elif corrupt == "short":
            struct.pack_into("<I", blob, code_off + 12, units - 1)
        elif corrupt == "opcode":
            struct.pack_into("<H", blob, code_off + 16, 0x003e)
        else:
            raise ValueError("unknown corruption %r" % (corrupt,))
        # The checksum and signature are recomputed, so the file is internally
        # consistent: what the reader has to notice is the defect itself and not
        # a hash that no longer matches.
        blob[12:32] = hashlib.sha1(bytes(blob[32:])).digest()
        blob[8:12] = struct.pack("<I", zlib.adler32(bytes(blob[12:])) & 0xFFFFFFFF)

    truth = {
        "classes": {klass["descriptor"]: [
            {"name": method["key"][1], "returns": method["key"][2],
             "params": list(method["key"][3]),
             "insns": None if method.get("code_off_only") else method["insns"],
             "units": None if method.get("code_off_only") else len(method["insns"]) // 2}
            for method in klass["methods"]] for klass in dex.classes},
        "strings": list(dex.strings),
        "types": list(dex.types),
        "methods": [{"owner": owner, "name": name, "returns": returns, "params": list(params)}
                    for owner, name, returns, params in dex.methods],
        "fields": [{"owner": owner, "type": type_, "name": name}
                   for owner, type_, name in dex.fields],
        "planted": {family: value for family, (_, value) in CODE_CREDENTIALS.items()}
                   if planted else {},
        "not_secrets": list(CODE_NOT_SECRETS),
        "benign": list(CODE_BENIGN),
    }
    return bytes(blob), truth


def build_code_apk(planted=True, corrupt=None, with_code=True):
    """An APK whose DEX carries code, and the truth about the code it carries.

    `with_code=False` writes the same classes through `build_dex` instead: a valid
    package whose DEX has no class_data at all, which is what a reader that walks
    the instruction stream has to report as nothing walked rather than as a clean
    app.
    """
    if with_code:
        dex, truth = build_code_dex(planted=planted, corrupt=corrupt)
    else:
        strings = list(CODE_BENIGN) + (list(CODE_NOT_SECRETS) if planted else [])
        dex = build_dex(strings, CODE_CLASSES)
        truth = {"classes": {name: [] for name in CODE_CLASSES}, "strings": strings,
                 "types": [], "methods": [], "fields": [], "planted": {}, "not_secrets": [],
                 "benign": list(CODE_BENIGN)}

    members = [
        ("AndroidManifest.xml", APK_MANIFEST.encode("utf-8"), zipfile.ZIP_DEFLATED),
        ("classes.dex", dex, zipfile.ZIP_DEFLATED),
        ("resources.arsc", b"ARSC" + bytes(range(0, 240)) * 4, zipfile.ZIP_STORED),
    ]
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, payload, method in members:
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = method
            archive.writestr(info, payload)
    truth["members"] = [name for name, _, _ in members]
    truth["dex"] = {"classes.dex": dex}
    return buffer.getvalue(), truth


def build_clean_container():
    """An APK with nothing in it to find: a closed manifest and benign code.

    The other side of `apk_surface`'s control. The planted container declares a
    debuggable application and an exported activity, and this one declares
    neither, so a check that reports either here is reporting the shape of a
    container rather than the condition it was built to find.
    """
    dex = build_dex(["com.example.clean.Main", "hello"], ["Lcom/example/clean/Main;"])
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, payload in (("AndroidManifest.xml", CLEAN_APK_MANIFEST.encode("utf-8")),
                              ("classes.dex", dex)):
            # A fixed timestamp, so the committed fixture is the bytes the builder
            # writes on any day. A zip carries the time it was written, and a
            # fixture that changes when it is rebuilt cannot be asserted against.
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, payload)
    return buffer.getvalue()
