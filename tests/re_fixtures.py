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

import json
import struct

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
