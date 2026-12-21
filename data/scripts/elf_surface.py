"""Read a native Android binary's surface without running it: exports, imports, strings, hardening.

An APK's `lib/<abi>/lib*.so` is where an app puts the code it does not want read:
JNI entry points, the certificate pinning, the root check, the URL it calls when
nobody is looking. Reading it does not need an emulator, a device or a decompiler.
It needs the ELF headers, and those are a fixed layout.

This tool reports, from the file alone:

  * the architecture, word size and endianness the binary was built for;
  * its exported symbols, with the JNI entry points (`Java_...`) named separately,
    because those are the functions the Java side can call;
  * its imported functions, with the ones that execute a command, copy a buffer
    without a bound, or load a library called out;
  * the strings it carries, with the section and offset of each, classified as
    URLs, paths, certificate material, or key-shaped values;
  * its hardening: PIE, NX, stack canary, full RELRO and BIND_NOW.

Zero network requests. The binary is a file on disk, taken from an APK that recon
already received.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys

REFUSAL_CLASSES = (
    "not_a_local_file",
    "not_an_elf",
    "truncated",
    "unsupported_class",
    "unreadable",
)

MACHINES = {
    0x03: "x86", 0x28: "arm", 0x3E: "x86-64", 0xB7: "aarch64", 0xF3: "riscv",
}
TYPES = {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}

# Imports that change what a bug in the surrounding code can reach. Named here so
# the report says why they matter instead of leaving a reader to know.
DANGEROUS = {
    "system": "runs a shell command",
    "popen": "runs a shell command",
    "execl": "runs a program",
    "execve": "runs a program",
    "strcpy": "copies without a bound",
    "strcat": "appends without a bound",
    "sprintf": "formats into a fixed buffer",
    "gets": "reads without a bound",
    "memcpy": "copies a caller-supplied length",
    "dlopen": "loads a library by name at run time",
    "ptrace": "attaches to another process",
    "fork": "starts a process",
}

# Instrumentation and hooking runtimes. A production app that links one is either
# an analysis build or an app that expects to be instrumented; either way the
# reader should be told, because it changes what a later dynamic step would meet.
# The list is the one the APK analyser in his other repository carries, kept here
# as names rather than code: frida, xposed, substrate, dobby and inlinehook.
INSTRUMENTATION = (
    "frida", "xposed", "substrate", "dobby", "inlinehook",
)

PEM = re.compile(r"-----BEGIN [A-Z ]+-----")
KEY_SHAPED = re.compile(r"(?:pin-sha256:|AKIA[0-9A-Z]{12,}|AIza[0-9A-Za-z_-]{20,}|"
                        r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----|sk_live_[0-9A-Za-z]{10,})")
PRINTABLE_RUN = re.compile(rb"[\x20-\x7e]{8,}")


def _refuse(kind, detail):
    print(json.dumps({"tool": "elf_surface", "status": "refused",
                      "refusal": {"class": kind, "detail": detail}}, indent=1))
    return 2


def _section_name(blob, shstr_offset, shstr_size, name_offset):
    if not shstr_size:
        return ""
    start = shstr_offset + name_offset
    if start >= len(blob):
        return ""
    end = blob.find(b"\x00", start)
    if end < 0 or end > shstr_offset + shstr_size:
        end = shstr_offset + shstr_size
    return blob[start:end].decode("utf-8", "replace")


def _kind(value):
    if value.startswith(("http://", "https://")):
        return "url"
    if PEM.search(value):
        return "certificate"
    if KEY_SHAPED.search(value):
        return "key_shaped"
    if value.startswith("/"):
        return "path"
    if re.match(r"^(?:[a-z]+\.)+[a-z]{2,}(?:/|$)", value):
        return "host"
    return "text"


def parse(blob):
    """The binary as a dict, or a refusal with the reason it cannot be read."""
    if len(blob) < 52:
        return {"refusal": ("truncated", "the file is %d bytes, shorter than an ELF header" % len(blob))}
    if blob[:4] != b"\x7fELF":
        return {"refusal": ("not_an_elf", "the file does not start with the ELF magic; it is not an ELF binary")}
    ei_class, ei_data = blob[4], blob[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return {"refusal": ("unsupported_class",
                            "ELF class %d / data %d is not a 32- or 64-bit little- or big-endian binary"
                            % (ei_class, ei_data))}
    endian = "<" if ei_data == 1 else ">"
    bits = 64 if ei_class == 2 else 32
    if bits == 64:
        if len(blob) < 64:
            return {"refusal": ("truncated", "the file ends inside the ELF header")}
        fields = struct.unpack(endian + "HHIQQQIHHHHHH", blob[16:64])
    else:
        fields = struct.unpack(endian + "HHIIIIIHHHHHH", blob[16:52])
    (e_type, e_machine, _version, _entry, e_phoff, e_shoff, _flags,
     _ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = fields

    if e_shnum and e_shoff + e_shnum * e_shentsize > len(blob):
        return {"refusal": ("truncated",
                            "the section header table ends past the end of the file (%d bytes)" % len(blob))}

    sections = []
    for index in range(e_shnum):
        offset = e_shoff + index * e_shentsize
        if offset + e_shentsize > len(blob):
            break
        if bits == 64:
            (name, kind, flags, addr, sh_offset, size, link, info, align, entsize) = struct.unpack(
                endian + "IIQQQQIIQQ", blob[offset:offset + 64])
        else:
            (name, kind, flags, addr, sh_offset, size, link, info, align, entsize) = struct.unpack(
                endian + "IIIIIIIIII", blob[offset:offset + 40])
        sections.append({"index": index, "name_offset": name, "type": kind, "flags": flags,
                         "addr": addr, "offset": sh_offset, "size": size, "link": link,
                         "info": info, "align": align, "entsize": entsize, "name": ""})

    if sections and e_shstrndx < len(sections):
        shstr = sections[e_shstrndx]
        for section in sections:
            section["name"] = _section_name(blob, shstr["offset"], shstr["size"], section["name_offset"])

    program_headers = []
    for index in range(e_phnum):
        offset = e_phoff + index * e_phentsize
        if offset + e_phentsize > len(blob):
            break
        if bits == 64:
            p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, _align = struct.unpack(
                endian + "IIQQQQQQ", blob[offset:offset + 56])
        else:
            p_type, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, p_flags, _align = struct.unpack(
                endian + "IIIIIIII", blob[offset:offset + 32])
        program_headers.append({"type": p_type, "flags": p_flags, "offset": p_offset,
                                "filesz": p_filesz, "vaddr": p_vaddr})

    strings_by_section = {}
    symbols = []
    dynamic = []
    for section in sections:
        if section["type"] in (2, 11) and section["offset"] < len(blob):
            entry_size = section["entsize"] or (24 if bits == 64 else 16)
            strtab = sections[section["link"]] if section["link"] < len(sections) else None
            count = section["size"] // entry_size if entry_size else 0
            for index in range(count):
                start = section["offset"] + index * entry_size
                if start + entry_size > len(blob):
                    break
                if bits == 64:
                    name_offset, info, _other, shndx, value, size = struct.unpack(
                        endian + "IBBHQQ", blob[start:start + 24])
                else:
                    name_offset, value, size, info, _other, shndx = struct.unpack(
                        endian + "IIIBBH", blob[start:start + 16])
                name = ""
                if strtab and name_offset:
                    name = _section_name(blob, strtab["offset"], strtab["size"], name_offset)
                if not name:
                    continue
                bind, kind = info >> 4, info & 0xF
                symbols.append({"name": name, "bind": bind, "type": kind, "shndx": shndx,
                                "value": value, "size": size, "table": section["name"]})
        if section["type"] == 6 and section["offset"] < len(blob):
            step = 16 if bits == 64 else 8
            count = section["size"] // step if step else 0
            for index in range(count):
                start = section["offset"] + index * step
                if start + step > len(blob):
                    break
                tag, value = struct.unpack(endian + ("QQ" if bits == 64 else "II"), blob[start:start + step])
                dynamic.append((tag, value))

    # Strings: the read-only and initialised data sections, or - on a stripped
    # binary whose section table was removed - the readable load segments.
    sources = [section for section in sections if section["name"] in (".rodata", ".data")]
    if not sources:
        sources = [{"name": "PT_LOAD", "offset": header["offset"], "size": header["filesz"]}
                   for header in program_headers
                   if header["type"] == 1 and header["flags"] & 4 and not header["flags"] & 1]
    found = []
    total = 0
    for section in sources:
        start = section["offset"]
        chunk = blob[start:start + section["size"]]
        for match in PRINTABLE_RUN.finditer(chunk):
            value = match.group().decode("ascii", "replace")
            total += 1
            if len(found) < 500:
                found.append({"value": value, "section": section["name"] or "segment",
                              "offset": start + match.start(), "kind": _kind(value)})

    # The libraries the binary asks the loader for. A gadget is linked, not
    # imported as a symbol, so the import list alone would miss it.
    dynstr = next((section for section in sections if section["name"] == ".dynstr"), None)
    needed = []
    if dynstr:
        for tag, value in dynamic:
            if tag == 1:
                name = _section_name(blob, dynstr["offset"], dynstr["size"], value)
                if name:
                    needed.append(name)

    stack = [header for header in program_headers if header["type"] == 0x6474E551]
    imports = [symbol["name"] for symbol in symbols if symbol["shndx"] == 0]
    exports = [symbol for symbol in symbols
               if symbol["shndx"] != 0 and symbol["bind"] in (1, 2) and symbol["type"] in (1, 2)]
    return {
        "arch": MACHINES.get(e_machine, "machine-0x%x" % e_machine),
        "bits": bits,
        "endian": "little" if ei_data == 1 else "big",
        "type": TYPES.get(e_type, "type-%d" % e_type),
        "sections": [section["name"] for section in sections if section["name"]],
        "symbols": symbols,
        "imports": imports,
        "exports": [{"name": symbol["name"], "type": "object" if symbol["type"] == 1 else "function",
                     "section": sections[symbol["shndx"]]["name"] if symbol["shndx"] < len(sections) else None}
                    for symbol in exports],
        "needed": needed,
        "strings": found,
        "strings_total": total,
        "dynamic": dynamic,
        "hardening": {
            "pie": e_type == 3,
            "nx": bool(stack) and not (stack[0]["flags"] & 1),
            "canary": "__stack_chk_fail" in imports or "__stack_chk_guard" in imports,
            "bind_now": any(tag in (30, 0x6FFFFFFB) and value & 1 for tag, value in dynamic),
            "relro": any(header["type"] == 0x6474E552 for header in program_headers),
        },
        "stack_executable": bool(stack) and bool(stack[0]["flags"] & 1),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--binary", required=True, help="local ELF file, usually lib/<abi>/lib*.so from an APK")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    path = args.binary
    if re.match(r"^[a-z]+://", path, re.I):
        return _refuse("not_a_local_file", "%r is a remote target; this tool reads a file on disk" % path)
    if not os.path.isfile(path):
        return _refuse("not_a_local_file", "%r is not a file this tool can read" % path)
    try:
        blob = open(path, "rb").read()
    except OSError as exc:
        return _refuse("unreadable", str(exc))

    report = parse(blob)
    if "refusal" in report:
        return _refuse(*report["refusal"])

    jni = [item["name"] for item in report["exports"] if item["name"].startswith("Java_")]
    # Imports first, then strings: a linked library is the strong signal, a string
    # naming one is the weak one, and the report keeps them apart.
    instrumented = sorted({name for name in list(report["imports"]) + list(report["needed"])
                           if any(token in name.lower() for token in INSTRUMENTATION)})
    instrumented_strings = sorted({item["value"] for item in report["strings"]
                                   if any(token in item["value"].lower() for token in INSTRUMENTATION)})
    dangerous = sorted({name for name in report["imports"] if name in DANGEROUS})
    document = {
        "tool": "elf_surface",
        "status": "completed",
        "binary": path,
        "arch": report["arch"],
        "bits": report["bits"],
        "endian": report["endian"],
        "type": report["type"],
        "hardening": report["hardening"],
        "counts": {
            "symbols": len(report["symbols"]),
            "imports": len(report["imports"]),
            "exports": len(report["exports"]),
            "jni_exports": len(jni),
            "dangerous_imports": len(dangerous),
            "strings": report["strings_total"],
            "strings_reported": len(report["strings"]),
            "sections": len(report["sections"]),
        },
        "imports": sorted(set(report["imports"])),
        "needed": report["needed"],
        "exports": report["exports"],
        "jni_exports": jni,
        "dangerous_imports": [{"name": name, "why": DANGEROUS[name]} for name in dangerous],
        "instrumentation": {"imports": instrumented, "strings": instrumented_strings,
                            "declared": list(INSTRUMENTATION)},
        "strings": report["strings"],
        "unrecovered": None,
    }
    if not report["symbols"]:
        document["unrecovered"] = ("the binary carries no symbol table, so exports and imports are unknown; the "
                                   "strings and hardening flags above were still read from the headers")
    elif report["strings_total"] > len(report["strings"]):
        document["unrecovered"] = ("%d strings were found and %d reported; the list is a sample, not the whole "
                                   "section" % (report["strings_total"], len(report["strings"])))

    if args.json:
        print(json.dumps(document, indent=1))
        return 0

    print("%s: %s %d-bit %s, %s" % (path, report["arch"], report["bits"], report["endian"], report["type"]))
    hardening = document["hardening"]
    print("hardening: PIE %s, NX %s, canary %s, BIND_NOW %s, RELRO %s"
          % tuple("yes" if hardening[key] else "no"
                  for key in ("pie", "nx", "canary", "bind_now", "relro")))
    print("symbols: %d, imports %d, exports %d, JNI exports %d"
          % (len(report["symbols"]), len(report["imports"]), len(report["exports"]), len(jni)))
    for name in jni:
        print("  jni  %s" % name)
    for item in document["dangerous_imports"]:
        print("  import  %-14s %s" % (item["name"], item["why"]))
    if instrumented or instrumented_strings:
        print("instrumentation: %s" % ", ".join(instrumented + instrumented_strings))
    for item in report["strings"][:20]:
        print("  %-11s %s  (%s+0x%x)" % (item["kind"], item["value"], item["section"], item["offset"]))
    if document["unrecovered"]:
        print("unrecovered: %s" % document["unrecovered"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
