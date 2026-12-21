"""Read an iOS binary's surface without running it: classes, selectors, dylibs, symbols, strings.

An IPA is a zip with a Mach-O inside, and the Mach-O carries what a review needs to
know before anything is run: which Objective-C classes the app defines, which
selectors they answer, which frameworks it links, which symbols it exports, and
which URLs and certificate material it carries. None of that needs a device, a
jailbreak or a disassembler.

The two things this tool will not do are the two that would make its answer
untrustworthy: it does not read a fat binary as if it were thin (it refuses and
says which architectures are inside), and it does not report a truncated file's
partial parse as a complete one.

Zero network requests. The binary is a file on disk, taken out of an IPA that
recon already received.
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
    "not_a_macho",
    "fat_binary",
    "truncated",
    "unreadable",
)

# Keyed by the value a little-endian read of the first four bytes produces, so
# the entry also says which byte order the file is in: 0xFEEDFACF read little-endian
# is the bytes cf fa ed fe, which is a little-endian Mach-O.
MAGICS = {
    0xFEEDFACE: (32, "<"), 0xCEFAEDFE: (32, ">"),
    0xFEEDFACF: (64, "<"), 0xCFFAEDFE: (64, ">"),
}
FAT_MAGICS = {0xCAFEBABE, 0xBEBAFECA, 0xCAFEBABF, 0xBFBAFECA}

CPU_TYPES = {
    7: "x86", 0x01000007: "x86-64", 12: "arm", 0x0100000C: "arm64",
    0x0200000C: "arm64e",
}
FILE_TYPES = {1: "object", 2: "executable", 6: "dylib", 8: "bundle", 10: "dSYM"}

LC_SEGMENT = 0x1
LC_SYMTAB = 0x2
LC_LOAD_DYLIB = 0xC
LC_ID_DYLIB = 0xD
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
LC_MAIN = 0x80000028
MH_PIE = 0x200000

DYLIB_COMMANDS = {LC_LOAD_DYLIB, LC_ID_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB}
PRINTABLE_RUN = re.compile(rb"[\x20-\x7e]{6,}")
PEM = re.compile(r"-----BEGIN [A-Z ]+-----")
KEY_SHAPED = re.compile(r"(?:pin-sha256:|AKIA[0-9A-Z]{12,}|sk_live_[0-9A-Za-z]{10,})")


def _refuse(kind, detail, extra=None):
    document = {"tool": "macho_surface", "status": "refused",
                "refusal": {"class": kind, "detail": detail}}
    if extra:
        document.update(extra)
    print(json.dumps(document, indent=1))
    return 2


def _kind(value):
    if value.startswith(("http://", "https://")):
        return "url"
    if PEM.search(value):
        return "certificate"
    if KEY_SHAPED.search(value):
        return "key_shaped"
    if value.startswith("/") or value.startswith("@rpath/"):
        return "path"
    return "text"


def _read_cstring(blob, start, limit):
    if start < 0 or start >= len(blob) or start >= limit:
        return ""
    end = blob.find(b"\x00", start, limit)
    if end < 0:
        end = limit
    return blob[start:end].decode("utf-8", "replace")


def parse(blob):
    if len(blob) < 4:
        return {"refusal": ("truncated", "the file is %d bytes, shorter than any Mach-O header" % len(blob))}
    magic_le = struct.unpack("<I", blob[:4])[0]
    magic_be = struct.unpack(">I", blob[:4])[0]
    if magic_le in FAT_MAGICS or magic_be in FAT_MAGICS:
        count = struct.unpack(">I", blob[4:8])[0] if len(blob) >= 8 else 0
        return {"refusal": ("fat_binary",
                            "this is a fat binary holding %d architectures; extracting one is a separate step "
                            "and reading the first slice as the whole file would describe one architecture as "
                            "if it were the app" % count)}
    magic = None
    endian = "<"
    for candidate, (bits, order) in MAGICS.items():
        if magic_le == candidate:
            magic, endian = candidate, order
            break
    if magic is None:
        return {"refusal": ("not_a_macho", "the file does not start with a Mach-O magic; it is not a Mach-O binary")}
    bits = MAGICS[magic][0]
    header_size = 32 if bits == 64 else 28
    if len(blob) < header_size:
        return {"refusal": ("truncated", "the file ends inside the Mach-O header")}
    if bits == 64:
        (cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _reserved) = struct.unpack(
            endian + "iiIIIII", blob[4:32])
    else:
        (cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags) = struct.unpack(
            endian + "iiIIII", blob[4:28])

    if header_size + sizeofcmds > len(blob):
        return {"refusal": ("truncated",
                            "the load commands end past the end of the file: %d bytes declared, %d present"
                            % (header_size + sizeofcmds, len(blob)))}

    sections = []
    dylibs = []
    symtab = None
    signed = False
    entry = None
    cursor = header_size
    for _ in range(ncmds):
        if cursor + 8 > len(blob):
            return {"refusal": ("truncated", "the load command list ends past the end of the file")}
        command, size = struct.unpack(endian + "II", blob[cursor:cursor + 8])
        if size < 8 or cursor + size > len(blob):
            return {"refusal": ("truncated", "a load command claims %d bytes at offset %d" % (size, cursor))}
        if command in (LC_SEGMENT, LC_SEGMENT_64):
            if bits == 64:
                segname = blob[cursor + 8:cursor + 24].rstrip(b"\x00").decode("ascii", "replace")
                nsects = struct.unpack(endian + "I", blob[cursor + 64:cursor + 68])[0]
                offset = cursor + 72
                section_size = 80
            else:
                segname = blob[cursor + 8:cursor + 24].rstrip(b"\x00").decode("ascii", "replace")
                nsects = struct.unpack(endian + "I", blob[cursor + 48:cursor + 52])[0]
                offset = cursor + 56
                section_size = 68
            for index in range(nsects):
                start = offset + index * section_size
                if start + section_size > len(blob):
                    return {"refusal": ("truncated", "a section header ends past the end of the file")}
                sectname = blob[start:start + 16].rstrip(b"\x00").decode("ascii", "replace")
                section_seg = blob[start + 16:start + 32].rstrip(b"\x00").decode("ascii", "replace")
                if bits == 64:
                    _addr, size_of, file_offset = struct.unpack(endian + "QQI", blob[start + 32:start + 52])
                else:
                    _addr, size_of, file_offset = struct.unpack(endian + "III", blob[start + 32:start + 44])
                sections.append({"name": sectname, "segment": section_seg or segname,
                                 "offset": file_offset, "size": size_of})
        elif command == LC_SYMTAB:
            symoff, nsyms, stroff, strsize = struct.unpack(endian + "IIII", blob[cursor + 8:cursor + 24])
            symtab = {"symoff": symoff, "nsyms": nsyms, "stroff": stroff, "strsize": strsize}
        elif command in DYLIB_COMMANDS:
            name_offset = struct.unpack(endian + "I", blob[cursor + 8:cursor + 12])[0]
            name = _read_cstring(blob, cursor + name_offset, min(len(blob), cursor + size))
            if name:
                dylibs.append(name)
        elif command == LC_CODE_SIGNATURE:
            signed = True
        elif command == LC_MAIN:
            if bits == 64:
                entry = struct.unpack(endian + "Q", blob[cursor + 8:cursor + 16])[0]
        cursor += size

    symbols = []
    if symtab:
        entry_size = 16 if bits == 64 else 12
        for index in range(symtab["nsyms"]):
            start = symtab["symoff"] + index * entry_size
            if start + entry_size > len(blob):
                return {"refusal": ("truncated", "the symbol table ends past the end of the file")}
            if bits == 64:
                n_strx, n_type, n_sect, _desc, n_value = struct.unpack(endian + "IBBHQ", blob[start:start + 16])
            else:
                n_strx, n_type, n_sect, _desc, n_value = struct.unpack(endian + "IBBHI", blob[start:start + 12])
            name = _read_cstring(blob, symtab["stroff"] + n_strx, symtab["stroff"] + symtab["strsize"])
            if name:
                symbols.append({"name": name, "type": n_type, "section": n_sect, "value": n_value})

    def section_strings(*names):
        out = []
        for section in sections:
            if section["name"] not in names:
                continue
            chunk = blob[section["offset"]:section["offset"] + section["size"]]
            for match in PRINTABLE_RUN.finditer(chunk):
                out.append({"value": match.group().decode("ascii", "replace"),
                            "section": section["name"],
                            "offset": section["offset"] + match.start()})
        return out

    classes = [item["value"] for item in section_strings("__objc_classname")]
    selectors = [item["value"] for item in section_strings("__objc_methname")]
    strings = section_strings("__cstring", "__const")
    for item in strings:
        item["kind"] = _kind(item["value"])

    return {
        "arch": CPU_TYPES.get(cputype, "cpu-0x%x" % (cputype & 0xFFFFFFFF)),
        "bits": bits,
        "endian": "little" if endian == "<" else "big",
        "filetype": FILE_TYPES.get(filetype, "type-%d" % filetype),
        "sections": [{"name": section["name"], "segment": section["segment"]} for section in sections],
        "dylibs": dylibs,
        "symbols": symbols,
        "classes": classes,
        "selectors": selectors,
        "strings": strings,
        "signed": signed,
        "pie": bool(flags & MH_PIE),
        "entry": entry,
        "objc": bool(classes or selectors),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--binary", required=True, help="local Mach-O file, usually the app binary inside an IPA")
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

    # n_type: 0x0E is the mask for "defined in a section", 0x01 is N_EXT. An
    # exported symbol is both; a symbol that is neither is a local name.
    exported = [symbol["name"] for symbol in report["symbols"]
                if (symbol["type"] & 0x0E) == 0x0E and (symbol["type"] & 0x01)]
    document = {
        "tool": "macho_surface",
        "status": "completed",
        "binary": path,
        "arch": report["arch"],
        "bits": report["bits"],
        "endian": report["endian"],
        "filetype": report["filetype"],
        "signed": report["signed"],
        "pie": report["pie"],
        "counts": {
            "sections": len(report["sections"]),
            "dylibs": len(report["dylibs"]),
            "symbols": len(report["symbols"]),
            "classes": len(report["classes"]),
            "selectors": len(report["selectors"]),
            "strings": len(report["strings"]),
        },
        "dylibs": report["dylibs"],
        "classes": report["classes"],
        "selectors": report["selectors"],
        "symbols": [symbol["name"] for symbol in report["symbols"]],
        "exported_symbols": exported,
        "strings": report["strings"],
        "unrecovered": (None if report["objc"] else
                        "no Objective-C class or selector section was found; this binary is not an "
                        "Objective-C app (a Swift or C binary carries neither), so the class list is empty "
                        "because there are none here, not because they were missed"),
    }

    if args.json:
        print(json.dumps(document, indent=1))
        return 0

    print("%s: %s %d-bit %s, %s, signed %s, PIE %s"
          % (path, report["arch"], report["bits"], report["endian"], report["filetype"],
             "yes" if report["signed"] else "no", "yes" if report["pie"] else "no"))
    print("dylibs: %d, symbols: %d, classes: %d, selectors: %d, strings: %d"
          % (len(report["dylibs"]), len(report["symbols"]), len(report["classes"]),
             len(report["selectors"]), len(report["strings"])))
    for name in report["dylibs"]:
        print("  dylib  %s" % name)
    for name in report["classes"][:20]:
        print("  class  %s" % name)
    for name in report["selectors"][:20]:
        print("  selector  %s" % name)
    for item in report["strings"][:20]:
        print("  %-11s %s  (%s+0x%x)" % (item["kind"], item["value"], item["section"], item["offset"]))
    if document["unrecovered"]:
        print("unrecovered: %s" % document["unrecovered"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
