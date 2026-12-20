#!/usr/bin/env python3
"""A synthetic PE file with known sections, and a file that is not a PE.

    python3 scripts/pe_control.py

This proves the parser, not malware analysis: the file is built here, byte by
byte, with two sections whose names and sizes are known in advance, and a text
file beside it that must be refused. A real sample would prove more about real
binaries and nothing more about the parser - and fetching one is not something
this repository should do to run a test.
"""
import json
import os
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "data", "scripts", "pe_file_analyzer_imports_exports_section.py")

SECTIONS = ((b".text", 0x200, 0x1000), (b".data", 0x200, 0x2000))


def build_pe():
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)

    coff = struct.pack(
        "<4sHHIIIHH", b"PE\x00\x00",
        0x8664,                      # machine: x86-64
        len(SECTIONS),               # number of sections
        0, 0, 0,                     # timestamp, symbol table, symbol count
        0xE0,                        # size of the optional header
        0x0022,                      # characteristics: executable, large address
    )

    optional = bytearray(0xE0)
    struct.pack_into("<H", optional, 0, 0x20B)   # PE32+
    struct.pack_into("<I", optional, 16, 0x1000)  # entry point
    struct.pack_into("<I", optional, 56, 0x4000)  # image base (low half)
    struct.pack_into("<I", optional, 32, 0x1000)  # section alignment
    struct.pack_into("<I", optional, 36, 0x200)   # file alignment
    struct.pack_into("<I", optional, 56 + 0, 0x4000)

    headers_end = 0x40 + len(coff) + len(optional)
    table = b""
    for name, size, rva in SECTIONS:
        table += struct.pack("<8sIIIIIIHHI", name, 0x200, rva, size, 0x200,
                             0, 0, 0, 0, 0x60000020)

    header_size = headers_end + len(table)
    pad = b"\x00" * (0x200 - (header_size % 0x200))
    body = b""
    for _, size, _ in SECTIONS:
        body += b"\x90" * size
    return bytes(dos) + coff + bytes(optional) + table + pad + body


def control():
    with tempfile.TemporaryDirectory() as directory:
        pe_path = os.path.join(directory, "synthetic.exe")
        text_path = os.path.join(directory, "not-a-pe.txt")
        with open(pe_path, "wb") as handle:
            handle.write(build_pe())
        with open(text_path, "w", encoding="utf-8") as handle:
            handle.write("this is not a PE file\n")

        def run(path):
            done = subprocess.run([sys.executable, TOOL, "--json", path],
                                  capture_output=True, text=True, timeout=120, cwd=ROOT)
            text = done.stdout + done.stderr
            start = text.find("{")
            return json.JSONDecoder().raw_decode(text[start:])[0] if start >= 0 else {}

        pe = run(pe_path)
        text = run(text_path)

    found = json.dumps(pe)
    names = [name.decode() for name, _, _ in SECTIONS]
    ok = all(name in found for name in names) and not json.dumps(text).count(".text")
    return {
        "control": "ok" if ok else "failed",
        "note": "parses a synthetic PE; it says nothing about real binaries",
        "sections_expected": names,
        "pe_status": pe.get("status"),
        "non_pe_status": text.get("status"),
        "non_pe_error": str(text.get("error") or text.get("summary"))[:120],
    }


def main():
    print(json.dumps(control(), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
