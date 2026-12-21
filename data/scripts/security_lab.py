#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Read one untrusted file with six read-only readers, inside a closed container.

The readers are ImageMagick's `identify` and binutils' `strings`, `readelf` and
`objdump`, and they are the tools a parser is written for: the file they read is
the input an attacker controls, and a parser is the part of a reader that input
reaches. This tool does not parse anything itself. It hands the file to those
readers inside `engine.security_lab`'s container, where the target is one
read-only bind mount, the network is off, the root filesystem is read-only, every
capability is dropped, and the wall clock is clamped at 60 seconds.

What it reports is what a reader printed, with the exit code and the stderr it
printed it with. A reader that failed is a failed read, not an empty result: an
`objdump` that exits 1 because the file is not an ELF has answered the question
"is this an ELF" with no, and says so as `failed` rather than as a clean file.

Declared limits, and what they cost:

  * a container runtime is required. Without one the tool refuses with
    `no_container_runtime` and reads nothing; it never falls back to running a
    reader on the host, because a fallback is the boundary gone;
  * the image must already be on the host. A run never pulls one
    (`--pull never`), so a missing image is `image_absent`, not a download;
  * the allow-list is six names. There is no argument that names a binary, and
    no reader outside the six: `--reader` is checked against the list and an
    unknown name is refused before any container exists;
  * 512 MB input, 60 second wall clock, 64 KB of captured output per stream.

Usage:
    python security_lab.py --reader strings --file ./sample.bin [--json]
"""
from __future__ import annotations

import argparse
import json
import os
import sys

# The runner starts a tool with this directory on sys.path; the engine is found
# from the repository root, which is two levels up from here.
_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from engine import security_lab as lab  # noqa: E402

REFUSAL_CLASSES = lab.REFUSAL_CLASSES


def _refuse(document, code=2):
    print(json.dumps(document, indent=1))
    return code


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Read one file with the six allow-listed readers, in a closed container.")
    parser.add_argument("--reader", required=True,
                        help="one of: %s" % ", ".join(lab.readers()))
    parser.add_argument("--file", required=True,
                        help="the file to read; it is bind-mounted read-only and is the only "
                             "file the container can see")
    parser.add_argument("--timeout", type=int, default=lab.DEFAULT_TIMEOUT,
                        help="wall clock in seconds, clamped at %d" % lab.MAX_TIMEOUT)
    parser.add_argument("--json", action="store_true", help="print the whole document as JSON")
    args = parser.parse_args(argv)

    path = os.path.abspath(args.file)
    document = lab.run_reader(args.reader, path, timeout=args.timeout)
    document["file"] = path
    document["tool"] = "security_lab"

    if args.json:
        print(json.dumps(document, indent=1))
    else:
        print("security_lab: %s on %s -> %s" % (document.get("reader"), path, document.get("status")))
        if document.get("refusal"):
            print("refused (%s): %s" % (document["refusal"]["class"], document["refusal"]["detail"]))
        if document.get("stdout"):
            print(document["stdout"])
        if document.get("stderr"):
            print("stderr: %s" % document["stderr"])

    if document.get("status") == "ok":
        return 0
    if document.get("status") == "refused":
        return 2
    return 1


if __name__ == "__main__":
    sys.exit(main())
