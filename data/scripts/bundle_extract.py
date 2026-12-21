"""Recover the endpoints a compiled JavaScript bundle reaches, and prove which are reachable.

A URL string inside a bundle is a hypothesis. A URL string inside a function that
nothing calls is not even that: it is text the application carries and never runs.
The difference between the two is what this tool reports, and it reports it as a
reference chain from the module's own entry statements down to the call site, so
the claim can be checked without reading the bundle:

    init -> loadUsers -> fetch("https://api.example.test/v1/users")

Every reported endpoint carries the byte offset of its literal, so a reader can
open the file at that offset and see the literal the tool claims. The tool refuses
rather than guesses: an input that is not a local file, an input that is not
JavaScript, and a bundle whose literals live in a string table it does not decode
are all reported as such, never as "0 endpoints".

Zero network requests. The bundle is a file on disk, saved by recon.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _os
import sys as _sys

_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import _jsref  # noqa: E402

MAX_BYTES = 64 * 1024 * 1024
MAX_READ = 8 * 1024 * 1024

REFUSAL_CLASSES = (
    "not_a_local_file",
    "not_javascript",
    "too_large",
    "unreadable",
)


def analyse(text):
    literals, code = _jsref.scan(text)
    table = _jsref.functions(code)
    chains, enclosing = _jsref.reachability(code, table)
    endpoints, unreachable = [], []
    seen = set()
    consumed = set()

    for literal in literals:
        if literal["offset"] in consumed:
            # Already reported as part of a folded concatenation.
            continue
        value = literal["value"]
        kind = _jsref.classify(value, literal)
        if kind in ("other", "path"):
            # A path that is only the head of a concatenation is not the path the
            # bundle requests; folding first keeps half a route out of the report.
            folded = _jsref.fold(text, literal)
            if folded:
                value, kind = folded[0], "template"
                consumed.update(folded[1])
        if kind == "template" and len(re.findall(r"[A-Za-z0-9]{2,}",
                                                 re.sub(r"\$\{expr\}", "", value))) == 0:
            # A template with no literal word in it - jQuery's `"//" + protocol`
            # is the example - names no endpoint: everything in it is computed.
            continue
        if kind == "template" and not re.match(r"^(?:https?:)?//|^/", value):
            # A fold that produced something that is not a path or a URL - an
            # object tag, a regular expression's body - is not an endpoint.
            continue
        if kind == "other":
            continue
        if kind == "path" and len(value) < 4:
            continue
        if kind == "url" and not re.match(r"^(?:https?:)?//[A-Za-z0-9.-]+\.[A-Za-z]{2,}", value):
            continue
        owner = enclosing(literal["offset"])
        # A literal at the top level runs when the module loads, so it is reached
        # by definition; the chain says so instead of leaving it unexplained.
        chain = chains.get(id(owner), []) if owner else ["<module>"]
        row = {
            "value": value,
            "kind": kind,
            "decoder": "literal",
            "call": _jsref.call_before(code, literal["offset"]),
            "evidence": _jsref.line_col(text, literal["offset"]),
            "reachable": bool(chain),
            "chain": chain,
        }
        if chain:
            key = (value, row["evidence"]["offset"])
            if key in seen:
                continue
            seen.add(key)
            endpoints.append(row)
        else:
            row["why"] = "no reference path from module entry reaches the enclosing function"
            unreachable.append(row)

    source_map = _jsref.SOURCE_MAP.search(text)
    table_found = bool(_jsref.STRING_TABLE.search(text))
    return {
        "literals": len(literals),
        "functions": len(table),
        "endpoints": endpoints,
        "unreachable": unreachable,
        "source_map": source_map.group(1) if source_map else None,
        "string_table": {
            "detected": table_found,
            "complete": not table_found,
            "note": ("this bundle builds its strings in a table; the literals recovered here are the ones "
                     "written plainly, and `string_table_decode` is the tool that recovers the rest"
                     if table_found else "no string table detected"),
        },
    }


def result_document(path, text, report, other=None):
    endpoints = report["endpoints"]
    unreachable = report["unreachable"]
    document = {
        "tool": "bundle_extract",
        "status": "completed",
        "bundle": path,
        "sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(),
        "bytes": len(text),
        "source_map": report["source_map"],
        "string_table": report["string_table"],
        "counts": {
            "literals": report["literals"],
            "functions": report["functions"],
            "endpoints": len(endpoints),
            "reachable": len(endpoints),
            "unreachable": len(unreachable),
            "templates": len([row for row in endpoints if row["kind"] == "template"]),
        },
        "endpoints": endpoints,
        "unreachable": unreachable,
        "method": ("static reference walk: a literal is reachable when the function enclosing it is referenced "
                   "from module entry, directly or through other referenced functions; the chain is reported"),
        "unrecovered": None,
    }
    if other is not None:
        mine = {row["value"] for row in endpoints}
        theirs = {row["value"] for row in other["endpoints"]}
        document["diff"] = {
            "against": other["bundle"],
            "added": sorted(mine - theirs),
            "removed": sorted(theirs - mine),
            "shared": len(mine & theirs),
        }
    if report["literals"] == 0:
        document["status"] = "not_recovered"
        document["unrecovered"] = ("the file holds no string literal at all, so nothing is claimed about what it "
                                   "requests; this is not a bundle with zero endpoints")
    elif not endpoints and unreachable:
        document["unrecovered"] = ("every endpoint-shaped literal sits in a function no reference path reaches, "
                                   "so the bundle carries them without reaching them")
    return document


def _refuse(kind, detail):
    print(json.dumps({"tool": "bundle_extract", "status": "refused",
                      "refusal": {"class": kind, "detail": detail}}, indent=1))
    return 2


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bundle", required=True, help="local file holding the bundle")
    parser.add_argument("--diff", help="a second bundle; report endpoints added or removed between the two")
    parser.add_argument("--json", action="store_true", help="print the document instead of a summary")
    args = parser.parse_args(argv)

    path = args.bundle
    if re.match(r"^[a-z]+://", path, re.I):
        return _refuse("not_a_local_file",
                       "this tool reads a file on disk; %r is a remote target, and fetching it is a request the "
                       "program's rules have to govern, not a file read" % path)
    if not os.path.exists(path):
        return _refuse("not_a_local_file", "%r does not exist; nothing was read" % path)
    if os.path.isdir(path):
        return _refuse("not_a_local_file", "%r is a directory; this tool reads one bundle file" % path)
    try:
        size = os.path.getsize(path)
        if size > MAX_BYTES:
            return _refuse("too_large", "%d bytes is beyond the %d this tool reads in one pass" % (size, MAX_BYTES))
        text = open(path, "r", encoding="utf-8", errors="replace").read(MAX_READ)
    except OSError as exc:
        return _refuse("unreadable", str(exc))

    if "{" not in text and "(" not in text:
        return _refuse("not_javascript", "the file holds no brace and no parenthesis, so it is not a bundle")

    report = analyse(text)
    other = None
    if args.diff:
        try:
            other_text = open(args.diff, "r", encoding="utf-8", errors="replace").read(MAX_READ)
        except OSError as exc:
            return _refuse("unreadable", str(exc))
        other = result_document(args.diff, other_text, analyse(other_text))
    document = result_document(path, text, report, other)

    if args.json:
        print(json.dumps(document, indent=1))
        return 0

    counts = document["counts"]
    print("bundle: %s (%d bytes, sha256 %s)" % (path, document["bytes"], document["sha256"][:16]))
    print("literals: %d, endpoints reachable: %d, endpoint-shaped but unreachable: %d"
          % (counts["literals"], counts["reachable"], counts["unreachable"]))
    if document["source_map"]:
        print("source map named in the bundle: %s" % document["source_map"])
    if not document["string_table"]["complete"]:
        print("string table: present - run string_table_decode for the literals not written plainly")
    for row in document["endpoints"][:40]:
        print("  %-8s %-9s %s  (%s:%d)"
              % (row["kind"], row["call"] or "-", row["value"],
                 row["chain"][-1] if row["chain"] else "-", row["evidence"]["line"]))
    if document["unrecovered"]:
        print("unrecovered: %s" % document["unrecovered"])
    if other is not None:
        print("diff against %s: +%d -%d" % (args.diff, len(document["diff"]["added"]),
                                            len(document["diff"]["removed"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
