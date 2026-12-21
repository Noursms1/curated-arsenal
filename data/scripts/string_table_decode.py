"""Recover an obfuscated bundle's string table, the decoder that indexes it, and which entries run.

A minified bundle is readable enough to grep. An obfuscated one is not: the strings
live in an array, a decoder function indexes it, and the array is rotated at load
time, so the literal at index 0 in the source is not the string at index 0 when the
code runs. Grepping the file finds hex escapes; reading the file finds nothing.

This tool recovers the table, applies the rotation it can see, resolves every
constant-indexed call site to the string the runtime would get, and marks each
entry with whether a reference path from module entry reaches the call site. Three
answers are kept apart because they mean different things:

    reachable      the entry is used by code the module can reach
    unreachable    the entry is used only by a function nothing references
    unreferenced   the entry is in the table and used by nothing at all

A rotation it cannot read is a refusal, not a guess: the tool says
`rotation_undetermined` and asks for the count, because a table read with the wrong
rotation produces confident strings that are simply wrong.

Zero network requests. The bundle is a file on disk.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

import os as _os
import sys as _sys

_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import _jsref  # noqa: E402

MAX_BYTES = 64 * 1024 * 1024
MAX_READ = 8 * 1024 * 1024

REFUSAL_CLASSES = (
    "not_a_local_file",
    "no_string_table",
    "decoder_not_recovered",
    "rotation_undetermined",
    "too_large",
    "unreadable",
)

TABLE_DECL = re.compile(
    r"\b(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s*=\s*\[(.*?)\]\s*;", re.S
)
ROTATION = re.compile(
    r"\b([A-Za-z_$][\w$]*)\.push\s*\(\s*\1\.shift\s*\(\s*\)\s*\)", re.S
)
ROTATION_CALL = re.compile(
    r"\(\s*function\s*\([^)]*\)\s*\{.{0,2000}?\}\s*\(\s*([A-Za-z_$][\w$]*)\s*,"
    r"\s*(0x[0-9a-fA-F]+|\d+)\s*\)", re.S)
INDEX_CALL = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\(\s*(0x[0-9a-fA-F]+|\d+)\s*\)")
ANY_CALL = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\(\s*([^()]{0,40}?)\s*\)")


def _table(text):
    """The first top-level array of string literals, with its entries' offsets."""
    match = TABLE_DECL.search(text)
    if not match:
        return None
    body = match.group(2)
    base = match.start(2)
    literals, _code = _jsref.scan("[" + body + "]")
    entries = []
    for literal in literals:
        if literal["offset"] == 0:  # the bracket scan adds one character at the front
            continue
        entries.append({"source_index": len(entries),
                        "value": literal["value"],
                        "offset": base + literal["offset"] - 1})
    return {"name": match.group(1), "entries": entries, "offset": match.start()}


def _decoder(text, table_name):
    """The function that returns `table[index]`, and the shape it uses."""
    for match in re.finditer(r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*\{([^{}]{0,400})\}", text, re.S):
        body = match.group(3)
        if not re.search(r"\b%s\s*\[" % re.escape(table_name), body):
            continue
        param = (match.group(2).split(",")[0] or "").strip()
        if not param:
            continue
        return {"name": match.group(1), "parameter": param,
                "shape": "table[index]", "offset": match.start()}
    return None


def _rotation(text, table_name):
    """Whether the table is rotated at load time, and by how much the source says."""
    if not ROTATION.search(text):
        return {"detected": False, "applied": 0, "source": "none"}
    for match in ROTATION_CALL.finditer(text):
        if match.group(1) != table_name:
            continue
        return {"detected": True, "applied": None, "source": "argument",
                "argument": int(match.group(2), 0)}
    return {"detected": True, "applied": None, "source": "unknown"}


def analyse(text, rotation=None):
    table = _table(text)
    if table is None:
        return {"refusal": ("no_string_table",
                            "no top-level array of string literals was found; this is not a table-obfuscated "
                            "bundle, and reporting an empty table would read as one with no strings")}
    decoder = _decoder(text, table["name"])
    if decoder is None:
        return {"refusal": ("decoder_not_recovered",
                            "the table %r was found but no function returns %s[index], so the call sites cannot "
                            "be resolved; the table alone is not the strings the code uses"
                            % (table["name"], table["name"]))}
    seen = _rotation(text, table["name"])
    shift = rotation if rotation is not None else seen.get("argument")
    if seen["detected"] and shift is None:
        return {"refusal": ("rotation_undetermined",
                            "the table is rotated at load time by a count this tool cannot read from the source; "
                            "pass --rotation N. Reading it as 0 would return strings that are confidently wrong")}

    count = len(table["entries"])
    shift = int(shift or 0) % count if count else 0
    resolved = []
    for position in range(count):
        entry = table["entries"][(position + shift) % count]
        resolved.append({"index": position, "value": entry["value"],
                         "source_index": entry["source_index"],
                         "offset": entry["offset"],
                         "text": _jsref.printable(entry["value"])})

    _literals, code = _jsref.scan(text)
    functions = _jsref.functions(code)
    chains, enclosing = _jsref.reachability(code, functions)

    sites, unresolved = [], []
    for match in ANY_CALL.finditer(code):
        if match.group(1) != decoder["name"]:
            continue
        if match.start() <= decoder["offset"] + len("function "):
            # The declaration reads like a call to this pattern; it resolves nothing.
            continue
        argument = match.group(2).strip()
        if re.fullmatch(r"0x[0-9a-fA-F]+|\d+", argument):
            index = int(argument, 0)
            owner = enclosing(match.start())
            chain = chains.get(id(owner), []) if owner else ["<module>"]
            sites.append({"index": index, "argument": argument,
                          "evidence": _jsref.line_col(text, match.start()),
                          "function": owner["name"] if owner else None,
                          "reachable": bool(chain), "chain": chain})
        else:
            owner = enclosing(match.start())
            unresolved.append({"argument": argument[:60],
                               "evidence": _jsref.line_col(text, match.start()),
                               "function": owner["name"] if owner else None})

    reachable, unreachable, unreferenced, non_text = [], [], [], []
    for entry in resolved:
        uses = [site for site in sites if site["index"] == entry["index"]]
        row = dict(entry)
        row["uses"] = uses
        row["reachable"] = any(site["reachable"] for site in uses)
        if not row["text"]:
            non_text.append(row)
        elif not uses:
            unreferenced.append(row)
        elif row["reachable"]:
            reachable.append(row)
        else:
            unreachable.append(row)

    return {
        "table": {"name": table["name"], "length": count, "entries": resolved},
        "decoder": decoder,
        "rotation": {"detected": seen["detected"], "applied": shift,
                     "source": "argument" if rotation is not None else seen["source"]},
        "sites": sites,
        "unresolved_calls": unresolved,
        "endpoints": [{"value": row["value"], "index": row["index"],
                       "evidence": row["uses"][0]["evidence"], "chain": row["uses"][0]["chain"]}
                      for row in reachable if _endpoint_shaped(row["value"])],
        "reachable": [row for row in reachable],
        "unreachable": [row for row in unreachable],
        "unreferenced": [row for row in unreferenced],
        "non_text": [row for row in non_text],
        "counts": {
            "entries": count,
            "text": sum(1 for row in resolved if row["text"]),
            "non_text": len(non_text),
            "referenced": len(sites),
            "unresolved_calls": len(unresolved),
            "reachable": len(reachable),
            "unreachable": len(unreachable),
            "unreferenced": len(unreferenced),
        },
    }


def _endpoint_shaped(value):
    return bool(re.match(r"^(?:https?:)?//[A-Za-z0-9.-]+", value) or
                (value.startswith("/") and len(value) > 1 and " " not in value))


def _refuse(kind, detail):
    print(json.dumps({"tool": "string_table_decode", "status": "refused",
                      "refusal": {"class": kind, "detail": detail}}, indent=1))
    return 2


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bundle", required=True, help="local file holding the obfuscated bundle")
    parser.add_argument("--rotation", type=int, help="how many times the table is shifted at load time")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    path = args.bundle
    if re.match(r"^[a-z]+://", path, re.I):
        return _refuse("not_a_local_file", "%r is a remote target; this tool reads a file on disk" % path)
    if not os.path.exists(path) or os.path.isdir(path):
        return _refuse("not_a_local_file", "%r is not a file this tool can read" % path)
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return _refuse("too_large", "the file is larger than %d bytes" % MAX_BYTES)
        text = open(path, "r", encoding="utf-8", errors="replace").read(MAX_READ)
    except OSError as exc:
        return _refuse("unreadable", str(exc))

    report = analyse(text, args.rotation)
    if "refusal" in report:
        return _refuse(*report["refusal"])

    document = dict(report)
    document.update({"tool": "string_table_decode", "status": "completed", "bundle": path})
    document["unrecovered"] = (
        None if not report["unresolved_calls"] else
        ("%d call site(s) index the table with an expression rather than a constant; those entries are not "
         "resolved, so the reachable set is a floor" % len(report["unresolved_calls"])))

    if args.json:
        print(json.dumps(document, indent=1))
        return 0

    counts = document["counts"]
    print("table: %s (%d entries), decoder: %s, rotation: %d (%s)"
          % (document["table"]["name"], counts["entries"], document["decoder"]["name"],
             document["rotation"]["applied"], document["rotation"]["source"]))
    print("entries: text %d, non-text %d, referenced %d, unresolved calls %d"
          % (counts["text"], counts["non_text"], counts["referenced"], counts["unresolved_calls"]))
    print("reachable %d, unreachable %d, unreferenced %d"
          % (counts["reachable"], counts["unreachable"], counts["unreferenced"]))
    for row in document["endpoints"]:
        print("  [%d] %s  (%s)" % (row["index"], row["value"], " -> ".join(row["chain"])))
    if document["unrecovered"]:
        print("unrecovered: %s" % document["unrecovered"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
