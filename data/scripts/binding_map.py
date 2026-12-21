"""Recover the binding sites a compiled template reads, rather than the strings a bundle contains.

A field name appearing in a bundle is not evidence that anything displays it. What
a template reads from its model is a binding site, and in a compiled Angular bundle
that site is a `ctx.<path>` reference emitted by the template compiler next to the
instruction that consumes it. This module finds those references, records the code
location of each so a reader can check the site instead of trusting the tool, and
says plainly when a bundle contains dynamic access it cannot resolve - a minified
template that defeats static recovery is a normal outcome, and "not recovered" is
the honest answer rather than a shorter list that looks complete.
"""

from __future__ import annotations

import argparse
import json
import re
import sys

# The compiler emits the component instance as `ctx` in AOT output. A project that
# renames it can pass its own marker, and a bundle with no marker at all is reported
# as unrecovered rather than as a component that binds nothing.
DEFAULT_MARKERS = ("ctx",)
STRING_LITERAL = re.compile(r"""(['"])((?:\\.|(?!\1).)*)\1""", re.S)


def _line_col(text, offset):
    line = text.count("\n", 0, offset) + 1
    col = offset - (text.rfind("\n", 0, offset) + 1) + 1
    return {"line": line, "column": col, "offset": offset}


def _blank_code(text):
    """One pass that blanks comments and string literal contents, keeping every offset.

    A regex over a five-megabyte bundle takes minutes; a single scan takes seconds, and
    the offsets have to survive either way so a reported location can be checked.
    """
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            j = n if j < 0 else j
            for k in range(i, j):
                out[k] = " "
            i = j
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
        elif ch in "'\"":
            quote = ch
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == quote:
                    break
                j += 1
            for k in range(i + 1, min(j, n)):
                if out[k] != "\n":
                    out[k] = " "
            i = j + 1
        else:
            i += 1
    return "".join(out)


def _strip_comments(text):
    """A comment mentioning the marker is not a binding site."""
    return _blank_code(text)


def _strip_strings(text):
    return _blank_code(text)


def find_bindings(text, markers=DEFAULT_MARKERS, code=None):
    """Every `marker.path` read in code, with its location, plus the dynamic reads it could not resolve."""
    if code is None:
        code = _blank_code(text)
    bindings = {}
    for marker in markers:
        # The compiler emits the instance as ctx, and minified output often aliases it
        # (ctx_r0, ctx1). The alias still marks a template read; a bare name does not.
        # The path is walked by hand rather than by a nested-quantifier regex: on a
        # five-megabyte bundle that regex backtracks for minutes.
        for match in re.finditer(r"\b%s[A-Za-z0-9_$]*" % re.escape(marker), code):
            i = match.end()
            path = ""
            while i < len(code):
                if code[i] == ".":
                    j = i + 1
                    while j < len(code) and (code[j].isalnum() or code[j] in "_$"):
                        j += 1
                    if j == i + 1:
                        break
                    path += "." + code[i + 1:j]
                    i = j
                else:
                    break
            if path:
                bindings.setdefault(path.lstrip("."), []).append(_line_col(text, match.start()))
    dynamic = []
    for marker in markers:
        for match in re.finditer(r"\b%s[A-Za-z0-9_$]*\s*\[" % re.escape(marker), code):
            dynamic.append(_line_col(text, match.start()))
    return bindings, dynamic


def string_only(text, names, code=None):
    """Names that appear in the bundle only inside string literals: present, but read by nothing here."""
    if code is None:
        code = _blank_code(text)
    literals = [m.group(2) for m in STRING_LITERAL.finditer(text)]
    found = {}
    for name in names:
        in_code = re.search(r"\b%s\b" % re.escape(name), code) is not None
        in_literal = any(name in literal for literal in literals)
        if in_literal and not in_code:
            found[name] = "literal-only"
    return found


def analyse(text, markers=DEFAULT_MARKERS, names=()):
    code = _blank_code(text)
    bindings, dynamic = find_bindings(text, markers, code=code)
    result = {
        "bytes": len(text),
        "markers": list(markers),
        "bindings": {path: locs[0] for path, locs in sorted(bindings.items())},
        "binding_count": sum(len(locs) for locs in bindings.values()),
        "dynamic_reads": dynamic,
        "unrecovered": None,
        "literal_only": string_only(text, names, code=code) if names else {},
    }
    if not bindings and not dynamic:
        result["unrecovered"] = ("no binding marker was found in this bundle, so nothing is claimed about what it "
                                 "reads; a template compiled without the marker, or a bundle that is not a "
                                 "template, both look like this")
    elif dynamic:
        result["unrecovered"] = ("the bundle reads its model through computed keys at the locations listed in "
                                 "dynamic_reads; those reads cannot be resolved statically, so the binding set "
                                 "below is a floor and not a complete list")
    return result


def reads(result, path):
    """Whether a binding site exists for a path or for anything beneath it."""
    return sorted(p for p in result["bindings"] if p == path or p.startswith(path + "."))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bundle", required=True, help="file holding the compiled bundle")
    parser.add_argument("--marker", action="append", help="model marker in the compiled output; default ctx")
    parser.add_argument("--name", action="append", default=[], help="field name to test for being a dead string")
    parser.add_argument("--query", action="append", default=[], help="path prefix to report on")
    parser.add_argument("--out")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args(argv)
    text = open(args.bundle, encoding="utf-8", errors="replace").read()
    result = analyse(text, tuple(args.marker or DEFAULT_MARKERS), args.name)
    result["bundle"] = args.bundle
    result["generator"] = "scripts/binding_map.py"
    print("bytes: %d, binding sites: %d, distinct paths: %d"
          % (result["bytes"], result["binding_count"], len(result["bindings"])))
    if result["unrecovered"]:
        print("unrecovered: %s" % result["unrecovered"])
    for path in args.query:
        hits = reads(result, path)
        print("  %-24s %s" % (path, ", ".join(hits[:6]) if hits else "no binding site"))
    for name, verdict in result["literal_only"].items():
        print("  %-24s %s" % (name, verdict))
    if args.write:
        out = args.out or "cases/binding-map.json"
        json.dump(result, open(out, "w"), indent=1)
        open(out, "a").write("\n")
        print("wrote %s" % out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
