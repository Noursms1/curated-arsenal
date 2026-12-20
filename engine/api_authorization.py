"""Third pattern: an API resolver that loads an object by global id and never checks it.

The shape: inside a GraphQL resolver or field method, an object is located by its global
id - `GlobalID::Locator.locate(id)` or `GitlabSchema.object_from_id(id, context)` - and
the same method contains no authorization call (`authorize!`, `Ability.allowed?`,
`.visible_to`, `authorized_find!`, `find_object`). The dangerous line is the locate; the
reachability argument is the field that resolves to it; what the attacker gets is another
user's object by id.

Why this shape and not the web UI: the web controllers are where this codebase keeps its
calls, and the 30 policy leads from the second pattern were public-by-design reads. The
API surface is where an authorization gap is both real and testable with two accounts.

REQUEST CONTRACT: zero network requests. `REQUESTS = 0`, asserted by a test.

RECORDED DOUBT, load-bearing: locating by global id is the *normal* way a GraphQL
resolver works, and authorization for it is frequently applied one layer up - in the
field's `authorized?` method, in a parent object's policy, or in the type's own
visibility scope. So a locate with no check in the same method is a **lead by
construction**, exactly like the first two patterns, and most of them will close on
inspection of the surrounding type.
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, Iterator, List, Optional, Tuple

REQUESTS = 0

LOCATE = re.compile(r"(GlobalID::Locator\.locate|object_from_id)\s*\(")
AUTHORIZATION = re.compile(
    r"\bauthorize!|\bAbility\.allowed\?|\bvisible_to\b|\bauthorized_find!|\bfind_object\b|"
    r"\bunauthorized!|\bcan\?\(|\bpolicy\b|\bauthorized\?"
)
DEF_LINE = re.compile(r"^(\s*)def\s+([A-Za-z_]\w*[?!]?)")


def methods(source: str) -> Iterator[Tuple[str, int, List[str]]]:
    lines = source.splitlines()
    i = 0
    while i < len(lines):
        m = DEF_LINE.match(lines[i])
        if not m:
            i += 1
            continue
        indent, name = m.group(1), m.group(2)
        body = [lines[i]]
        start = i + 1
        i += 1
        while i < len(lines):
            body.append(lines[i])
            if re.match(r"^" + re.escape(indent) + r"end\s*$", lines[i]):
                break
            i += 1
        yield name, start, body
        i += 1


def classify(name: str, body: List[str]) -> List[Dict[str, Any]]:
    leads: List[Dict[str, Any]] = []
    for offset, line in enumerate(body):
        if line.lstrip().startswith("#"):
            continue
        if not LOCATE.search(line):
            continue
        if any(AUTHORIZATION.search(l) and not l.lstrip().startswith("#") for l in body):
            continue
        leads.append({
            "method": name,
            "line_in_method": offset + 1,
            "line": line.strip()[:160],
            "state": "lead",
            "reachable": None,
            "why": "object located by global id with no authorization call anywhere in the same method",
        })
    return leads


def scan_file(path: str) -> List[Dict[str, Any]]:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        source = fh.read()
    out: List[Dict[str, Any]] = []
    for name, start, body in methods(source):
        for lead in classify(name, body):
            lead["file"] = path
            lead["file_line"] = start + lead["line_in_method"] - 1
            out.append(lead)
    return out


def scan(root: str) -> Dict[str, Any]:
    files = 0
    leads: List[Dict[str, Any]] = []
    for dirpath, _d, filenames in os.walk(root):
        for fn in sorted(filenames):
            if not fn.endswith(".rb"):
                continue
            files += 1
            leads.extend(scan_file(os.path.join(dirpath, fn)))
    return {
        "root": root,
        "files_scanned": files,
        "requests": REQUESTS,
        "leads": leads,
        "lead_count": len(leads),
        "reachable_count": sum(1 for l in leads if l["reachable"] is True),
        "note": "every lead is a lead by construction: authorization is often applied one layer up, in the field's authorized? or the parent object's policy",
    }
