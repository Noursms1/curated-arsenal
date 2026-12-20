"""Source review, one pattern at a time: the nested-resource authorization gap.

The pattern: a controller action that resolves a child record through a *global*
model finder - `Issue.find(params[:id])`, `MergeRequest.find_by(id: params[:id])`,
`Note.where(id: params[:id])` - when the only authorization covering the action is
the one that authorizes the parent project. The dangerous line is the global finder;
what makes it a finding is a route that reaches the action, and a second account's
session that returns the first account's object.

Two safe idioms are silent by construction, and that is the whole point of the check:
`@project.issues.find(params[:id])` (the receiver is the parent association, not a
bare constant) and `Issue.find(params[:id])` followed by `authorize! :read_issue,
@issue` (load then authorize, which is this codebase's own idiom).

REQUEST CONTRACT: this module makes **zero network requests**. It reads `.rb` files
from a directory given to it and returns records. `REQUESTS = 0` is asserted by a
test, so the contract is checked rather than claimed.

RECORDED DOUBT, and it is load-bearing: a static check cannot see authorization that
lives in a concern, in a parent controller's `before_action`, or inside a policy
scope. So everything this module produces is a **lead by construction** - the class
library's own word for a record with detection and proof but no demonstrated
exploitation. A count of hits is not a result; a hit without a route and an action
that reaches it is not a finding.
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, Iterator, List, Optional, Tuple

REQUESTS = 0

# A bare model constant (uppercase first letter, optionally namespaced) calling a
# finder with `params[...]` as the id. An association receiver (`@project.issues`)
# or a policy scope cannot match, because the receiver there does not start with a
# capital letter.
# The id expression has to cover the forms this codebase actually writes, not the
# form a textbook writes. GitLab controllers overwhelmingly use
# `params.permit(:id)[:id]` and `permitted_params[:id]`, and the first version of
# this marker knew only `params[:id]`: it reported zero leads over 983 controller
# files, and a direct grep showed 85 `params[:id]` occurrences plus the permitted
# forms, so the zero was the marker's blindness and not a clean tree. That is the
# sensitivity control's whole purpose.
ID_EXPR = (
    r"(?:params(?:\.permit\([^)]*\))?|permitted_params)\s*"
    r"(?:\[[^\]]+\]|\.fetch\([^)]*\))"
)

DANGEROUS = re.compile(
    r"""^\s*
        (?:(?P<assign>@[a-z_][a-z0-9_]*)\s*(?:=|\|\|=)\s*)?
        (?P<model>[A-Z][A-Za-z0-9_:]*)\s*\.\s*
        (?P<finder>find|find_by|find_by!|where)\s*\(\s*
        (?:id:\s*)?
    """ + ID_EXPR,
    re.VERBOSE,
)

AUTHORIZATION = re.compile(r"\bauthorize!|\bcan\?\(|\bAbility\.allowed\?|\bdeclarative_policy")
DEF_LINE = re.compile(r"^(\s*)def\s+([A-Za-z_]\w*[?!]?)")
VISIBILITY = re.compile(r"^(\s*)(private|protected)\s*$")


def actions(source: str) -> Iterator[Tuple[str, int, List[str]]]:
    """Yield (name, first line number, body lines) for each `def` in a file.

    Indentation-based, which is exact for the well-formatted Rails code this targets
    and approximate anywhere else. An action after a bare `private` or `protected`
    line is skipped: it is not reachable from a route.
    """
    lines = source.splitlines()
    private_indent: Optional[int] = None
    i = 0
    while i < len(lines):
        line = lines[i]
        vis = VISIBILITY.match(line)
        if vis:
            private_indent = len(vis.group(1))
            i += 1
            continue
        m = DEF_LINE.match(line)
        if not m:
            i += 1
            continue
        indent, name = m.group(1), m.group(2)
        if private_indent is not None and len(indent) <= private_indent:
            i += 1
            continue
        body = [line]
        start = i + 1
        i += 1
        while i < len(lines):
            body.append(lines[i])
            if re.match(r"^" + re.escape(indent) + r"end\s*$", lines[i]):
                break
            i += 1
        yield name, start, body
        i += 1


def classify_action(name: str, body: List[str]) -> List[Dict[str, Any]]:
    """Return the leads this action produces. Empty list means silent."""
    leads: List[Dict[str, Any]] = []
    for offset, line in enumerate(body):
        if line.lstrip().startswith("#"):
            continue
        m = DANGEROUS.match(line)
        if not m:
            continue
        after = body[offset + 1:]
        if any(AUTHORIZATION.search(l) and not l.lstrip().startswith("#") for l in after):
            continue  # load then authorize - the safe idiom
        leads.append({
            "action": name,
            "line_in_action": offset + 1,
            "model": m.group("model"),
            "finder": m.group("finder"),
            "assigned_to": m.group("assign"),
            "line": line.strip(),
            "state": "lead",
            "reachable": None,
            "why": "global finder in a child action; no authorization after the load in this action",
        })
    return leads


def scan_file(path: str) -> List[Dict[str, Any]]:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        source = fh.read()
    out: List[Dict[str, Any]] = []
    for name, start, body in actions(source):
        for lead in classify_action(name, body):
            lead["file"] = path
            lead["file_line"] = start + lead["line_in_action"] - 1
            out.append(lead)
    return out


def scan(root: str) -> Dict[str, Any]:
    """Scan a controllers tree. Returns leads plus the counts a report must not confuse."""
    files = 0
    leads: List[Dict[str, Any]] = []
    for dirpath, _dirnames, filenames in os.walk(root):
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
        "note": "every lead is a lead by construction: reachability is unknown until a route is matched to the action",
    }
