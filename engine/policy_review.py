"""Source review, second pattern: a policy rule that enables a permission on a
subject property alone.

The shape: in a policy file, `rule { ... }.enable :read_something` where the rule body
never references a parent ability (`can?(:read_project)`), a membership condition
(`developer_access`, `reporter_access`, `owner`, `admin`), or `Ability.allowed?`. The
dangerous line is the `enable`; the reachability argument is that some controller asks
for that ability; what the attacker gets is a read of an object the parent gate was
supposed to protect.

Why this shape: controllers are where this codebase keeps the *call*, policies are
where it keeps the *decision*. A pattern that only reads controllers checks the place
where the checks are not. The safe idioms are visible and specific, so the check has
real controls: `rule { can?(:read_project) }.enable :read_issue` and
`rule { developer_access & subject.visible? }.enable :read_issue` must both stay
silent, or the marker is worthless.

REQUEST CONTRACT: zero network requests. Reads `.rb` files from a directory given to
it. `REQUESTS = 0` is asserted by a test.

RECORDED DOUBT, load-bearing: a rule with no membership reference can be perfectly
correct - the ability may be enabled for everyone by design (`read_public_project`),
or the gate may live in the subject's own `policy` on the parent object. So every
record is a **lead by construction**, exactly as with the first pattern, and a count of
hits is not a result. A hit is only interesting when a controller asks for that ability
on a subject whose parent was authorized separately.
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, Iterator, List, Optional, Tuple

REQUESTS = 0

# `rule { body }.enable :ability` on one line, or the two-line form.
RULE_ENABLE = re.compile(
    r"rule\s*\{(?P<body>[^}]*)\}\s*\.?\s*enable\s*:?(?P<ability>[a-z_][a-z0-9_!?]*)",
    re.MULTILINE,
)
# The parent gate, in any of the forms this codebase writes it.
# The parent gate, in every form this codebase writes it. `can_<something>` predicates
# and `*_allowed` are gates too, and the first version of this pattern missed them:
# it reported 47 leads, and the first ten were things like `can_read_awardable` and
# `own_todo & can_read_target`, which are gates written as method names. A marker that
# does not know how a codebase spells its checks reports its own ignorance as findings.
PARENT_GATE = re.compile(
    r"\bcan\?\(|\bAbility\.allowed\?|\bcan_[a-z0-9_]+\b|_allowed\b|_access\b|"
    r"\bowner\b|\badmin\b|\bmember\b|\breporter\b|\bdeveloper\b|"
    r"\bmaintainer\b|\bguest\b|\bhas_access\b"
)
READ_ABILITY = re.compile(r"^(read|view|download|access)_")


def rules(source: str) -> Iterator[Tuple[str, int, str, str]]:
    """Yield (ability, line number, rule body, whole match) for each rule/enable pair."""
    for m in RULE_ENABLE.finditer(source):
        line = source.count("\n", 0, m.start()) + 1
        yield m.group("ability"), line, m.group("body"), m.group(0)


def classify(ability: str, body: str) -> Optional[Dict[str, Any]]:
    if not READ_ABILITY.match(ability):
        return None
    if PARENT_GATE.search(body):
        return None
    return {
        "ability": ability,
        "rule_body": " ".join(body.split())[:160],
        "state": "lead",
        "reachable": None,
        "why": "a read ability enabled on a subject property with no parent ability, no membership condition and no Ability.allowed? in the rule",
    }


def scan_file(path: str) -> List[Dict[str, Any]]:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        source = fh.read()
    out: List[Dict[str, Any]] = []
    for ability, line, body, whole in rules(source):
        lead = classify(ability, body)
        if lead:
            lead.update({"file": path, "line": line, "source_line": " ".join(whole.split())[:200]})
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
        "note": "every lead is a lead by construction: whether a controller asks for the ability, and whether the parent gate exists elsewhere, is unknown until checked",
    }
