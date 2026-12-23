#!/usr/bin/env python3
"""The interface-claims register: every number the tool pages show, and what is behind it.

Problem: the tool pages draw an Accuracy / Coverage / Ease of Use / Speed / Stealth
radar and order the listing by a confidence score, and neither number is measured.
143 of the 175 records carry the same vector, and the score is the review file's
existence (90 if there is one, 50 if not) - so the page states a judgement nobody
made and nothing computes. A gate that scanned the templates for digits would flag a
version and a date too and be ignored; the register names the numbers that are
claims, and the inventory records what is behind each one today.

Input: data/tools.json, data/reviews/ (what the repository's own confidence formula
reads), data/interface_claims.json (the register and the inventory), and the header
of every script in this directory.

Output: exit 1 and one line per violation on stderr when a number has no provenance
or a record carries one the register does not cover; exit 0 with the counts when the
register holds. `--doc` rewrites docs/INTERFACE-CLAIMS.md from the register, and
`--write` regenerates the inventory's groups from the registry. Exit 2 means an
input could not be read, which is not a pass.

Date: 2026-12-23

Evidence: data/interface_claims.json and the document it generates,
docs/INTERFACE-CLAIMS.md - 175 records, 170 carrying a metrics vector in 20 distinct
values, 143 of them identical, and 175 confidence scores of which 69 are the
review-file formula and 106 state a value it does not produce - with
tests/test_interface_claims.py firing on an unregistered number, a provenance that
names nothing in the tree, and a record that gains a number the register does not
cover.

The three provenances, and what the check demands of each: `computed` names the
computation and the check resolves it in the tree; `decision` names where it was
decided, who, and when; `quote` names its source and the date it was read. A group
whose state is `none` is the honest answer for a number that falls in none of the
three, and it is allowed only in the inventory, where it carries the date it was
frozen. Nothing is labelled to make a build go green: a hand-set number cannot be
labelled `computed`, and a new number cannot arrive as `none`.
"""
from __future__ import annotations

import argparse
import ast
import glob
import json
import os
import re
import sys
from typing import Any, Dict, List, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS_JSON = os.path.join(ROOT, "data", "tools.json")
REVIEWS_DIR = os.path.join(ROOT, "data", "reviews")
REGISTER = os.path.join(ROOT, "data", "interface_claims.json")
DOC = os.path.join(ROOT, "docs", "INTERFACE-CLAIMS.md")
MANIFEST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "manifest.json")

OK = "ok"
REFUSED = "refused"
UNKNOWN = "unknown"

PROVENANCES = ("computed", "decision", "quote")
STATES = PROVENANCES + ("none",)
HEADER_FIELDS = ("Problem", "Input", "Output", "Date", "Evidence")
LABEL = re.compile(r"^(%s):\s*(.*)$" % "|".join(HEADER_FIELDS))

WOULD_NEED_METRICS = (
    "a measurement - a control per tool family, recall and precision on a fixture, "
    "mapped to these five axes - or a recorded decision naming who set it and when, "
    "or a quote with its source and the date it was read, or removal from the page"
)
WOULD_NEED_SCORE = (
    "a measurement of confidence, or a recorded decision naming who set it and when, "
    "or a quote with its source and the date it was read, or removal from the page. "
    "The review file's existence is not a measurement of it"
)


class Unreadable(Exception):
    """An input the check could not read. Not a pass: exit 2 says so."""


def load_json(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError) as exc:
        raise Unreadable("could not read %s: %s" % (path, exc))


def computed_confidence(tool, reviews_dir=REVIEWS_DIR):
    """The repository's own formula, copied from scripts/apply_registry.py.

    It reads the review file's presence by tool id, which is what the generator
    does. A record whose score equals this is the default, not a claim.
    """
    return 90 if os.path.isfile(os.path.join(reviews_dir, str(tool.get("id")) + ".md")) else 50


# --------------------------------------------------------------------------
# Does a named source exist in this tree?
# --------------------------------------------------------------------------
def _names_in(path: str) -> Tuple[bool, set]:
    if not os.path.isfile(path):
        return False, set()
    with open(path, "r", encoding="utf-8") as handle:
        try:
            tree = ast.parse(handle.read())
        except SyntaxError:
            return False, set()
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    names.add(target.id)
    return True, names


def resolve_computation(name: str, root: str = ROOT) -> Tuple[bool, str]:
    """A computation is a file plus a symbol, or a dotted module plus a name.

    Resolving it is not running it: this says the thing the register points at is in
    the tree, and the declared limit is that the number is not recomputed here. The
    register names the computation so a reader can run it.
    """
    if not name:
        return False, "names no computation"
    if ":" in name:
        path, symbol = name.split(":", 1)
        # `engine/tally.py:value` and `engine.tally:value` name the same file.
        if not path.endswith(".py") and "/" not in path:
            path = path.replace(".", "/") + ".py"
        exists, names = _names_in(os.path.join(root, path))
        if not exists:
            return False, "%s is not a file in this tree" % path
        return (True, "") if symbol in names else (False, "%s has no %s" % (path, symbol))
    if "." in name:
        parts = name.split(".")
        path = os.path.join(root, *parts) + ".py"
        if not os.path.isfile(path):
            path = os.path.join(root, *parts[:-1], "__init__.py")
        exists, names = _names_in(path)
        if not exists:
            return False, "%s is not a module in this tree" % ".".join(parts[:-1])
        return (True, "") if parts[-1] in names else (False, "%s has no %s" % (path, parts[-1]))
    return False, "%r is neither a dotted name nor a file:symbol" % name


def check_state(entry: Dict[str, Any], root: str = ROOT) -> List[str]:
    """What each state has to carry, checked against the tree."""
    problems: List[str] = []
    state = entry.get("state")
    source = entry.get("source") or {}
    if state not in STATES:
        return ["state %r is not one of %s" % (state, ", ".join(STATES))]
    if state == "computed":
        ok, why = resolve_computation(str(source.get("computation") or ""), root)
        if not ok:
            problems.append("computed: %s" % why)
    elif state == "decision":
        path = str(source.get("path") or "")
        if not path or not os.path.isfile(os.path.join(root, path)):
            problems.append("decision: source.path %r is not a file in this tree" % path)
        if not str(source.get("date") or "").strip():
            problems.append("decision: no date for when it was decided")
        if not str(source.get("decided_by") or "").strip():
            problems.append("decision: no record of who decided")
    elif state == "quote":
        if not str(source.get("ref") or "").strip():
            problems.append("quote: no source reference")
        if not str(source.get("read_at") or "").strip():
            problems.append("quote: no date the source was read")
    elif state == "none":
        if not str(entry.get("frozen_at") or "").strip():
            problems.append("none: no date saying when this debt was frozen")
        if not str(entry.get("would_need") or "").strip():
            problems.append("none: no sentence saying what would make it legitimate")
    return problems


# --------------------------------------------------------------------------
# The register against the records
# --------------------------------------------------------------------------
def _vector_key(metrics) -> Tuple[Tuple[str, Any], ...]:
    return tuple(sorted((str(k), v) for k, v in (metrics or {}).items()))


def check_register(register, tools, root=ROOT, reviews_dir=REVIEWS_DIR):
    """Every number on a record has a provenance, and every group states the truth.

    The two ways a number reaches the interface are the radar vector and the
    confidence score. Each record's values must match a group in the inventory; each
    group's state must be one of the four and must carry what that state requires;
    and a hand-set score can never sit in a group that says it is computed.
    """
    violations: List[Dict[str, Any]] = []
    inventory = register.get("inventory") or {}
    claims = register.get("claims") or []

    if not claims and not inventory:
        violations.append({"kind": "empty_register",
                           "detail": "the register states no claims and no inventory"})

    for claim in claims:
        if claim.get("state") == "none":
            violations.append({
                "kind": "new_number_without_provenance",
                "id": claim.get("id"),
                "detail": "%s arrives as none. `none` is where the debt already here is "
                          "recorded, not a way in: a number the interface shows comes with "
                          "a computation, a decision or a quote." % claim.get("id"),
            })
        for problem in check_state(claim, root):
            violations.append({"kind": "claim_without_provenance", "id": claim.get("id"),
                               "detail": "%s: %s" % (claim.get("id"), problem)})
        if not str(claim.get("where") or "").strip():
            violations.append({"kind": "claim_without_place", "id": claim.get("id"),
                               "detail": "%s does not say where on the interface it appears"
                                         % claim.get("id")})

    vectors = {}
    for group in (inventory.get("tool_metrics") or {}).get("groups") or []:
        vectors[_vector_key(group.get("vector"))] = group
    scores = {}
    for group in (inventory.get("tool_confidence_score") or {}).get("groups") or []:
        scores[group.get("value")] = group

    for surface, groups in (("tool_metrics", vectors), ("tool_confidence_score", scores)):
        for group in groups.values():
            for problem in check_state(group, root):
                violations.append({"kind": "group_without_provenance", "surface": surface,
                                   "detail": "%s group %s: %s"
                                             % (surface,
                                                group.get("value") or dict(_vector_key(group.get("vector") or {})),
                                                problem)})

    seen_vectors: Dict[Tuple, int] = {}
    seen_scores: Dict[Any, int] = {}
    defaults = 0
    for tool in tools:
        metrics = tool.get("metrics") or {}
        if metrics:
            key = _vector_key(metrics)
            seen_vectors[key] = seen_vectors.get(key, 0) + 1
            if key not in vectors:
                violations.append({
                    "kind": "unregistered_number",
                    "id": tool.get("id"),
                    "field": "metrics",
                    "detail": "%s carries the metrics vector %s, which the register does "
                              "not cover. A number on the interface needs a provenance "
                              "before it is shown." % (tool.get("id"), dict(key)),
                })
        score = tool.get("confidence_score")
        if score is None:
            continue
        formula = computed_confidence(tool, reviews_dir)
        if score == formula:
            # The review-file formula is the provenance: it is named in the register
            # and resolved there, so a value it produces needs no group of its own.
            defaults += 1
            continue
        seen_scores[score] = seen_scores.get(score, 0) + 1
        group = scores.get(score)
        if group is None:
            violations.append({
                "kind": "unregistered_number",
                "id": tool.get("id"),
                "field": "confidence_score",
                "detail": "%s states a confidence of %s, which the review-file formula "
                          "does not produce and no group in the register covers"
                          % (tool.get("id"), score),
            })
            continue
        if group.get("state") == "computed":
            violations.append({
                "kind": "label_disagrees_with_the_fact",
                "id": tool.get("id"),
                "detail": "%s states %s, which the review-file formula does not produce, "
                          "and the group it is in says computed. A hand-set number cannot "
                          "be labelled computed to make the build green."
                          % (tool.get("id"), score),
            })

    for key, group in vectors.items():
        recorded = group.get("count")
        if recorded is not None and recorded != seen_vectors.get(key, 0):
            violations.append({
                "kind": "group_count_disagrees",
                "surface": "tool_metrics",
                "detail": "the register says %s records carry %s and the registry has %d"
                          % (recorded, dict(key), seen_vectors.get(key, 0)),
            })
    for value, group in scores.items():
        recorded = group.get("count")
        if recorded is not None and recorded != seen_scores.get(value, 0):
            violations.append({
                "kind": "group_count_disagrees",
                "surface": "tool_confidence_score",
                "detail": "the register says %s records state %s and the registry has %d"
                          % (recorded, value, seen_scores.get(value, 0)),
            })

    by_state: Dict[str, int] = {state: 0 for state in STATES}
    for group in vectors.values():
        by_state[group.get("state")] = by_state.get(group.get("state"), 0) + (group.get("count") or 0)
    for value, group in scores.items():
        by_state[group.get("state")] = by_state.get(group.get("state"), 0) + (group.get("count") or 0)
    by_state["computed"] = by_state.get("computed", 0) + defaults

    totals = {
        "records": len(tools),
        "with_metrics": sum(1 for tool in tools if tool.get("metrics")),
        "vectors": len(seen_vectors),
        "largest_vector": max(seen_vectors.values()) if seen_vectors else 0,
        "declared_scores": len(seen_scores),
        "default_scores": defaults,
        "by_state": by_state,
    }
    return violations, totals


# --------------------------------------------------------------------------
# The record rule: a script is recorded, in its own header and in the manifest
# --------------------------------------------------------------------------
def parse_header(path):
    """The five fields the record rule asks for, read from a script's docstring."""
    with open(path, "r", encoding="utf-8") as handle:
        source = handle.read()
    try:
        docstring = ast.get_docstring(ast.parse(source)) or ""
    except SyntaxError:
        return {}
    fields = {}
    key = None
    for line in docstring.splitlines():
        stripped = line.strip()
        match = LABEL.match(stripped)
        if match:
            key = match.group(1)
            fields[key] = match.group(2).strip()
            continue
        if not stripped:
            # A blank line ends a field: `ast.get_docstring` dedents the text, so
            # indentation cannot tell a continuation from a new paragraph.
            key = None
            continue
        if key:
            fields[key] = (fields[key] + " " + stripped).strip()
    return {name: " ".join(value.split()) for name, value in fields.items() if value}


def check_records(directory, manifest):
    """Every script in the directory is recorded, and the record is in the script."""
    violations = []
    entries = {entry.get("file"): entry for entry in (manifest.get("scripts") or [])}
    scripts = sorted(os.path.basename(path) for path in glob.glob(os.path.join(directory, "*.py")))

    for name in scripts:
        path = os.path.join(directory, name)
        header = parse_header(path)
        missing = [field for field in HEADER_FIELDS if field not in header]
        if missing:
            violations.append({
                "kind": "header_missing",
                "file": name,
                "detail": "%s does not carry %s. A script written to solve a problem is "
                          "recorded with the problem it solved, the input, the output, the "
                          "date and the evidence it produced." % (name, ", ".join(missing)),
            })
        entry = entries.get(name)
        if entry is None:
            violations.append({
                "kind": "unrecorded_script",
                "file": name,
                "detail": "%s is in hunt-scripts/ but not in manifest.json" % name,
            })
            continue
        for field in HEADER_FIELDS:
            if field in header and entry.get(field.lower()) != header[field]:
                violations.append({
                    "kind": "record_disagrees",
                    "file": name,
                    "field": field,
                    "detail": "%s: the manifest says %s = %r and the script says %r"
                              % (name, field.lower(), entry.get(field.lower()), header[field]),
                })

    for name in sorted(entries):
        if name not in scripts:
            violations.append({
                "kind": "record_without_script",
                "file": name,
                "detail": "manifest.json records %s, which is not in hunt-scripts/. A "
                          "recorded script is not deleted after it works." % name,
            })
    return violations


# --------------------------------------------------------------------------
# Writing the inventory, and the document the owner decides from
# --------------------------------------------------------------------------
def build_inventory(tools, reviews_dir=REVIEWS_DIR, frozen_at="2026-12-23"):
    """The groups the register holds, counted from the registry as it stands.

    Every group is written with the state it actually has: `none` for a number that
    falls in none of the three provenances, and `computed` only where the repository
    really computes it. Nothing here is labelled to make a build pass - the check
    refuses a `computed` label the tree does not back.
    """
    vectors: Dict[Tuple, Dict[str, Any]] = {}
    scores: Dict[Any, Dict[str, Any]] = {}
    for tool in tools:
        metrics = tool.get("metrics") or {}
        if metrics:
            key = _vector_key(metrics)
            group = vectors.setdefault(key, {"vector": dict(key), "count": 0, "ids": []})
            group["count"] += 1
            group["ids"].append(tool.get("id"))
        score = tool.get("confidence_score")
        if score is not None and score != computed_confidence(tool, reviews_dir):
            group = scores.setdefault(score, {"value": score, "count": 0, "ids": []})
            group["count"] += 1
            group["ids"].append(tool.get("id"))

    vector_groups = []
    for key, group in sorted(vectors.items(), key=lambda item: (-item[1]["count"], item[0])):
        vector_groups.append({
            "vector": group["vector"],
            "count": group["count"],
            "state": "none",
            "frozen_at": frozen_at,
            "would_need": WOULD_NEED_METRICS,
            "records": sorted(group["ids"]),
        })

    score_groups = []
    for value, group in sorted(scores.items(), key=lambda item: (-item[1]["count"], item[0])):
        score_groups.append({
            "value": value,
            "count": group["count"],
            "state": "none",
            "frozen_at": frozen_at,
            "would_need": WOULD_NEED_SCORE,
            "records": sorted(group["ids"]),
        })
    return {
        "tool_metrics": {
            "where": "the radar chart on every tool page (templates/tool_detail.html)",
            "groups": vector_groups,
        },
        "tool_confidence_score": {
            "where": "the order of the tool listing (app.py sorts by it)",
            "groups": score_groups,
        },
    }


def write_register(path, tools, existing=None, reviews_dir=REVIEWS_DIR):
    payload = existing or {}
    payload["version"] = 1
    payload["what_this_is"] = (
        "Every number the tool pages show, with the state it is actually in. A number "
        "reaches the interface with a provenance - computed from rows, a recorded "
        "decision, or a quote with its source and the date it was read - and a number "
        "that has none of the three says so, in the inventory, with the date the debt "
        "was frozen. The inventory is what the owner decides on; it is not a label that "
        "lets a build pass."
    )
    payload["states"] = {
        "computed": "produced from rows in this repository, with the computation named "
                    "and resolvable in the tree",
        "decision": "chosen by a person, with where it was decided, who, and when",
        "quote": "taken from outside, with its source and the date it was read",
        "none": "falls in none of the three today. Allowed only in the inventory, with "
                "the date it was frozen and a sentence saying what would make it "
                "legitimate; a new number cannot arrive this way",
    }
    payload["claims"] = []
    payload["inventory"] = build_inventory(tools, reviews_dir)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=False, ensure_ascii=False)
        handle.write("\n")
    return payload


def _vector_text(vector) -> str:
    return " / ".join("%s %s" % (name, value) for name, value in sorted(vector.items()))


def _would_need_note(groups) -> List[str]:
    """What would make these numbers legitimate, stated once when it is the same.

    The question is per number, and the answer is per surface: every value here falls
    in the same state, so the sentence belongs above the table rather than repeated in
    every row. A group whose state is not `none` carries its own note below it.
    """
    lines: List[str] = []
    none_groups = [group for group in groups if group.get("state") == "none"]
    if none_groups:
        lines.append("")
        lines.append("What would make any of these legitimate: %s."
                     % (none_groups[0].get("would_need") or ""))
        lines.append("")
    for group in groups:
        if group.get("state") == "none":
            continue
        source = group.get("source") or {}
        detail = (source.get("computation") or source.get("path") or source.get("ref")
                  or group.get("would_need") or "")
        lines.append("")
        lines.append("- **%s** is `%s` - %s"
                     % (group.get("value") or _vector_text(group.get("vector") or {}),
                        group.get("state"), detail))
        lines.append("")
    return lines


def render_doc(register, totals) -> str:
    """The document the owner reads: which records carry which number, and what is behind it."""
    inventory = register.get("inventory") or {}
    metrics = inventory.get("tool_metrics") or {}
    scores = inventory.get("tool_confidence_score") or {}
    by_state = totals["by_state"]

    lines = [
        "# Interface claims: every number the tool pages show, and what is behind it",
        "",
        "<!-- generated from data/interface_claims.json by "
        "hunt-scripts/interface_claims_register.py --doc; do not edit by hand -->",
        "",
        "The tool pages draw an Accuracy / Coverage / Ease of Use / Speed / Stealth radar",
        "and order the listing by a confidence score. Neither number was measured. This",
        "page is the inventory of them: which records carry which number, what that number",
        "would need to be legitimate, and which of the four states it is in today.",
        "",
        "## The four states",
        "",
    ]
    for name, meaning in (register.get("states") or {}).items():
        lines.append("- **%s** - %s" % (name, meaning))
    lines += [
        "",
        "**`none` is an answer, not a label.** It says the number falls in none of the",
        "three provenances today, and it is where most of this inventory sits. Nothing",
        "here is labelled to make a build go green: the check refuses a `computed` state",
        "the tree does not back, and a number that arrives tomorrow cannot come in as",
        "`none` at all.",
        "",
        "## Today, counted",
        "",
        "| state | numbers |",
        "| --- | --- |",
    ]
    for state in STATES:
        lines.append("| %s | %d |" % (state, by_state.get(state, 0)))
    lines += [
        "",
        "A record can carry two numbers - a vector and a score - so this column counts",
        "numbers, not records.",
    ]
    lines += [
        "",
        "## The inventory: the metrics vector",
        "",
        "Where it shows: %s." % (metrics.get("where") or ""),
        "",
        "%d records carry a vector, in %d distinct values; the largest single value covers"
        % (totals["with_metrics"], totals["vectors"]),
        "%d of them." % totals["largest_vector"],
    ]
    lines += _would_need_note(metrics.get("groups") or [])
    lines += [
        "| vector | records | state |",
        "| --- | --- | --- |",
    ]
    for group in metrics.get("groups") or []:
        lines.append("| %s | %d | %s |"
                     % (_vector_text(group.get("vector") or {}), group.get("count") or 0,
                        group.get("state")))

    lines += [
        "",
        "## The inventory: the confidence score",
        "",
        "Where it shows: %s." % (scores.get("where") or ""),
        "",
        "%d records carry a score. %d of them sit at the review-file default, which is"
        % (totals["records"], totals["default_scores"]),
        "`computed` from a fact in the tree (90 when `data/reviews/<id>.md` exists, 50 when",
        "it does not) and is not a measurement of the tool. The other %d state a value that"
        % (totals["records"] - totals["default_scores"]),
        "formula does not produce, in %d distinct values:" % totals["declared_scores"],
    ]
    lines += _would_need_note(scores.get("groups") or [])
    lines += [
        "| value | records | state |",
        "| --- | --- | --- |",
    ]
    for group in scores.get("groups") or []:
        lines.append("| %s | %d | %s |"
                     % (group.get("value"), group.get("count") or 0, group.get("state")))

    lines += [
        "",
        "## The registry rule: what it refuses, and what it does not",
        "",
        "This is a registry, not a gate. It is green while 276 numbers sit at `none`,",
        "because those are the debt that already exists and a build cannot be red for",
        "history. What it refuses is a number that arrives without provenance.",
        "",
        "- A record carrying a number no group covers is refused: exit 1.",
        "- A group whose `computed` state names nothing in the tree is refused, and so is",
        "  a hand-set score sitting in a group that says it is computed.",
        "- A group's stated count that the registry does not have is refused.",
        "- A new number cannot arrive as `none`: that state belongs to the debt recorded",
        "  here, with the date it was frozen, and the next number comes in with one of the",
        "  three provenances or not at all.",
        "",
        "The declared limit: `computed` is resolved, not re-run. The check proves the named",
        "computation exists in the tree; it does not recompute the number and compare.",
        "",
        "## Where the 276 are visible",
        "",
        "A reader sees the debt where the number is, not only here: the tool page prints",
        "'Not measured. These five numbers come from this tool's record, not from a test'",
        "under the radar, driven by this file (`metrics_unproven` in app.py, shown while the",
        "vector's group says `none`). The 106 scores that are not the review-file formula",
        "order the listing and are not printed on a page; their debt is stated here, with",
        "the value, the count and what each would need.",
        "",
    ]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tools", default=TOOLS_JSON)
    parser.add_argument("--register", default=REGISTER)
    parser.add_argument("--manifest", default=MANIFEST)
    parser.add_argument("--directory", default=os.path.dirname(os.path.abspath(__file__)))
    parser.add_argument("--reviews", default=REVIEWS_DIR)
    parser.add_argument("--doc", default=DOC)
    parser.add_argument("--write", action="store_true",
                        help="regenerate the inventory from the registry")
    parser.add_argument("--render", action="store_true",
                        help="write the document and print where it went")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        tools_payload = load_json(args.tools)
    except Unreadable as exc:
        print(str(exc), file=sys.stderr)
        return 2
    tools = tools_payload.get("tools") if isinstance(tools_payload, dict) else tools_payload
    if not isinstance(tools, list):
        print("could not read a tool list from %s" % args.tools, file=sys.stderr)
        return 2

    if args.write:
        try:
            existing = load_json(args.register)
        except Unreadable:
            existing = None
        payload = write_register(args.register, tools, existing, args.reviews)
        groups = len((payload["inventory"]["tool_metrics"] or {}).get("groups") or [])
        scores = len((payload["inventory"]["tool_confidence_score"] or {}).get("groups") or [])
        print("register written: %d records, %d metrics vectors, %d declared score values"
              % (len(tools), groups, scores))
        return 0

    try:
        register = load_json(args.register)
        manifest = load_json(args.manifest)
    except Unreadable as exc:
        print(str(exc), file=sys.stderr)
        return 2

    violations, totals = check_register(register, tools, ROOT, args.reviews)
    violations += check_records(args.directory, manifest)

    if args.render:
        with open(args.doc, "w", encoding="utf-8") as handle:
            handle.write(render_doc(register, totals))
            handle.write("\n")
        print("document written: %s" % args.doc)
        return 0

    summary = dict(totals, state=REFUSED if violations else OK, violations=violations)
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print("%d records, %d carrying a metrics vector in %d values (largest %d); %d "
              "carrying a score: %d at the review-file default and %d stating a value it "
              "does not produce, in %d values"
              % (totals["records"], totals["with_metrics"], totals["vectors"],
                 totals["largest_vector"], totals["records"], totals["default_scores"],
                 totals["records"] - totals["default_scores"], totals["declared_scores"]))
        for violation in violations:
            print("REFUSED  %s  %s" % (violation["kind"], violation["detail"]), file=sys.stderr)
    return 1 if violations else 0


if __name__ == "__main__":
    raise SystemExit(main())
