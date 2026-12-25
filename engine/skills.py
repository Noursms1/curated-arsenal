# -*- coding: utf-8 -*-
"""The reverse-engineering skill layer: capabilities the repo can load, not pages it stores.

A skill here is not prose about reverse engineering. It is a binding between four
things that have to stay true together, and this module is what holds them:

    the skill          one capability, in `skills/re/<name>/SKILL.md`
    the tool           a registered Arsenal tool, by id
    the command        the exact invocation a run uses
    the proving step   a test that fails when the tool's claim stops being true

A skill whose tool is unregistered, whose command names a file that is gone, whose
proving test no longer exists, or whose documented refusal classes have drifted
from the ones the tool actually declares is a broken skill, and `validate()` says
so. That is the difference between a loaded capability and a document: a document
cannot fail a test.

Nothing here runs a tool or touches the network. It reads the layer, checks it
against the registry and the test tree, and reports what it found.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILLS_DIR = os.path.join(BASE_DIR, "skills", "re")

FRONTMATTER_KEYS = ("name", "capability", "tool", "order", "proves", "why")
SECTIONS = ("What it answers", "Preconditions", "Commands", "The proving step",
            "The worked example", "Refusal classes")
EXAMPLE_KEYS = ("fixture", "command", "check")


class SkillError(Exception):
    """A skill on disk that cannot be loaded."""


def _frontmatter(text: str) -> Dict[str, str]:
    if not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    if end < 0:
        return {}
    fields = {}
    for line in text[3:end].split("\n"):
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, _, value = line.partition(":")
        fields[key.strip()] = value.strip().strip('"').strip("'")
    return fields


def _sections(text: str) -> Dict[str, str]:
    """Every `## ` section, keyed by heading without its number, in file order."""
    found: Dict[str, str] = {}
    current = None
    buffer: List[str] = []
    for line in text.split("\n"):
        match = re.match(r"^##\s+(?:\d+\.\s*)?(.+?)\s*$", line)
        if match:
            if current:
                found[current] = "\n".join(buffer).strip()
            current = match.group(1)
            buffer = []
        elif current is not None:
            buffer.append(line)
    if current:
        found[current] = "\n".join(buffer).strip()
    return found


def _fenced(text: str) -> List[str]:
    """Every line inside a fenced code block."""
    lines, inside = [], False
    for line in text.split("\n"):
        if line.strip().startswith("```"):
            inside = not inside
            continue
        if inside and line.strip():
            lines.append(line.strip())
    return lines


def _classes(text: str) -> List[str]:
    """The refusal classes as the section lists them: one bullet, one class.

    Only a bullet counts. Prose in the same section names outcomes such as
    not-recovered, and reading those as classes would let the documented list drift
    from the declared one without either side noticing.
    """
    found = []
    for line in text.split("\n"):
        match = re.match(r"\s*[-*]\s+`([a-z][a-z0-9_]+)`", line)
        if match:
            found.append(match.group(1))
    return found


def _example(body: str) -> Dict[str, str]:
    fields = {}
    for line in body.split("\n"):
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lstrip("-").strip()
        if key in EXAMPLE_KEYS:
            fields[key] = value.strip().strip("`")
    return fields


def load_skill(path: str) -> Dict[str, Any]:
    text = open(path, encoding="utf-8").read()
    fields = _frontmatter(text)
    sections = _sections(text)
    try:
        order = int(fields.get("order", ""))
    except ValueError:
        order = 0
    return {
        "path": os.path.relpath(path, BASE_DIR).replace(os.sep, "/"),
        # The file itself, so a caller auditing a tree that is not this checkout
        # reads the skill it loaded rather than one at the same relative path here.
        "file": os.path.abspath(path),
        "name": fields.get("name") or os.path.basename(os.path.dirname(path)),
        "capability": fields.get("capability", ""),
        "tool": fields.get("tool", ""),
        "order": order,
        "proves": fields.get("proves", ""),
        "why": fields.get("why", ""),
        "sections": sections,
        "commands": _fenced(sections.get("Commands", "")),
        "example": _example(sections.get("The worked example", "")),
        "refusal_classes": _classes(sections.get("Refusal classes", "")),
    }


def load_skills(directory: Optional[str] = None) -> List[Dict[str, Any]]:
    root = directory or SKILLS_DIR
    if not os.path.isdir(root):
        return []
    skills = []
    for name in sorted(os.listdir(root)):
        path = os.path.join(root, name, "SKILL.md")
        if os.path.isfile(path):
            skills.append(load_skill(path))
    return sorted(skills, key=lambda skill: (skill["order"], skill["name"]))


def tool_refusal_classes(tool_id: str, base_dir: Optional[str] = None) -> Optional[List[str]]:
    """The classes a tool declares in its own source, so the skill cannot invent its own list."""
    try:
        tools = {tool["id"]: tool for tool in _tools(base_dir)}
    except (OSError, ValueError):
        return None
    record = tools.get(tool_id)
    if not record:
        return None
    path = os.path.join(base_dir or BASE_DIR, record.get("file_path", ""))
    if not os.path.isfile(path):
        return None
    source = open(path, encoding="utf-8").read()
    match = re.search(r"REFUSAL_CLASSES\s*=\s*\((.*?)\)", source, re.S)
    if not match:
        return []
    return re.findall(r"[\"']([a-z][a-z0-9_]+)[\"']", match.group(1))


def _tools(base_dir: Optional[str] = None) -> List[Dict[str, Any]]:
    import json
    with open(os.path.join(base_dir or BASE_DIR, "data", "tools.json"), encoding="utf-8") as handle:
        return json.load(handle).get("tools", [])


def tests_tree_present(base_dir: Optional[str] = None) -> bool:
    """Whether this tree carries the suite the skills name as their proving step.

    The app is deployed without `tests/`: the layer ships, the suite does not. That
    is a fact about the deployment, not a fault in the layer, and the two have to be
    told apart before anything is reported as a problem.
    """
    return os.path.isdir(os.path.join(base_dir or BASE_DIR, "tests"))


def validate(skills: Optional[List[Dict[str, Any]]] = None,
             base_dir: Optional[str] = None) -> List[str]:
    """Everything wrong with the layer, as sentences a reader can act on.

    A proving test that is absent because the suite is not part of this deployment
    is not one of them: it goes in `unverifiable()` with the reason, and the skill is
    reported as not verifiable here rather than as broken. Saying a test does not
    exist when the truth is that it was not shipped is a label stronger than its
    evidence.
    """
    return audit(skills, base_dir)["problems"]


def unverifiable(skills: Optional[List[Dict[str, Any]]] = None,
                 base_dir: Optional[str] = None) -> List[Dict[str, str]]:
    """The checks this deployment cannot make, each with the reason and the skill."""
    return audit(skills, base_dir)["unverifiable"]


def audit(skills: Optional[List[Dict[str, Any]]] = None,
          base_dir: Optional[str] = None) -> Dict[str, List]:
    """The layer, judged: what is wrong with it, and what cannot be checked here."""
    root = base_dir or BASE_DIR
    skills = load_skills() if skills is None else skills
    problems: List[str] = []
    unverifiable: List[Dict[str, str]] = []
    suite_present = tests_tree_present(root)
    if not skills:
        return {"problems": ["the layer is empty: no skills/re/*/SKILL.md was found"],
                "unverifiable": []}

    tools = {tool["id"]: tool for tool in _tools(root)}
    orders = {}
    for skill in skills:
        label = skill["name"]
        text = open(skill.get("file") or os.path.join(root, skill["path"]),
                    encoding="utf-8").read()
        fields = _frontmatter(text)
        for key in FRONTMATTER_KEYS:
            if not fields.get(key):
                problems.append("%s: frontmatter is missing %r" % (label, key))
        positions = []
        for section in SECTIONS:
            if section not in skill["sections"]:
                problems.append("%s: missing section %r" % (label, section))
            else:
                match = re.search(r"^##\s+(?:\d+\.\s*)?%s\s*$" % re.escape(section), text, re.M)
                positions.append(match.start() if match else 0)
        if positions and positions != sorted(positions):
            problems.append("%s: the sections are out of the order a reader needs them" % label)

        record = tools.get(skill["tool"])
        if not record:
            problems.append("%s: tool %r is not in the registry" % (label, skill["tool"]))
        elif record.get("merge_status") != "canonical":
            problems.append("%s: tool %r is not canonical" % (label, skill["tool"]))

        if not skill["commands"]:
            problems.append("%s: the Commands section carries no command" % label)

        example = skill["example"]
        for key in EXAMPLE_KEYS:
            if not example.get(key):
                problems.append("%s: the worked example is missing %r" % (label, key))
        check = example.get("check", "")
        if check:
            path, _, function = check.partition("::")
            target = os.path.join(root, path)
            if not os.path.isfile(target):
                if suite_present:
                    problems.append("%s: the proving test %r does not exist" % (label, path))
                else:
                    unverifiable.append({
                        "skill": label,
                        "tool": skill["tool"],
                        "check": path,
                        "why": "the tests tree is not part of this deployment, so the "
                               "proving test cannot be read here. The check is made where "
                               "the suite runs, not here",
                    })
            elif function and function not in open(target, encoding="utf-8").read():
                problems.append("%s: %r does not contain %r" % (label, path, function))

        declared = tool_refusal_classes(skill["tool"], root) or []
        documented = skill["refusal_classes"]
        if not documented:
            problems.append("%s: the Refusal classes section lists none" % label)
        missing = sorted(set(declared) - set(documented))
        extra = sorted(set(documented) - set(declared))
        if missing:
            problems.append("%s: the tool declares refusal classes the skill does not document: %s"
                            % (label, ", ".join(missing)))
        if extra:
            problems.append("%s: the skill documents refusal classes the tool does not declare: %s"
                            % (label, ", ".join(extra)))

        orders.setdefault(skill["order"], []).append(label)

    for order, names in sorted(orders.items()):
        if len(names) > 1:
            problems.append("order %d is claimed by more than one skill: %s" % (order, ", ".join(names)))
    if sorted(orders) != list(range(1, len(skills) + 1)):
        problems.append("the order numbers are not 1..%d: %s" % (len(skills), sorted(orders)))
    return {"problems": problems, "unverifiable": unverifiable}


def summary(skills: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    """What the app serves: the capability, its tool, and what proves it."""
    skills = load_skills() if skills is None else skills
    return [{
        "name": skill["name"],
        "order": skill["order"],
        "capability": skill["capability"],
        "tool": skill["tool"],
        "proves": skill["proves"],
        "why": skill["why"],
        "path": skill["path"],
    } for skill in skills]


def by_tool(tool_id: str, skills: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    skills = load_skills() if skills is None else skills
    return [skill for skill in skills if skill["tool"] == tool_id]


# ------------------------------------------------------------------ the report
#
# `problems` on its own is a sentence a reader misreads. An empty list reads as
# "nothing is wrong anywhere", when what it can mean is "nothing is wrong in the
# part we could check". So the layer is served through one function that cannot
# produce the list without the denominator beside it, and the denominator carries
# its own reason.

EVIDENCE_INDEX = os.path.join("data", "evidence_index.json")
EVIDENCE_FORMAT = "evidence-index/1"

# Every field the served report must carry. A payload missing one is not served.
REPORT_KEYS = ("total", "verified", "unverifiable", "problems", "reason", "checks")


def evidence_index(base_dir: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """The evidence index this deployment shipped, or None when it shipped none.

    None is a fact, not a failure: a tree built without the suite has no index to
    ship. What is not allowed is reporting the layer as if the index had been read.
    """
    path = os.path.join(base_dir or BASE_DIR, EVIDENCE_INDEX)
    try:
        data = json.load(open(path, encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("format") != EVIDENCE_FORMAT:
        return None
    return data


def _read_from_index(skill: Dict[str, Any], entries: Dict[str, Any],
                     results: Dict[str, str]) -> Optional[Dict[str, Any]]:
    """This skill's proving test as the index records it, or None if it is not there."""
    check = (skill.get("example") or {}).get("check") or ""
    path, _, function = check.partition("::")
    entry = entries.get(path)
    if not entry:
        return None
    if function and function not in (entry.get("tests") or []):
        return None
    return {
        "skill": skill["name"],
        "tool": skill["tool"],
        "check": check,
        "path": path,
        "sha256": entry.get("sha256"),
        "last_result": results.get(check, "not_recorded"),
    }


def _reason(index: Optional[Dict[str, Any]], total: int, verified: int,
            unread: List[str]) -> str:
    """One sentence, always present, saying what was read and what that means."""
    if index is None:
        return ("no evidence index was shipped with this deployment (%s is absent), so "
                "none of the %d proving tests could be read here. A proving test that "
                "was not read is neither a pass nor a problem with the skill: the check "
                "is made where the suite runs." % (EVIDENCE_INDEX, total))
    sentence = ("the evidence index this deployment shipped carries %d test files and "
                "%d tests (suite digest %s), and %d of %d proving tests were found in it"
                % (index.get("test_files") or 0, index.get("tests") or 0,
                   (index.get("suite_digest") or "unrecorded")[:12], verified, total))
    if unread:
        sentence += (". The other %d were not in it (%s), so they were not read here; "
                     "that is not a problem with the skill and not a pass."
                     % (len(unread), ", ".join(sorted(unread))))
    if not index.get("results"):
        sentence += (". No run result is carried: the index was built without a JUnit "
                     "report, so each check reads `not_recorded` rather than as passing.")
    return sentence


def report(skills: Optional[List[Dict[str, Any]]] = None,
           base_dir: Optional[str] = None,
           index: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """What `/api/skills` serves: the layer, the denominator, and the reason.

    `problems` is never served alone. Every payload carries the counts it is drawn
    from and the sentence that says what the counts mean, and the two counts add up
    to the total or this raises rather than answering.
    """
    root = base_dir or BASE_DIR
    skills = load_skills() if skills is None else skills
    judged = audit(skills, root)
    index = evidence_index(root) if index is None else index

    entries = {}
    results = {}
    if index:
        entries = {entry["path"]: entry for entry in index.get("files") or []
                   if isinstance(entry, dict) and entry.get("path")}
        results = index.get("results") or {}

    verified: List[Dict[str, Any]] = []
    unverifiable: List[Dict[str, Any]] = []
    for skill in skills:
        found = _read_from_index(skill, entries, results)
        if found:
            verified.append(found)
            continue
        check = (skill.get("example") or {}).get("check") or ""
        if index is None:
            why = ("the tests tree is not part of this deployment and no evidence index "
                   "was shipped with it, so the proving test cannot be read here. The "
                   "check is made where the suite runs, not here")
        else:
            why = ("the proving test is not in the evidence index this deployment "
                   "shipped (suite digest %s), so it was not read here"
                   % (index.get("suite_digest") or "unrecorded")[:12])
        unverifiable.append({"skill": skill["name"], "tool": skill["tool"],
                             "check": check, "why": why})

    total = len(skills)
    if len(verified) + len(unverifiable) != total:
        raise SkillError("the report does not add up: %d verified + %d unverifiable != %d skills"
                         % (len(verified), len(unverifiable), total))
    payload = {
        "skills": summary(skills),
        "total": total,
        "verified": len(verified),
        "unverifiable": len(unverifiable),
        "problems": judged["problems"],
        "reason": _reason(index, total, len(verified),
                          [entry["check"] for entry in unverifiable]),
        "checks": {"verified": verified, "unverifiable": unverifiable},
        "evidence": None if index is None else {
            "suite_digest": index.get("suite_digest"),
            "test_files": index.get("test_files"),
            "tests": index.get("tests"),
            "results_from": index.get("results_from"),
        },
    }
    missing = [key for key in REPORT_KEYS if key not in payload]
    if missing:
        raise SkillError("the report is missing %s: problems is not served without its "
                         "denominator" % ", ".join(missing))
    return payload
