# -*- coding: utf-8 -*-
"""Bugcrowd's Vulnerability Rating Taxonomy, read as a classification rather than a score.

Bugcrowd does not rate a finding with CVSS. Its form asks for a **Technical
Severity**, which is a pick from the Vulnerability Rating Taxonomy: a category, a
sub-category, or a variant, and the priority (P1-P5) the taxonomy suggests for
that entry. So severity here is a classification with a baseline priority
attached to it, and the mapping is the work: a finding has to land on an entry
that really describes it.

Three things make that harder than a lookup, and each one is handled rather than
papered over:

  * **an entry id is unique among its siblings, not across the taxonomy.** The
    qualified path (dotted) is what is matched, and a bare id is accepted only
    when exactly one entry carries it. `open_redirect` alone is ambiguous in
    spirit even where the file allows it: a report needs the path.
  * **a priority can sit on an entry with children.** In v1.19.1 one
    sub-category carries a priority of its own, so a reader that only walks
    leaves reports "varies" for an entry whose priority the taxonomy does state.
  * **a null priority means "Varies", which is not P5.** 86 of the 437 leaves
    decline to set a priority. Calling that Informational would be this build
    inventing the lowest severity for the entries the platform declines to rate,
    and it would be wrong in the direction that loses the researcher money.

What this module will not do, stated as limits:

  * it does not convert a CVSS score into a VRT entry, or a VRT priority into a
    CVSS score. The repository publishes a CVSS mapping file; using it would
    make a priority look like a score, and Bugcrowd's own guidance is that the
    priority is a baseline the program may change;
  * it does not choose an entry for a finding the taxonomy does not describe.
    When the class has no honest entry the result is `unmapped`, with the reason
    and the candidates a person can choose from, because a forced category is a
    report a triager reclassifies and a researcher learns nothing from;
  * it does not know the taxonomy the engagement uses beyond comparing versions.
    A scope carries `vrt_version`; when that differs from the vendored copy the
    result says so, and the ids are still checked against the copy on disk.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG_PATH = os.path.join(BASE_DIR, "config", "bugcrowd.json")

CACHE: Dict[str, Any] = {}

# The priority vocabulary, by the number the taxonomy uses.
PRIORITIES = {
    1: {"id": "p1", "name": "Critical", "api_value": "p1_critical"},
    2: {"id": "p2", "name": "High", "api_value": "p2_high"},
    3: {"id": "p3", "name": "Medium", "api_value": "p3_moderate"},
    4: {"id": "p4", "name": "Low", "api_value": "p4_low"},
    5: {"id": "p5", "name": "Informational", "api_value": "p5_informational"},
}

MAPPED = "mapped"
NEEDS_VARIANT = "needs_variant"
UNMAPPED = "unmapped"
DEPRECATED_UNRESOLVED = "deprecated_unresolved"


def load_config(path: Optional[str] = None) -> Dict[str, Any]:
    target = path or CONFIG_PATH
    if target in CACHE:
        return CACHE[target]
    with open(target, "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    CACHE[target] = payload
    return payload


def _taxonomy_path(config: Optional[Dict[str, Any]] = None) -> str:
    config = config or load_config()
    relative = ((config.get("vrt") or {}).get("files") or {}).get("taxonomy") or ""
    return os.path.join(BASE_DIR, relative)


def _mapping_path(config: Optional[Dict[str, Any]] = None) -> Optional[str]:
    config = config or load_config()
    relative = ((config.get("vrt") or {}).get("files") or {}).get("deprecated_mapping") or ""
    if not relative:
        return None
    path = os.path.join(BASE_DIR, relative)
    return path if os.path.isfile(path) else None


def taxonomy(config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The vendored taxonomy file, read once per process."""
    config = config or load_config()
    path = _taxonomy_path(config)
    key = "taxonomy:%s" % path
    if key in CACHE:
        return CACHE[key]
    with open(path, "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    CACHE[key] = payload
    return payload


def file_hash(config: Optional[Dict[str, Any]] = None) -> Optional[str]:
    """The sha256 of the taxonomy on disk, so a test can check it against config."""
    try:
        with open(_taxonomy_path(config), "rb") as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    except OSError:
        return None


class Index:
    """Every entry in the taxonomy, by qualified path and by bare id.

    Built once: 581 entries is small, and a report that maps twenty findings
    should not re-walk the tree twenty times.
    """

    def __init__(self, payload: Dict[str, Any]):
        self.by_path: Dict[str, Dict[str, Any]] = {}
        self.by_id: Dict[str, List[str]] = {}
        self.leaves: List[Dict[str, Any]] = []
        self.version = str((payload.get("metadata") or {}).get("release_date") or "")
        content = payload.get("content") or []
        for category in content:
            self._walk(category, ())

    def _walk(self, node: Dict[str, Any], parent: Tuple[str, ...]) -> None:
        path = parent + (str(node.get("id")),)
        qualified = ".".join(path)
        children = node.get("children") or []
        # The names along the path, so a report can show "Broken Access Control
        # (BAC) > Insecure Direct Object References (IDOR) > ..." without the
        # caller having to resolve each step itself. Ancestors are in the index
        # already: this walks down from the root, adding each node before its
        # children.
        lineage: List[str] = []
        for depth in range(1, len(path)):
            step = self.by_path.get(".".join(path[:depth]))
            if step and step.get("name"):
                lineage.append(str(step["name"]))
        entry = {
            "path": qualified,
            "id": node.get("id"),
            "name": node.get("name"),
            "type": node.get("type"),
            "priority": node.get("priority") if isinstance(node.get("priority"), int) else None,
            "parent": ".".join(parent) or None,
            "children": [".".join(path + (str(child.get("id")),)) for child in children],
            "lineage": lineage + [str(node.get("name"))],
        }
        self.by_path[qualified] = entry
        self.by_id.setdefault(str(node.get("id")), []).append(qualified)
        if not children:
            self.leaves.append(entry)
        for child in children:
            self._walk(child, path)


def index(config: Optional[Dict[str, Any]] = None) -> Index:
    config = config or load_config()
    path = _taxonomy_path(config)
    key = "index:%s" % path
    if key in CACHE:
        return CACHE[key]
    built = Index(taxonomy(config))
    CACHE[key] = built
    return built


def deprecated_mapping(config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    config = config or load_config()
    path = _mapping_path(config)
    if not path:
        return {}
    key = "deprecated:%s" % path
    if key in CACHE:
        return CACHE[key]
    with open(path, "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    CACHE[key] = payload
    return payload


def normalise_id(value: Any) -> str:
    """A VRT id or path, as the taxonomy writes it."""
    text = str(value or "").strip().strip(".")
    return re.sub(r"\s+", "", text)


def resolve(identifier: Any, config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """One entry by path or by bare id, and what had to be assumed to find it.

    A bare id that more than one entry carries is not resolved: the caller is
    given the candidates and has to say which one it means. Guessing here would
    put a finding under a category that merely shares a name.
    """
    config = config or load_config()
    idx = index(config)
    wanted = normalise_id(identifier)
    if not wanted:
        return {"found": False, "reason": "no VRT id was given", "entry": None}
    if wanted in idx.by_path:
        return {"found": True, "entry": idx.by_path[wanted], "how": "path"}
    candidates = idx.by_id.get(wanted) or []
    if len(candidates) == 1:
        return {"found": True, "entry": idx.by_path[candidates[0]], "how": "bare_id"}
    if len(candidates) > 1:
        return {
            "found": False,
            "reason": ("the id %r is carried by %d entries (%s); a VRT id is unique only among "
                       "its siblings, so the qualified path is what identifies one"
                       % (wanted, len(candidates), ", ".join(sorted(candidates)[:4]))),
            "entry": None,
            "candidates": sorted(candidates),
        }
    return {"found": False, "reason": "no entry in the taxonomy carries %r" % wanted, "entry": None}


def priority_of(entry: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """The priority an entry carries, with "varies" stated as varies.

    The entry's own priority first, then the nearest ancestor that carries one,
    because the taxonomy does set a priority on some entries that have children.
    A null anywhere in that chain is "Varies", never P5.
    """
    if not entry:
        return {"priority": None, "state": "unknown", "source": None, "level": None}
    if isinstance(entry.get("priority"), int):
        level = PRIORITIES.get(int(entry["priority"]))
        return {
            "priority": int(entry["priority"]),
            "state": "stated",
            "source": entry.get("path"),
            "level": level,
        }
    parent = entry.get("parent")
    idx = index()
    while parent:
        step = idx.by_path.get(parent)
        if step is None:
            break
        if isinstance(step.get("priority"), int):
            return {
                "priority": int(step["priority"]),
                "state": "inherited",
                "source": step.get("path"),
                "level": PRIORITIES.get(int(step["priority"])),
            }
        parent = step.get("parent")
    return {
        "priority": None,
        "state": "varies",
        "source": entry.get("path"),
        "level": None,
        "note": "the taxonomy sets no priority here: it varies with context, and it is not P5",
    }


def search(term: Any, limit: int = 8, config: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Entries whose name or id contains a term, leaves first.

    This is what a person uses to pick an entry for a finding the class map does
    not cover. It is a suggestion list, never a decision.
    """
    idx = index(config)
    wanted = str(term or "").strip().lower()
    if not wanted:
        return []
    scored: List[Tuple[int, Dict[str, Any]]] = []
    for entry in idx.by_path.values():
        haystack = " ".join([str(entry.get("id") or ""), str(entry.get("name") or ""),
                             " ".join(entry.get("lineage") or [])]).lower()
        if wanted not in haystack:
            continue
        # A leaf is what a report can pick without a second question; an entry
        # with children is a heading, useful only when nothing leaf-shaped fits.
        scored.append((0 if not entry.get("children") else 1, entry))
    scored.sort(key=lambda item: (item[0], len(item[1].get("path") or "")))
    out: List[Dict[str, Any]] = []
    for _, entry in scored[:limit]:
        out.append({
            "vrt_id": entry.get("path"),
            "name": entry.get("name"),
            "type": entry.get("type"),
            "lineage": entry.get("lineage"),
            "priority": entry.get("priority"),
            "leaf": not entry.get("children"),
        })
    return out


def follow_deprecated(identifier: Any, config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Follow a removed id to the id that replaced it, and say whether it arrived.

    15 of the 113 mappings in v1.19.1 point at an id the current taxonomy does not
    carry either, so arriving is checked rather than assumed: a mapping that
    lands nowhere is reported as such, with the version it was recorded in.
    """
    config = config or load_config()
    mapping = deprecated_mapping(config)
    wanted = normalise_id(identifier)
    record = mapping.get(wanted)
    if not isinstance(record, dict) or not record:
        return {"deprecated": False, "resolved": None, "targets": []}
    targets = [{"version": str(version), "vrt_id": str(target)} for version, target in sorted(record.items())]
    resolved: Optional[Dict[str, Any]] = None
    for item in sorted(targets, key=lambda entry: entry["version"], reverse=True):
        found = resolve(item["vrt_id"], config)
        if found.get("found"):
            resolved = dict(found, mapped_from=wanted, mapped_at=item["version"])
            break
    return {
        "deprecated": True,
        "resolved": resolved,
        "targets": targets,
        "note": None if resolved else (
            "the deprecated id %r maps to %s, and none of those ids is in the taxonomy this "
            "build carries; the mapping records where it went, not an entry to submit"
            % (wanted, ", ".join(item["vrt_id"] for item in targets))
        ),
    }


def version_note(scope_version: Any, config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Whether the engagement's taxonomy is the one this build carries."""
    config = config or load_config()
    ours = str((config.get("vrt") or {}).get("label") or "")
    wanted = str(scope_version or "").strip()
    if not wanted:
        return {"state": "unknown", "scope_version": None, "carried_version": ours, "note": (
            "the scope did not state a vrt_version, so which taxonomy it uses is unknown; the "
            "ids here are checked against %s" % ours)}
    same = wanted.lstrip("v") == ours.lstrip("v") or wanted.lstrip("v") == str(
        (config.get("vrt") or {}).get("version") or "").lstrip("v")
    return {
        "state": "same" if same else "differs",
        "scope_version": wanted,
        "carried_version": ours,
        "note": None if same else (
            "the engagement's scope names VRT %s and this build carries %s: an id that exists in "
            "one and not the other is reported as unknown rather than guessed, and the form is "
            "the place the entry is finally chosen" % (wanted, ours)),
    }


def path_names(entry: Optional[Dict[str, Any]]) -> List[str]:
    return list((entry or {}).get("lineage") or [])


def describe(entry: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """An entry as a report shows it: path, names, type, priority."""
    if not entry:
        return None
    priority = priority_of(entry)
    return {
        "vrt_id": entry.get("path"),
        "names": path_names(entry),
        "name": entry.get("name"),
        "type": entry.get("type"),
        "priority": priority.get("priority"),
        "priority_state": priority.get("state"),
        "priority_level": priority.get("level"),
        "leaf": not entry.get("children"),
    }


def counts(config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """What the vendored file contains, counted rather than remembered."""
    idx = index(config)
    priorities: Dict[str, int] = {}
    for entry in idx.leaves:
        key = "null" if entry.get("priority") is None else str(entry.get("priority"))
        priorities[key] = priorities.get(key, 0) + 1
    with_children_and_priority = [
        entry["path"] for entry in idx.by_path.values()
        if entry.get("children") and isinstance(entry.get("priority"), int)
    ]
    return {
        "categories": len(taxonomy(config).get("content") or []),
        "entries": len(idx.by_path),
        "leaf_entries": len(idx.leaves),
        "leaf_priority_counts": dict(sorted(priorities.items())),
        "entries_with_children_and_a_priority": with_children_and_priority,
        "release_date": (taxonomy(config).get("metadata") or {}).get("release_date"),
        "sha256": file_hash(config),
    }
