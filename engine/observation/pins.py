# -*- coding: utf-8 -*-
"""What a verdict stood on, named by hash, so a later reader can say what changed.

A verdict that cannot say which policy it read, which scope list it matched,
which class library it mapped through and which evidence set it judged is a
sentence about a target that nobody can check twice. So every record carries the
pin set, and a pin set with a hole is refused rather than written.

The pins are deliberately version numbers over content, not over time:

    profile_version        the program's profile as stored, with the file it sits in
    rules_version          config/program_rules.json
    class_library_version  the class library, its elements and its taxonomy sources
    taxonomy_version       the taxonomy sources alone
    scope_matcher          the module that decided whether the target is in scope
    engine_version         the modules of this package, so the judge is named too
    evidence_set           the runs and artefacts the verdict judged

A pin is a hash of the thing, so a policy edited in place changes the pin even
when nobody bumped a number. That is the point: the record does not depend on a
person remembering to increment something.
"""

from __future__ import annotations

import os
from typing import Any, Dict, Iterable, List, Optional

from engine.observation import canonical

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__))

PROFILES_FILE = os.path.join(BASE_DIR, "config", "program_profiles.json")
RULES_FILE = os.path.join(BASE_DIR, "config", "program_rules.json")
SCOPE_MODULE = os.path.join(BASE_DIR, "engine", "scope.py")

ENGINE_MODULES = (
    "canonical.py", "reasons.py", "runs.py", "claims.py", "admissibility.py",
    "pins.py", "snapshots.py", "preview.py", "words.py", "chain.py",
    "evidence.py", "loop.py",
)

PIN_FIELDS = (
    "policy_blob", "policy_snapshot", "scope_snapshot", "scope_matcher", "entry",
    "profile_version", "rules_version", "class_library_version", "taxonomy_version",
    "engine_version", "evidence_set",
)


class PinIncomplete(ValueError):
    """A record was about to be written without saying what it stood on."""


def file_version(path: str) -> Optional[str]:
    """The hash of a file's bytes, or None when the file is not there."""
    try:
        with open(path, "rb") as handle:
            return canonical.hash_bytes(handle.read())
    except OSError:
        return None


def profile_version(handle: Optional[str], path: Optional[str] = None) -> Optional[str]:
    """The program's profile, with the file it was read out of."""
    import json

    path = path or PROFILES_FILE
    file_hash = file_version(path)
    if file_hash is None or not handle:
        return None
    try:
        with open(path, "r", encoding="utf-8") as source:
            document = json.load(source)
    except (OSError, ValueError):
        return None
    profile = (document.get("programs") or {}).get(handle)
    if profile is None:
        return None
    return canonical.digest({"file": file_hash, "handle": handle, "profile": profile})


def rules_version(path: Optional[str] = None) -> Optional[str]:
    return file_version(path or RULES_FILE)


def class_library_version() -> str:
    from engine import class_library

    return canonical.digest({"elements": list(class_library.ELEMENTS),
                             "classes": class_library.CLASSES})


def taxonomy_version() -> str:
    from engine import class_library

    return canonical.digest(dict(class_library.TAXONOMY_SOURCES))


def scope_matcher_version() -> Optional[str]:
    source = file_version(SCOPE_MODULE)
    if source is None:
        return None
    return canonical.digest({"module": "engine.scope", "source": source})


def engine_version() -> str:
    """The modules of this package, so the judge is pinned with the judged."""
    parts = {}
    for name in ENGINE_MODULES:
        parts[name] = file_version(os.path.join(PACKAGE_DIR, name))
    return canonical.digest(parts)


def evidence_set(run_ids: Iterable[str] = (), artefact_hashes: Iterable[str] = ()) -> str:
    """One hash over the evidence a verdict judged, so a revision can name what moved."""
    return canonical.digest({
        "runs": sorted(run_ids),
        "artefacts": sorted(artefact_hashes),
    })


def collect(*, profile: Optional[str] = None, rules: Optional[str] = None,
            class_library: Optional[str] = None, taxonomy: Optional[str] = None,
            scope_matcher: Optional[str] = None, engine: Optional[str] = None,
            evidence: Optional[str] = None, entry: Optional[str] = None,
            policy_blob: Optional[str] = None, policy_snapshot: Optional[str] = None,
            scope_snapshot: Optional[str] = None) -> Dict[str, Any]:
    """The pin set, with every field named even when it is still empty."""
    return {
        "policy_blob": policy_blob,
        "policy_snapshot": policy_snapshot,
        "scope_snapshot": scope_snapshot,
        "scope_matcher": scope_matcher if scope_matcher is not None else scope_matcher_version(),
        "entry": entry,
        "profile_version": profile if profile is not None else profile_version(entry or ""),
        "rules_version": rules if rules is not None else rules_version(),
        "class_library_version": class_library or class_library_version(),
        "taxonomy_version": taxonomy or taxonomy_version(),
        "engine_version": engine or engine_version(),
        "evidence_set": evidence,
    }


def missing(pins: Dict[str, Any]) -> List[str]:
    return [name for name in PIN_FIELDS if not pins.get(name)]


def require(pins: Dict[str, Any]) -> Dict[str, Any]:
    holes = missing(pins)
    if holes:
        raise PinIncomplete("a record that cannot say what it stood on: %s" % ", ".join(holes))
    return pins


def diff(before: Dict[str, Any], after: Dict[str, Any]) -> Dict[str, Any]:
    """Which pins moved, with both values, for the re-pin a draft needs before submit."""
    moved = {}
    for name in PIN_FIELDS:
        if (before or {}).get(name) != (after or {}).get(name):
            moved[name] = {"before": (before or {}).get(name), "after": (after or {}).get(name)}
    return moved
