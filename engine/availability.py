# -*- coding: utf-8 -*-
"""Which declared tools this deployment can actually run, and why not.

A tool that is declared and cannot run is a broken promise, and the failure it
produces - a run that starts and then refuses, or worse a run that reports
nothing because its engine was missing - is discovered at the worst moment: by the
person who paid for the scan. So the requirement is declared next to the tool, and
the answer is computed here, before anything is offered.

What is declared
----------------
`config/tool_requirements.json` names, for each tool that needs something the
public app does not have, what it needs and why. Today that is one kind of
requirement - `container`: the tool runs its readers inside a Docker container.

What is answered
----------------
This module no longer decides how a run executes. That decision belongs to
`engine/execution_mode.py`, which reads it from configuration and checks whether
the configured mode can execute here. What is answered here is the question the
catalogue and the UI ask: can this tool run on this deployment at all, and if
not, what is the sentence a person reads. It is derived from the same resolution,
so the catalogue and the run cannot disagree.

The direction of the default is the safe one: a declared requirement that cannot
be checked is unavailable with the reason - never the other way round, because an
unavailable tool that says so costs a user one click, and an available tool that
cannot run costs them a scan they trusted.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, Optional

from engine import execution_mode as execution_mode_model

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DECLARATIONS_PATH = os.path.join(BASE_DIR, "config", "tool_requirements.json")

# Runtimes a declaration can name. `container` is the only one in use; a second
# one is an edit here and a review, not a flag.
RUNTIMES = ("container",)

_CACHE: Dict[str, Any] = {}


def load_declarations(path: Optional[str] = None) -> Dict[str, Any]:
    """The declaration file, as it is on disk."""
    with open(path or DECLARATIONS_PATH, encoding="utf-8") as handle:
        return json.load(handle)


def declared_tools(path: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    return dict((load_declarations(path).get("tools") or {}))


def requirement_for(tool_id: Optional[str], path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    if not tool_id:
        return None
    return declared_tools(path).get(str(tool_id))


def _answer(tool_id: str, requirement: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """The catalogue's answer for one tool, taken from the run's own resolution.

    A tool with no declaration still runs wherever the configured mode puts it, so
    the mode's resolution is the answer for it too; the difference is that a
    declaration can add a runtime this build does not know, which is unavailable
    before any probe is asked.
    """
    if requirement:
        runtime = str(requirement.get("runtime") or "").strip()
        if runtime not in RUNTIMES:
            return {"available": False, "declared": True, "requirement": requirement,
                    "runtime": runtime, "resolved": None, "reason_code": "runtime_unknown",
                    "reason": ("this deployment does not know the runtime %r, and a requirement "
                               "it cannot check is not one it can meet." % runtime)}
        resolution = execution_mode_model.resolve(tool_id, requirement=requirement)
    else:
        # A tool with no declaration needs no container, so the deployment's mode
        # is not its question: it runs in the app process wherever it is served.
        runtime = None
        resolution = execution_mode_model.no_container_required()

    resolved = resolution.get("resolved")
    available = resolved in (execution_mode_model.LOCAL, execution_mode_model.WORKER)
    return {
        "available": available,
        "declared": bool(requirement),
        "requirement": requirement,
        "runtime": runtime,
        "resolved": resolved,
        "reason_code": resolution.get("reason"),
        "readiness": resolution.get("probe"),
        "reason": None if available else _unavailable_sentence(resolution),
    }


def _unavailable_sentence(resolution: Dict[str, Any]) -> str:
    """One sentence for a person, naming the mode and the grade that failed."""
    if resolution.get("required_state") != "set":
        return resolution.get("detail") or "this deployment has not said how a run executes."
    probe = resolution.get("probe") or {}
    missing = probe.get("missing")
    grades = probe.get("grades") or {}
    if missing and missing in grades:
        return ("this deployment runs in %r mode and cannot execute here: %s"
                % (resolution.get("required"), grades[missing].get("detail") or missing))
    return ("this deployment runs in %r mode and cannot execute here (%s)"
            % (resolution.get("required"), resolution.get("reason")))


def probe(tool_id: Optional[str] = None, *, refresh: bool = False) -> Dict[str, Any]:
    """The availability of one tool, or of every declared tool."""
    if refresh:
        _CACHE.clear()
        execution_mode_model.invalidate()
    if tool_id:
        key = str(tool_id)
        if key not in _CACHE:
            _CACHE[key] = _answer(key, requirement_for(key))
        return dict(_CACHE[key])
    return {name: probe(name) for name in declared_tools()}


def available(tool_id: Optional[str]) -> bool:
    return bool(probe(tool_id).get("available"))


def marker(tool_id: Optional[str]) -> Optional[Dict[str, str]]:
    """What the UI shows for an unavailable tool, or None when it is available."""
    answer = probe(tool_id)
    if answer.get("available"):
        return None
    return {
        "state": "unavailable",
        "label": "Unavailable on this deployment",
        "reason": answer.get("reason") or "this tool cannot run here",
        "runtime": answer.get("runtime") or "",
    }


def refresh() -> None:
    """Forget what was measured, so the next probe measures again."""
    _CACHE.clear()
    execution_mode_model.invalidate()
