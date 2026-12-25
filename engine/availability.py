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
requirement - `container`: the tool runs its readers inside a Docker container,
and a deployment without a daemon (Vercel) cannot run it at all.

What is answered
----------------
`probe()` reads this deployment: is a docker client on the PATH, and is the image
the tool names present. That is the whole test, and it is deliberately narrow. A
worker that runs jobs elsewhere does not exist yet; when one does, it is this
module that learns about it, and until then every container requirement is
unmet and every container tool is marked unavailable in the product rather than
discovered at run time.

The direction of the default is the safe one: a tool with no declaration is
available, and a declared requirement that cannot be checked is unavailable with
the reason "cannot be checked" - never the other way round, because an
unavailable tool that says so costs a user one click, and an available tool that
cannot run costs them a scan they trusted.
"""
from __future__ import annotations

import json
import os
import shutil
from typing import Any, Dict, Optional

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DECLARATIONS_PATH = os.path.join(BASE_DIR, "config", "tool_requirements.json")

DOCKER = "docker"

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


def _which(name: str) -> Optional[str]:
    """Where a client is, if it is. A seam: the tests replace it, nothing else does."""
    return shutil.which(name)


def _container_answer(requirement: Dict[str, Any]) -> Dict[str, Any]:
    """Whether this deployment can run a container tool, and the sentence if not.

    Two ways to be able to run one: a daemon on this host with the image present,
    or a worker that has said it is alive. The worker is asked through the queue's
    heartbeat, which is the switch he asked for - not a flag someone sets, but a
    machine answering.
    """
    client = _which(DOCKER)
    if client is None:
        if worker_ready():
            return {"available": True, "reason": None, "mode": "worker"}
        return {
            "available": False,
            "reason": ("this deployment has no container runtime: the tool's readers run "
                       "inside a Docker container, there is no daemon here to run one, and "
                       "no execution worker has answered. The run would refuse at start, "
                       "so it is not offered."),
        }
    image_env = requirement.get("image_env")
    if image_env:
        # The environment names the image a deployment built; the declaration
        # names the one the tool is designed around. Falling back to the
        # declaration is what keeps a runner with a daemon but no env set from
        # reading as a deployment that cannot run anything.
        image = (os.environ.get(image_env, "").strip()
                 or str(requirement.get("image") or "").strip())
        if not image:
            return {
                "available": False,
                "reason": ("a container runtime is present but %s names no image, so the "
                           "tool has nothing to run in." % image_env),
            }
        inspected = _image_present(image)
        if inspected is False:
            return {
                "available": False,
                "reason": ("the image %s is not on this host and a run never pulls one, so "
                           "the tool has nothing to run in." % image),
            }
    return {"available": True, "reason": None}


def _image_present(image: str) -> Optional[bool]:
    """True, False, or None when the question cannot be answered here."""
    try:
        import subprocess
        completed = subprocess.run([DOCKER, "image", "inspect", image],
                                   capture_output=True, text=True, timeout=15)
    except (OSError, Exception):  # noqa: BLE001 - a check that cannot run is not a pass
        return None
    if completed.returncode == 0:
        return True
    text = ((completed.stdout or "") + (completed.stderr or "")).lower()
    if "no such image" in text or "unable to find image" in text:
        return False
    return None


WORKER_SWITCH_ENV = "ARSENAL_EXECUTION_WORKER"


def worker_ready() -> bool:
    """Whether an execution worker has answered recently.

    The switch is the machine's own heartbeat, not a flag: `ARSENAL_EXECUTION_WORKER`
    must be on for the app to consider a worker at all, and the heartbeat must be
    fresh for it to believe one is there. A worker that dies stops counting within
    the heartbeat window, and the container tools go back to unavailable on their
    own.
    """
    if (os.environ.get(WORKER_SWITCH_ENV) or "").strip().lower() not in ("on", "1", "true"):
        return False
    try:
        from engine import job_queue
        state = job_queue.from_environment().worker_state()
    except Exception:  # noqa: BLE001 - a queue that cannot be read is not a live worker
        return False
    return bool(state and state.get("fresh"))


def execution_mode(tool_id: Optional[str]) -> Optional[str]:
    """How this tool would run here: 'local', 'worker', or None when it cannot."""
    answer = probe(tool_id)
    if not answer.get("available"):
        return None
    return answer.get("mode") or "local"


def _answer(tool_id: str, requirement: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not requirement:
        return {"available": True, "declared": False, "requirement": None,
                "runtime": None, "reason": None, "mode": "local"}
    runtime = str(requirement.get("runtime") or "").strip()
    if runtime not in RUNTIMES:
        return {"available": False, "declared": True, "requirement": requirement,
                "runtime": runtime,
                "reason": ("this deployment does not know the runtime %r, and a requirement "
                           "it cannot check is not one it can meet." % runtime)}
    if runtime == "container":
        verdict = _container_answer(requirement)
    else:  # pragma: no cover - every runtime in RUNTIMES is handled above
        verdict = {"available": False, "reason": "unhandled runtime %r" % runtime}
    return {"available": bool(verdict["available"]), "declared": True,
            "requirement": requirement, "runtime": runtime,
            "reason": verdict.get("reason"),
            "mode": verdict.get("mode") or ("local" if verdict["available"] else None)}


def probe(tool_id: Optional[str] = None, *, refresh: bool = False) -> Dict[str, Any]:
    """The availability of one tool, or of every declared tool."""
    if refresh:
        _CACHE.clear()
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
