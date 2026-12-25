# -*- coding: utf-8 -*-
"""How a run executes here: decided by configuration, then checked by a readiness probe.

A run's mode is part of its identity, not a delivery detail. The same request
must not go inline on one instance and to a worker on another, because the two
answer with different contracts - a result and an immediate failure, or an
acceptance and a wait - and because evidence gathered one way is not evidence
gathered the other way. So the mode is read from configuration
(`EXECUTION_MODE`), never inferred from what this host happens to have
installed, and the probe is demoted to what it can honestly be: a readiness
check that says whether the configured mode can execute right now.

Three things this module refuses to do:

- treat a docker *binary* as a container runtime. A binary does not mean a
  daemon is answering, that the image is at the required digest, or that a
  container can be created with the network policy the run needs. Each of those
  is its own grade, and a missing grade resolves to `local_unavailable`, which
  is a routing failure - not `local`, and not a run result.
- reroute after a run has been accepted. The fallback below happens before
  anything executes, and it is recorded with its reason. Re-executing a started
  run on another path can repeat network requests that already happened.
- let `auto` be production behaviour. It exists for development, where a
  laptop has neither a worker nor, sometimes, a daemon, and it says so where it
  lives. In production the mode is `worker` or `local` and nothing else.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional

MODE_ENV = "EXECUTION_MODE"
ENVIRONMENT_ENV = "ARSENAL_ENV"

WORKER = "worker"
LOCAL = "local"
AUTO = "auto"
LOCAL_UNAVAILABLE = "local_unavailable"
WORKER_UNAVAILABLE = "worker_unavailable"

#: The modes a deployment may be set to. `auto` is not one of them.
MODES = (WORKER, LOCAL)

#: What a local run has to pass before it counts as `local` rather than
#: `local_unavailable`. Ordered: the first missing grade is the reason named.
GRADES = ("binary", "daemon", "image", "can_create")

#: Every reason a resolution can carry. Stable enough for a test to assert and
#: for a run record to be compared across instances.
REASONS = (
    "mode_configured",
    "mode_unset",
    "mode_unknown",
    "mode_not_permitted",
    "local_ready",
    "local_unavailable_binary",
    "local_unavailable_daemon",
    "local_unavailable_image",
    "local_unavailable_can_create",
    "auto_local_ready",
    "auto_fell_back_to_worker",
    "no_container_required",
    "worker_ready",
    "worker_unavailable_secret",
    "worker_unavailable_switch",
    "worker_unavailable_heartbeat",
)

#: How long an `auto` reading may be reused. Only `auto` caches: a fixed mode
#: has nothing to cache, because the answer is configuration plus a probe whose
#: result is stamped on the record.
AUTO_CACHE_SECONDS = 10.0

DOCKER = "docker"
PROBE_TIMEOUT_SECONDS = 5


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _is_development(environ: Dict[str, str]) -> bool:
    """Whether `auto` may be used at all.

    Decided by the deployment's own environment name, not by a debug flag alone:
    a debug flag is something a request can flip in some servers, and this must
    not be.
    """
    named = (environ.get(ENVIRONMENT_ENV) or "").strip().lower()
    if named in ("development", "dev", "local", "test"):
        return True
    return (environ.get("FLASK_DEBUG") or "").strip().lower() in ("1", "true", "yes")


def configured_mode(environ: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """What this deployment says its mode is. Never what this host can do.

    An unset mode is a configuration defect and is reported as one: it is not
    filled in from the host, and it is not guessed from what is installed. The
    caller refuses the run rather than choosing for the deployment.
    """
    env = os.environ if environ is None else environ
    raw = (env.get(MODE_ENV) or "").strip().lower()
    if not raw:
        return {
            "mode": None,
            "state": "unset",
            "raw": None,
            "reason": "mode_unset",
            "detail": ("%s is not set, so this deployment has not said how a run executes. "
                       "The mode is configuration, not a property of the host, so nothing "
                       "here is inferred from what is installed." % MODE_ENV),
        }
    if raw in MODES:
        return {"mode": raw, "state": "set", "raw": raw, "reason": "mode_configured",
                "detail": "%s is %r" % (MODE_ENV, raw)}
    if raw == AUTO:
        if _is_development(env):
            return {"mode": AUTO, "state": "set", "raw": raw, "reason": "mode_configured",
                    "detail": ("%s is 'auto' and this deployment names itself a development "
                               "environment, so the mode may be resolved per run" % MODE_ENV)}
        return {
            "mode": None,
            "state": "not_permitted",
            "raw": raw,
            "reason": "mode_not_permitted",
            "detail": ("%s is 'auto', which is a development mode: it lets the same request "
                       "execute differently on two instances, and that is not acceptable in a "
                       "deployment. Set 'worker' or 'local'." % MODE_ENV),
        }
    return {
        "mode": None,
        "state": "unknown",
        "raw": raw,
        "reason": "mode_unknown",
        "detail": ("%s is %r, which is not one of %s. A mode this build does not know is not "
                   "a mode it can honour." % (MODE_ENV, raw, ", ".join(MODES))),
    }


def _which(name: str) -> Optional[str]:
    return shutil.which(name)


def _run(argv: list, timeout: float = PROBE_TIMEOUT_SECONDS) -> Dict[str, Any]:
    try:
        done = subprocess.run(argv, capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:  # noqa: BLE001 - a probe that cannot run is a missing grade
        return {"ok": False, "detail": "%s: %s" % (type(exc).__name__, exc), "stdout": "", "code": None}
    return {
        "ok": done.returncode == 0,
        "detail": (done.stdout or done.stderr or b"").decode("utf-8", "replace").strip()[:400],
        "stdout": (done.stdout or b"").decode("utf-8", "replace"),
        "code": done.returncode,
    }


def _grade(state: str, detail: str, at: str) -> Dict[str, Any]:
    return {"state": state, "detail": detail, "at": at}


def local_readiness(
    tool_id: Optional[str] = None,
    *,
    requirement: Optional[Dict[str, Any]] = None,
    which: Optional[Callable[[str], Optional[str]]] = None,
    run: Optional[Callable[..., Dict[str, Any]]] = None,
    now: Optional[Callable[[], str]] = None,
) -> Dict[str, Any]:
    """Whether this host can run a container here and now, grade by grade.

    Each grade is separate because each fails differently: a binary with no
    daemon, a daemon with no image, an image that cannot be created with the
    network policy a run needs. A tool that needs no container is
    `not_applicable` for the last three rather than `missing`.
    """
    which = which or _which
    run = run or _run
    stamp = (now or _now)()

    binary = which(DOCKER)
    grades: Dict[str, Any] = {
        "binary": _grade("ok", binary, stamp) if binary else _grade(
            "missing", "no %r on PATH, so no container can start here" % DOCKER, stamp),
    }

    if grades["binary"]["state"] != "ok":
        grades["daemon"] = _grade("missing", "not asked: no binary", stamp)
        grades["image"] = _grade("missing", "not asked: no binary", stamp)
        grades["can_create"] = _grade("missing", "not asked: no binary", stamp)
        return {"ready": False, "missing": "binary", "grades": grades, "at": stamp}

    daemon = run([DOCKER, "version", "--format", "{{.Server.Version}}"])
    grades["daemon"] = _grade(
        "ok", "the daemon answered: %s" % (daemon["detail"] or "no version reported"), stamp
    ) if daemon["ok"] else _grade(
        "missing", "the client is here but no daemon answered: %s" % (daemon["detail"] or "no output"), stamp)

    needs_container = bool(requirement) or tool_id is not None
    image_ref = None
    if requirement:
        image_ref = requirement.get("image") or requirement.get("image_ref")

    if not needs_container:
        grades["image"] = _grade("not_applicable", "this tool declares no container", stamp)
        grades["can_create"] = _grade("not_applicable", "this tool declares no container", stamp)
        return {"ready": grades["daemon"]["state"] == "ok",
                "missing": None if grades["daemon"]["state"] == "ok" else "daemon",
                "grades": grades, "at": stamp}

    if grades["daemon"]["state"] != "ok":
        grades["image"] = _grade("missing", "not asked: no daemon", stamp)
        grades["can_create"] = _grade("missing", "not asked: no daemon", stamp)
        return {"ready": False, "missing": "daemon", "grades": grades, "at": stamp}

    if not image_ref:
        # Nothing here declares which image, so there is no digest to check and
        # no create to attempt. That is a gap in the declaration, and it is said
        # as one rather than passed as ready.
        grades["image"] = _grade("unknown", "no image is declared for this tool", stamp)
        grades["can_create"] = _grade("unknown", "not asked: no image is declared", stamp)
        return {"ready": False, "missing": "image", "grades": grades, "at": stamp}

    inspect = run([DOCKER, "image", "inspect", image_ref, "--format", "{{.Id}}"])
    grades["image"] = _grade("ok", inspect["detail"], stamp) if inspect["ok"] else _grade(
        "missing", "the image %r is not here: %s" % (image_ref, inspect["detail"] or "no output"), stamp)
    if grades["image"]["state"] != "ok":
        grades["can_create"] = _grade("missing", "not asked: no image", stamp)
        return {"ready": False, "missing": "image", "grades": grades, "at": stamp}

    create = run([DOCKER, "create", "--network", "none", "--entrypoint", "/bin/true", image_ref])
    grades["can_create"] = _grade("ok", "a container was created and removed", stamp) if create["ok"] else _grade(
        "missing", "a container could not be created: %s" % (create["detail"] or "no output"), stamp)
    if create["ok"]:
        container = (create.get("stdout") or "").strip().splitlines()[-1:] or [""]
        run([DOCKER, "rm", "-f", container[0]]) if container[0] else None
    return {"ready": grades["can_create"]["state"] == "ok",
            "missing": None if grades["can_create"]["state"] == "ok" else "can_create",
            "grades": grades, "at": stamp}


_CACHE: Dict[str, Dict[str, Any]] = {}
_CACHE_LOCK = threading.Lock()
_REFRESHING = threading.Event()


def invalidate(tool_id: Optional[str] = None) -> None:
    """Forget a cached `auto` reading, or every one.

    Called when a run fails in a way that contradicts the cache (`image_absent`,
    an enqueue that did not happen). A cache that survives a contradiction is a
    cache that keeps saying something untrue.
    """
    with _CACHE_LOCK:
        if tool_id is None:
            _CACHE.clear()
        else:
            _CACHE.pop(str(tool_id), None)


def _cached_readiness(tool_id: Optional[str], read: Callable[[], Dict[str, Any]]) -> Dict[str, Any]:
    """A ten-second reading, refreshed by one caller at a time.

    Single-flight: a burst of requests arriving on a cold cache must not become a
    burst of `docker create` calls. The first caller probes; the rest wait for
    its answer, then read the cache it filled.
    """
    key = str(tool_id)
    with _CACHE_LOCK:
        entry = _CACHE.get(key)
        if entry and (time.monotonic() - entry["at_monotonic"]) < AUTO_CACHE_SECONDS:
            return dict(entry["readiness"])
    if _REFRESHING.is_set():
        for _ in range(int(AUTO_CACHE_SECONDS * 100)):
            time.sleep(0.01)
            with _CACHE_LOCK:
                entry = _CACHE.get(key)
                if entry and (time.monotonic() - entry["at_monotonic"]) < AUTO_CACHE_SECONDS:
                    return dict(entry["readiness"])
        return read()
    _REFRESHING.set()
    try:
        readiness = read()
        with _CACHE_LOCK:
            _CACHE[key] = {"at_monotonic": time.monotonic(), "readiness": readiness}
        return dict(readiness)
    finally:
        _REFRESHING.clear()


SECRET_ENV = "ARSENAL_WORKER_SECRET"
WORKER_SWITCH_ENV = "ARSENAL_EXECUTION_WORKER"

#: A secret has to be a secret. Sixteen random bytes in hex is 32 characters; a
#: value shorter than that, or one of the placeholders a deployment leaves behind
#: while it is being set up, is not a channel - it is the appearance of one.
MIN_SECRET_LENGTH = 32
PLACEHOLDER_SECRETS = ("changeme", "change-me", "secret", "test", "password",
                       "example", "placeholder", "todo", "xxx")


def secret_strength(value: Optional[str]) -> Dict[str, Any]:
    """Whether the channel secret is a secret, not merely present.

    An existence check passes `secret`, `changeme` and a value someone typed to
    clear a startup warning. Each of those makes the channel forgeable by anyone
    who reads the deployment's notes, so the check is on strength and on the
    placeholders a half-configured deployment leaves behind.
    """
    raw = (value or "").strip()
    if not raw:
        return {"ok": False, "reason": "absent", "detail": "%s is not set" % SECRET_ENV}
    lowered = raw.lower()
    for placeholder in PLACEHOLDER_SECRETS:
        if lowered == placeholder or lowered.startswith(placeholder + "-") or lowered.startswith(placeholder + "_"):
            return {"ok": False, "reason": "placeholder",
                    "detail": "%s is a placeholder, not a secret" % SECRET_ENV}
    if len(raw) < MIN_SECRET_LENGTH:
        return {"ok": False, "reason": "short",
                "detail": ("%s is %d characters; a secret that guards the worker channel "
                           "needs at least %d" % (SECRET_ENV, len(raw), MIN_SECRET_LENGTH))}
    if len(set(raw)) < 8:
        return {"ok": False, "reason": "low_entropy",
                "detail": "%s uses fewer than eight distinct characters" % SECRET_ENV}
    return {"ok": True, "reason": None, "detail": "the secret is set and is not a placeholder"}


def _worker_heartbeat() -> Dict[str, Any]:
    """What the queue says about the last worker that answered."""
    try:
        from engine import job_queue
        return dict(job_queue.from_environment().worker_state() or {})
    except Exception:  # noqa: BLE001 - a queue that cannot be read is not a live worker
        return {}


def worker_readiness(*, environ: Optional[Dict[str, str]] = None,
                     heartbeat_fn: Optional[Callable[[], Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Whether a worker could take a job right now: a real secret, the switch, a heartbeat.

    This is the worker side of readiness. It is asked only when the mode is
    `worker`, and it answers whether that mode can execute - not whether it is the
    mode, which configuration already said.
    """
    env = os.environ if environ is None else environ
    stamp = _now()
    strength = secret_strength(env.get(SECRET_ENV))
    if not strength["ok"]:
        return {"ready": False, "missing": "secret", "reason": strength["reason"],
                "detail": strength["detail"], "at": stamp}
    switch = (env.get(WORKER_SWITCH_ENV) or "").strip().lower()
    if switch not in ("on", "1", "true"):
        return {"ready": False, "missing": "switch",
                "detail": "%s is not on, so no worker is expected" % WORKER_SWITCH_ENV, "at": stamp}
    state = (heartbeat_fn or _worker_heartbeat)()
    age = state.get("age_seconds")
    fresh = bool(state.get("fresh"))
    detail = ("the last worker heartbeat was %s seconds ago%s"
              % (age if age is not None else "no recorded", "" if fresh else " and is stale"))
    return {"ready": fresh, "missing": None if fresh else "heartbeat", "detail": detail,
            "worker_id": state.get("worker_id"), "heartbeat_age_seconds": age,
            "heartbeat_at": state.get("at") or state.get("updated_at"), "at": stamp}


def resolve(
    tool_id: Optional[str] = None,
    *,
    environ: Optional[Dict[str, str]] = None,
    requirement: Optional[Dict[str, Any]] = None,
    readiness_fn: Optional[Callable[[], Dict[str, Any]]] = None,
    worker_ready_fn: Optional[Callable[[], Dict[str, Any]]] = None,
    allow_fallback: bool = True,
) -> Dict[str, Any]:
    """The mode this run will take, and why.

    `resolved` is one of `local`, `worker`, `local_unavailable`, or None when the
    deployment has not said. `required` is what configuration said. The two
    differ only through the fallback below, which happens before a run is
    accepted and is recorded with its reason.
    """
    config = configured_mode(environ)
    resolved: Dict[str, Any] = {
        "required": config["mode"],
        "required_state": config["state"],
        "required_raw": config["raw"],
        "resolved": None,
        "reason": config["reason"],
        "detail": config["detail"],
        "fallback": None,
        "probe": None,
        "at": _now(),
    }
    if config["state"] != "set":
        return resolved

    if config["mode"] == WORKER:
        readiness = worker_readiness(environ=environ, heartbeat_fn=worker_ready_fn)
        resolved["probe"] = readiness
        if readiness.get("ready"):
            resolved["resolved"] = WORKER
            resolved["reason"] = "worker_ready"
        else:
            resolved["resolved"] = WORKER_UNAVAILABLE
            resolved["reason"] = "worker_unavailable_%s" % (readiness.get("missing") or "heartbeat")
            resolved["detail"] = readiness.get("detail")
        return resolved

    read = readiness_fn or (lambda: local_readiness(tool_id, requirement=requirement))
    readiness = _cached_readiness(tool_id, read) if config["mode"] == AUTO else read()
    resolved["probe"] = readiness

    if readiness.get("ready"):
        resolved["resolved"] = LOCAL
        resolved["reason"] = "auto_local_ready" if config["mode"] == AUTO else "local_ready"
        return resolved

    missing = readiness.get("missing") or "can_create"
    if config["mode"] == AUTO and allow_fallback:
        resolved["resolved"] = WORKER
        resolved["reason"] = "auto_fell_back_to_worker"
        resolved["fallback"] = {
            "from": LOCAL_UNAVAILABLE,
            "to": WORKER,
            "grade": missing,
            "why": ("the development 'auto' mode found this host unready to run a container "
                    "(%s) before the run was accepted, so the run was handed to a worker "
                    "instead" % missing),
            "accepted": False,
        }
        return resolved

    resolved["resolved"] = LOCAL_UNAVAILABLE
    resolved["reason"] = "local_unavailable_%s" % missing
    return resolved


def no_container_required() -> Dict[str, Any]:
    """The resolution for a tool that needs no container.

    The mode decides where a container runs; it does not decide whether a tool
    that needs none may run. Such a tool runs in the app process on any
    deployment, so its resolution says so rather than borrowing the deployment's
    mode and pretending the question was asked.
    """
    return {
        "required": None,
        "required_state": "not_applicable",
        "required_raw": None,
        "resolved": LOCAL,
        "reason": "no_container_required",
        "detail": "this tool needs no container, so it runs in the app process",
        "fallback": None,
        "probe": None,
        "at": _now(),
    }


def _nodename() -> Optional[str]:
    """The kernel's hostname, without opening anything."""
    try:
        return os.uname().nodename or None
    except AttributeError:  # pragma: no cover - non-POSIX
        return None


def instance_identity(environ: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Which instance made the decision, and which build it was running.

    Two records of the same request are only comparable if they say which
    instance answered and what it was built from.
    """
    env = os.environ if environ is None else environ
    return {
        # No socket here, on purpose: this module names the instance, it does not
        # reach for one, and the tree's rule is that a module opening a connection
        # is a decided site. The hostname comes from the environment or the kernel.
        "instance": (env.get("VERCEL_DEPLOYMENT_ID") or env.get("HOSTNAME")
                     or _nodename() or "unknown"),
        "build": (env.get("ARSENAL_BUILD") or env.get("VERCEL_GIT_COMMIT_SHA") or "unknown"),
        "environment": (env.get(ENVIRONMENT_ENV) or "unknown"),
        "pid": os.getpid(),
    }


def routing_record(resolution: Dict[str, Any], *,
                   executed_mode: Optional[str] = None,
                   executed_port: Optional[str] = None,
                   idempotency_key: Optional[str] = None,
                   environ: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """The whole routing decision, as the run record carries it.

    `executed_mode` and `executed_port` are filled by whoever runs the thing: the
    decision says what should happen, this says what did. A record without both
    cannot answer whether the run took the path it was routed to.
    """
    record = dict(resolution)
    record["instance_identity"] = instance_identity(environ)
    record["executed"] = {
        "mode": executed_mode if executed_mode is not None else resolution.get("resolved"),
        "port": executed_port,
    }
    if idempotency_key:
        record["idempotency_key"] = idempotency_key
    return record


def idempotency_key(*parts: Any) -> str:
    """One key across both paths, so a client retry does not make two runs.

    The key names the work, not the route: caller, tool, argv and the package
    hash. A retry that arrives on the other path is the same key, which is what
    makes "was this already accepted" answerable.
    """
    payload = json.dumps(parts, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()
