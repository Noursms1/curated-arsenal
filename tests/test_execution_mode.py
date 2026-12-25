# -*- coding: utf-8 -*-
"""The execution mode is decided by configuration, and the probe only checks it.

What is proved here: the mode a deployment is set to is the mode a run takes,
whatever the host has installed; a host that cannot run a container resolves to
`local_unavailable` and never to `local`; `auto` is refused outside development;
the fallback to a worker happens before acceptance and is recorded; and the
record carries enough to compare two instances' decisions for the same request.
"""
from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine import execution_mode as em  # noqa: E402


def _grades(binary="ok", daemon="ok", image="ok", can_create="ok"):
    stamp = "2026-12-25T00:00:00.000Z"
    return {name: {"state": state, "detail": "", "at": stamp}
            for name, state in (("binary", binary), ("daemon", daemon),
                                ("image", image), ("can_create", can_create))}


def _readiness(*, ready, missing=None, grades=None):
    return {"ready": ready, "missing": missing, "grades": grades or _grades(), "at": "2026-12-25T00:00:00.000Z"}


def _ready():
    return _readiness(ready=True)


def _unready(grade):
    return _readiness(ready=False, missing=grade)


# ------------------------------------------------------------------ the mode
WORKER_ENV = {"EXECUTION_MODE": "worker", "ARSENAL_EXECUTION_WORKER": "on",
              "ARSENAL_WORKER_SECRET": "0123456789abcdef0123456789abcdef"}


def _beat(fresh=True, age=3):
    return {"fresh": fresh, "age_seconds": age, "worker_id": "w1", "at": "2026-12-25T00:00:00.000Z"}


def test_the_mode_is_what_configuration_says_not_what_the_host_can_do():
    """A host that could run inline does not get to run inline for a worker deployment."""
    resolved = em.resolve("security_lab_deep", environ=WORKER_ENV,
                          readiness_fn=_ready, worker_ready_fn=lambda: _beat())
    assert resolved["required"] == "worker"
    assert resolved["resolved"] == "worker"
    assert resolved["reason"] == "worker_ready"
    assert "grades" not in (resolved["probe"] or {}), (
        "a worker deployment was probed for a local runtime it will not use")


def test_a_worker_deployment_with_no_live_worker_is_worker_unavailable():
    resolved = em.resolve("security_lab_deep", environ=WORKER_ENV,
                          worker_ready_fn=lambda: _beat(fresh=False, age=400))
    assert resolved["resolved"] == "worker_unavailable"
    assert resolved["reason"] == "worker_unavailable_heartbeat"
    assert resolved["probe"]["heartbeat_age_seconds"] == 400


def test_a_secret_that_is_a_placeholder_is_not_a_channel():
    """Existence is not strength: this is the check that used to pass on 'changeme'."""
    for value, why in (("", "absent"), ("short-secret", "short"),
                       ("changeme", "placeholder"), ("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "low_entropy")):
        strength = em.secret_strength(value)
        assert strength["ok"] is False, value
        assert strength["reason"] == why, (value, strength)
    assert em.secret_strength("0123456789abcdef0123456789abcdef")["ok"] is True


def test_a_local_deployment_that_cannot_run_a_container_says_local_unavailable():
    resolved = em.resolve("security_lab_deep", environ={"EXECUTION_MODE": "local"},
                          readiness_fn=lambda: _unready("daemon"))
    assert resolved["required"] == "local"
    assert resolved["resolved"] == "local_unavailable", (
        "a missing grade resolved to local, which is the defect this module exists to remove")
    assert resolved["reason"] == "local_unavailable_daemon"


def test_an_unset_mode_is_a_defect_and_is_not_filled_in_from_the_host():
    resolved = em.resolve("security_lab_deep", environ={}, readiness_fn=_ready)
    assert resolved["required"] is None
    assert resolved["resolved"] is None
    assert resolved["reason"] == "mode_unset"
    assert resolved["probe"] is None


def test_a_mode_this_build_does_not_know_is_refused_by_name():
    resolved = em.resolve(environ={"EXECUTION_MODE": "serverless"})
    assert resolved["resolved"] is None
    assert resolved["reason"] == "mode_unknown"


def test_auto_is_a_development_mode_and_is_refused_in_a_deployment():
    resolved = em.resolve("security_lab_deep",
                          environ={"EXECUTION_MODE": "auto", "ARSENAL_ENV": "production"},
                          readiness_fn=_ready)
    assert resolved["resolved"] is None
    assert resolved["reason"] == "mode_not_permitted"


# --------------------------------------------------------------- the grades
def test_a_binary_with_no_daemon_is_not_local():
    """A docker binary is not a runtime: this is the failure that read as a run result."""
    calls = []

    def run(argv, timeout=em.PROBE_TIMEOUT_SECONDS):
        calls.append(argv)
        return {"ok": False, "detail": "Cannot connect to the Docker daemon", "stdout": "", "code": 1}

    readiness = em.local_readiness("security_lab_deep", which=lambda name: "/usr/bin/docker", run=run)
    assert readiness["ready"] is False
    assert readiness["missing"] == "daemon"
    assert readiness["grades"]["binary"]["state"] == "ok"
    assert readiness["grades"]["daemon"]["state"] == "missing"
    assert readiness["grades"]["image"]["state"] == "missing"


def test_a_daemon_with_no_image_is_not_local():
    def run(argv, timeout=em.PROBE_TIMEOUT_SECONDS):
        if argv[1] == "version":
            return {"ok": True, "detail": "24.0.7", "stdout": "24.0.7\n", "code": 0}
        return {"ok": False, "detail": "No such image", "stdout": "", "code": 1}

    readiness = em.local_readiness("security_lab_deep",
                                   requirement={"image": "curated-arsenal/security-lab:1"},
                                   which=lambda name: "/usr/bin/docker", run=run)
    assert readiness["missing"] == "image"
    assert readiness["grades"]["daemon"]["state"] == "ok"


def test_an_image_that_cannot_be_created_is_not_local():
    """The last grade: the image is here, and a container cannot be made from it."""
    def run(argv, timeout=em.PROBE_TIMEOUT_SECONDS):
        if argv[1] == "version":
            return {"ok": True, "detail": "24.0.7", "stdout": "24.0.7\n", "code": 0}
        if argv[1] == "image":
            return {"ok": True, "detail": "sha256:abc", "stdout": "sha256:abc\n", "code": 0}
        if argv[1] == "create":
            return {"ok": False, "detail": "network none is not permitted", "stdout": "", "code": 1}
        return {"ok": True, "detail": "", "stdout": "", "code": 0}

    readiness = em.local_readiness("security_lab_deep",
                                   requirement={"image": "curated-arsenal/security-lab:1"},
                                   which=lambda name: "/usr/bin/docker", run=run)
    assert readiness["missing"] == "can_create"
    assert readiness["grades"]["image"]["state"] == "ok"


def test_a_created_container_is_removed_again():
    seen = []

    def run(argv, timeout=em.PROBE_TIMEOUT_SECONDS):
        seen.append(argv)
        if argv[1] == "version":
            return {"ok": True, "detail": "24.0.7", "stdout": "24.0.7\n", "code": 0}
        if argv[1] == "image":
            return {"ok": True, "detail": "sha256:abc", "stdout": "sha256:abc\n", "code": 0}
        if argv[1] == "create":
            return {"ok": True, "detail": "", "stdout": "c0ffee\n", "code": 0}
        return {"ok": True, "detail": "", "stdout": "", "code": 0}

    readiness = em.local_readiness("security_lab_deep",
                                   requirement={"image": "curated-arsenal/security-lab:1"},
                                   which=lambda name: "/usr/bin/docker", run=run)
    assert readiness["ready"] is True
    assert any(argv[:2] == ["docker", "rm"] and "c0ffee" in argv for argv in seen), (
        "the probe created a container and left it behind")


def test_a_tool_that_declares_no_image_is_not_passed_as_ready():
    def run(argv, timeout=em.PROBE_TIMEOUT_SECONDS):
        return {"ok": True, "detail": "24.0.7", "stdout": "24.0.7\n", "code": 0}

    readiness = em.local_readiness("security_lab_deep", which=lambda name: "/usr/bin/docker", run=run)
    assert readiness["ready"] is False
    assert readiness["missing"] == "image"
    assert readiness["grades"]["image"]["state"] == "unknown"


# ----------------------------------------------------------------- the cache
def test_auto_reads_once_within_ten_seconds_and_again_after_invalidation():
    em.invalidate()
    calls = []

    def read():
        calls.append(1)
        return _unready("daemon")

    env = {"EXECUTION_MODE": "auto", "ARSENAL_ENV": "development"}
    first = em.resolve("security_lab_deep", environ=env, readiness_fn=read)
    second = em.resolve("security_lab_deep", environ=env, readiness_fn=read)
    assert first["resolved"] == second["resolved"] == "worker"
    assert len(calls) == 1, "auto probed twice inside its ten-second window"
    em.invalidate("security_lab_deep")
    em.resolve("security_lab_deep", environ=env, readiness_fn=read)
    assert len(calls) == 2, "an invalidated reading was not re-read"


def test_a_fixed_mode_is_never_cached():
    """A fixed mode has nothing to cache, so it cannot serve a past reading."""
    em.invalidate()
    calls = []

    def read():
        calls.append(1)
        return _ready()

    env = {"EXECUTION_MODE": "local"}
    em.resolve("security_lab_deep", environ=env, readiness_fn=read)
    em.resolve("security_lab_deep", environ=env, readiness_fn=read)
    assert len(calls) == 2


# -------------------------------------------------------------- the fallback
def test_the_fallback_to_a_worker_is_recorded_and_before_acceptance():
    em.invalidate()
    resolved = em.resolve("security_lab_deep",
                          environ={"EXECUTION_MODE": "auto", "ARSENAL_ENV": "development"},
                          readiness_fn=lambda: _unready("daemon"))
    assert resolved["resolved"] == "worker"
    assert resolved["reason"] == "auto_fell_back_to_worker"
    assert resolved["fallback"]["grade"] == "daemon"
    assert resolved["fallback"]["accepted"] is False, (
        "the fallback claims a run had already been accepted, which is when rerouting is forbidden")


def test_the_fallback_can_be_forbidden():
    em.invalidate()
    resolved = em.resolve("security_lab_deep",
                          environ={"EXECUTION_MODE": "auto", "ARSENAL_ENV": "development"},
                          readiness_fn=lambda: _unready("daemon"), allow_fallback=False)
    assert resolved["resolved"] == "local_unavailable"


# ---------------------------------------------------------------- the record
def test_the_routing_record_says_who_decided_and_what_ran():
    resolved = em.resolve("security_lab_deep", environ={"EXECUTION_MODE": "local"}, readiness_fn=_ready)
    record = em.routing_record(resolved, executed_mode="local", executed_port="runner",
                               idempotency_key="k1",
                               environ={"EXECUTION_MODE": "local", "ARSENAL_BUILD": "abc123",
                                        "ARSENAL_ENV": "production", "VERCEL_DEPLOYMENT_ID": "dpl-1"})
    assert record["required"] == "local"
    assert record["resolved"] == "local"
    assert record["reason"] == "local_ready"
    assert record["probe"]["grades"]["daemon"]["state"] == "ok"
    assert record["instance_identity"]["instance"] == "dpl-1"
    assert record["instance_identity"]["build"] == "abc123"
    assert record["executed"] == {"mode": "local", "port": "runner"}
    assert record["idempotency_key"] == "k1"


def test_the_idempotency_key_names_the_work_not_the_route():
    a = em.idempotency_key("key-1", "security_lab_deep", ["--apk", "x.apk"], "sha256:aa")
    b = em.idempotency_key("key-1", "security_lab_deep", ["--apk", "x.apk"], "sha256:aa")
    c = em.idempotency_key("key-1", "security_lab_deep", ["--apk", "y.apk"], "sha256:aa")
    assert a == b
    assert a != c
    assert "local" not in a and "worker" not in a


def test_every_reason_a_resolution_can_carry_is_a_named_one():
    seen = set()
    cases = [
        (dict(WORKER_ENV), _ready),
        ({"EXECUTION_MODE": "local"}, _ready),
        ({"EXECUTION_MODE": "local"}, lambda: _unready("binary")),
        ({"EXECUTION_MODE": "local"}, lambda: _unready("daemon")),
        ({"EXECUTION_MODE": "local"}, lambda: _unready("image")),
        ({"EXECUTION_MODE": "local"}, lambda: _unready("can_create")),
        ({}, _ready),
        ({"EXECUTION_MODE": "nonsense"}, _ready),
        ({"EXECUTION_MODE": "auto", "ARSENAL_ENV": "production"}, _ready),
        ({"EXECUTION_MODE": "auto", "ARSENAL_ENV": "development"}, _ready),
        ({"EXECUTION_MODE": "auto", "ARSENAL_ENV": "development"}, lambda: _unready("daemon")),
    ]
    for environ, readiness in cases:
        em.invalidate()
        seen.add(em.resolve("security_lab_deep", environ=environ, readiness_fn=readiness)["reason"])
    assert seen <= set(em.REASONS), seen - set(em.REASONS)
    assert {"mode_unset", "mode_unknown", "mode_not_permitted", "local_ready",
            "local_unavailable_daemon", "auto_fell_back_to_worker"} <= seen
