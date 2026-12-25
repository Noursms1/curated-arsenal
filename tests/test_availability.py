# -*- coding: utf-8 -*-
"""A tool this deployment cannot run says so before a run, not after it.

The decision this file holds to: a declared tool that does not work in the product
is an incomplete declaration. There are two honest ways to fix one - build the
worker that runs it, or mark it unavailable where a person can see it. Until a
worker exists, the second is the only one available, and this is what it has to
do: the declaration names the tool, the deployment answers, the listing carries
the answer, the page shows it, and the run is refused before a package is read.
"""
from __future__ import annotations

import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine import availability, execution_mode as em  # noqa: E402

import app as app_module  # noqa: E402


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    """A local deployment, because the mode is configuration and not a discovery.

    The mode used to be read off the host, so these tests could leave it unset and
    let the machine decide. It is set here so what the file measures is the marker
    and the refusal, not the runner it happens to run on.
    """
    monkeypatch.setenv("EXECUTION_MODE", "local")
    monkeypatch.delenv("ARSENAL_ENV", raising=False)
    availability.refresh()
    yield
    availability.refresh()


@pytest.fixture
def no_runtime(monkeypatch):
    """A deployment like the published one: no docker client on the PATH."""
    monkeypatch.setattr(em, "_which", lambda name: None)
    availability.refresh()
    return None


@pytest.fixture
def ready_runtime(monkeypatch):
    """A host that passes every grade: client, daemon, image, and a container made."""
    monkeypatch.setattr(em, "_which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(em, "_run", lambda argv, timeout=None: {
        "ok": True, "detail": "sha256:abc", "stdout": "sha256:abc\n", "code": 0})
    availability.refresh()
    return None


def test_every_declared_tool_is_a_tool_in_the_registry():
    with app_module.app.app_context():
        registry_ids = {tool.get("id")
                        for tool in app_module.registry().public_tools(include_deprecated=True)}
    for tool_id in availability.declared_tools():
        assert tool_id in registry_ids, tool_id


def test_every_tool_that_needs_the_container_engine_is_declared():
    """A new container tool cannot arrive without a requirement beside it."""
    scripts = os.path.join(ROOT, "data", "scripts")
    declared = set(availability.declared_tools())
    for name in os.listdir(scripts):
        if not name.endswith(".py"):
            continue
        text = open(os.path.join(scripts, name), encoding="utf-8", errors="replace").read()
        if "engine import security_lab" in text or "engine.security_lab" in text:
            tool_id = name[:-3]
            assert tool_id in declared, (
                "%s runs the container engine and has no requirement declared in "
                "config/tool_requirements.json" % tool_id)


def test_a_declaration_names_a_runtime_the_engine_knows():
    for tool_id, row in availability.declared_tools().items():
        assert row.get("runtime") in availability.RUNTIMES, tool_id
        assert row.get("why"), tool_id


def test_with_no_runtime_the_container_tools_are_unavailable(no_runtime):
    for tool_id in availability.declared_tools():
        answer = availability.probe(tool_id)
        assert answer["available"] is False, tool_id
        assert "cannot execute here" in answer["reason"], answer
        assert answer["reason_code"] == "local_unavailable_binary", answer


def test_a_tool_with_no_declaration_is_available(no_runtime):
    assert availability.available("apk_surface") is True
    assert availability.marker("apk_surface") is None


def test_a_host_that_passes_every_grade_is_available(ready_runtime):
    answer = availability.probe("security_lab")
    assert answer["available"] is True
    assert answer["resolved"] == "local"
    assert answer["reason_code"] == "local_ready"


def test_a_daemon_with_no_image_is_unavailable_and_names_the_image(monkeypatch):
    """The image is a grade now, not the engine's refusal to make.

    This reverses what this file used to assert. A daemon with no image used to be
    "available", on the argument that `image_absent` is a run result a caller can
    act on. It is not a run result: nothing ran. A deployment that cannot execute
    says so before the run, and the sentence names the image it is missing.
    """
    monkeypatch.setattr(em, "_which", lambda name: "/usr/bin/docker")

    def run(argv, timeout=None):
        if argv[1] == "version":
            return {"ok": True, "detail": "24.0.7", "stdout": "24.0.7\n", "code": 0}
        return {"ok": False, "detail": "No such image", "stdout": "", "code": 1}

    monkeypatch.setattr(em, "_run", run)
    availability.refresh()
    answer = availability.probe("security_lab")
    assert answer["available"] is False
    assert answer["reason_code"] == "local_unavailable_image"
    assert "curated-arsenal/security-lab:1" in answer["reason"]


def test_the_listing_carries_the_marker(client, auth, no_runtime):
    response = client.get("/api/tools", headers=auth)
    assert response.status_code == 200
    listing = {row["tool_id"]: row for row in response.get_json()["result"]["tools"]}
    for tool_id in availability.declared_tools():
        assert listing[tool_id]["available"] is False, tool_id
        assert listing[tool_id]["unavailable_reason"], tool_id
    assert listing["apk_surface"]["available"] is True


def test_the_tool_page_says_it_before_a_run(client, auth, no_runtime):
    page = client.get("/tool/security_lab")
    assert page.status_code == 200
    body = page.get_data(as_text=True)
    assert "Unavailable on this deployment" in body
    assert "cannot execute here" in body


def test_the_run_is_refused_before_a_package_is_read(client, auth, no_runtime):
    import io
    blob = b"PK\x03\x04" + b"\x00" * 32
    form = {"args": json.dumps(["--reader", "strings", "--file",
                                app_module.PACKAGE_FIELD]),
            "program": "coinbase"}
    body = dict(form)
    body["file"] = (io.BytesIO(blob), "package.apk")
    response = client.post("/api/run_tool/security_lab", data=body, headers=auth,
                           content_type="multipart/form-data")
    assert response.status_code == 409, response.get_data(as_text=True)
    error = response.get_json()["error"]
    assert error["code"] == "tool_unavailable"
    assert error["detail"]["reason"] == "local_unavailable_binary"
    assert error["detail"]["missing"] == "binary"
    assert error["detail"]["runtime"] == "container"


def test_an_available_tool_is_not_refused_by_the_marker(client, auth, no_runtime):
    """The marker is not a blanket refusal: a tool with no requirement still runs."""
    response = client.post("/api/run_tool/apk_surface",
                           json={"args": ["--help"], "program": "coinbase"},
                           headers=auth)
    assert response.status_code != 409
