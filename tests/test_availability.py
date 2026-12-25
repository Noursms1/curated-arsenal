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

from engine import availability  # noqa: E402

import app as app_module  # noqa: E402


@pytest.fixture(autouse=True)
def fresh():
    availability.refresh()
    yield
    availability.refresh()


@pytest.fixture
def no_runtime(monkeypatch):
    """A deployment like the published one: no docker client on the PATH."""
    monkeypatch.setattr(availability.shutil, "which", lambda name: None)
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
        assert "container runtime" in answer["reason"], answer


def test_a_tool_with_no_declaration_is_available(no_runtime):
    assert availability.available("apk_surface") is True
    assert availability.marker("apk_surface") is None


def test_a_runtime_present_means_the_deployment_can_run(monkeypatch):
    """The image is the engine's refusal to make, not availability's.

    A daemon with no image is a run that starts and answers `image_absent`, which a
    caller acts on by building the image. Answering "unavailable" here would hide a
    refusal the engine already words better.
    """
    monkeypatch.setattr(availability, "_which", lambda name: "/usr/bin/docker")
    monkeypatch.delenv("ARSENAL_SECURITY_LAB_IMAGE", raising=False)
    availability.refresh()
    answer = availability.probe("security_lab")
    assert answer["available"] is True
    assert answer["mode"] == "local"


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
    assert "no container runtime" in body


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
    assert error["detail"]["reason"] == "tool_unavailable"
    assert error["detail"]["runtime"] == "container"


def test_an_available_tool_is_not_refused_by_the_marker(client, auth, no_runtime):
    """The marker is not a blanket refusal: a tool with no requirement still runs."""
    response = client.post("/api/run_tool/apk_surface",
                           json={"args": ["--help"], "program": "coinbase"},
                           headers=auth)
    assert response.status_code != 409
