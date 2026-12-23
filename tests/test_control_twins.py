# -*- coding: utf-8 -*-
"""Every control that has two sides, and the twins that were missing.

A positive fixture proves a check can fire. The twin is the same question with
the condition absent, and it is the only side a false-positive rate can be
measured from. These tests cover the twins added for the checks that had one side
only, and the two reasons a twin can be worthless: it is not a second target, or
it never reaches the tool.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

import pytest

import re_fixtures  # noqa: E402
from engine import controls, runner  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# The checks whose control was one-sided: a positive fixture and no twin, plus
# the batch that had no control at all and now has both sides.
FORMERLY_ONE_SIDED = (
    "gql_assessor",
    "ssrf_fetch_probe",
    "cloud_metadata_ssrf_tester_aws_gcp_azure",
    "url_extractor",
    "multi_decoder_v2",
    "taint_flow",
    "apk_surface",
    "dex_code",
    # The batch that had no control: a fixture and a twin each.
    "bypass_403",
    "integer_overflow_v62",
    "smart_contract_scanner_reentrancy_intege",
    "file_signature_verifier",
)


def _run(tool_id, target, timeout=90):
    """One control sample, through the same runner the benchmark uses."""
    script = os.path.join(ROOT, "data", "scripts", "%s.py" % tool_id)
    argv = controls.SPECIAL_ARGV.get(tool_id)
    argv = argv(target) if callable(argv) else [target]
    run = runner.run_tool(script, argv, timeout=timeout)
    text = (run.get("stdout") or "").strip()
    payload = json.loads(text) if text else {}
    marker = controls.marker_for(tool_id)
    fired = bool(payload.get("findings")) or bool(marker and marker in text)
    return {"fired": fired, "status": payload.get("status")}


def test_every_twin_belongs_to_a_check_that_has_a_positive_control():
    for tool_id in list(controls.NEGATIVE_TWINS) + list(controls.NEGATIVE_HOSTS):
        assert controls.url_for(tool_id) is not None, (
            "%s has a negative twin and no positive control, so the twin has nothing "
            "to be the other side of" % tool_id
        )


def test_every_positive_control_now_has_a_twin():
    """A positive control with no twin measures half of what it could."""
    missing = [tool_id for tool_id in controls.CONTROLS
               if not controls.negatives_for(tool_id)]
    assert missing == [], missing


def test_the_former_one_sided_checks_now_have_two_sides():
    for tool_id in FORMERLY_ONE_SIDED:
        assert controls.negatives_for(tool_id), "%s still has one side only" % tool_id


@pytest.mark.parametrize("tool_id", FORMERLY_ONE_SIDED)
def test_both_sides_behave(tool_id):
    """The check fires on its control and stays silent on the same question without it."""
    positive = _run(tool_id, controls.url_for(tool_id))
    assert positive["fired"] is True, (tool_id, positive)
    for twin in controls.negatives_for(tool_id):
        negative = _run(tool_id, twin)
        assert negative["status"] != "not_checked", (tool_id, twin, negative)
        assert negative["fired"] is False, (tool_id, twin, negative)


def test_a_twin_is_not_the_positive_target_again():
    for tool_id in FORMERLY_ONE_SIDED:
        positive = controls.url_for(tool_id)
        for twin in controls.negatives_for(tool_id):
            assert twin != positive, (tool_id, twin)


def test_a_fixture_control_is_a_path_inside_the_runner_sandbox():
    """The runner refuses an argv path outside its sandbox, so a fixture must be inside it.

    This is the failure the url_extractor control carried: the fixture was written
    to the system temp directory, the runner refused the path, and the benchmark
    recorded a test run failure rather than a measurement.
    """
    sandbox = os.path.realpath(runner.work_dir())
    for tool_id in ("url_extractor", "taint_flow", "apk_surface", "dex_code"):
        for target in [controls.url_for(tool_id)] + controls.negatives_for(tool_id):
            if target.startswith("http"):
                continue
            assert os.path.realpath(target).startswith(sandbox), (tool_id, target)


def test_a_negative_fixture_is_a_different_file_from_the_positive_one():
    for tool_id in ("url_extractor", "taint_flow", "apk_surface", "dex_code"):
        positive = controls.url_for(tool_id)
        for twin in controls.negatives_for(tool_id):
            if twin.startswith("http"):
                continue
            assert os.path.realpath(twin) != os.path.realpath(positive)
            with open(twin, "rb") as left, open(positive, "rb") as right:
                assert left.read() != right.read(), (tool_id, twin)


def test_the_clean_host_serves_nothing_but_the_typename_probe():
    """The negative host answers 404 to everything, except the probe that finds an endpoint.

    Without that one answer an introspection check reports `cannot_determine`, which
    is not a negative: the check never ran, so its silence would measure nothing.
    """
    base = controls.clean_url("/")
    with pytest.raises(urllib.error.HTTPError) as caught:
        urllib.request.urlopen(base + "graphql", timeout=5)
    assert caught.value.code == 404

    request = urllib.request.Request(
        base + "graphql", data=json.dumps({"query": "{ __typename }"}).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(request, timeout=5) as answer:
        payload = json.loads(answer.read().decode())
    assert payload == {"data": {"__typename": "Query"}}
    assert "__schema" not in json.dumps(payload)


def test_the_committed_clean_containers_are_what_their_builder_writes():
    """A committed fixture that drifts from its builder measures the wrong file."""
    with open(os.path.join(ROOT, "tests", "fixtures", "apk_surface", "clean.apk"), "rb") as handle:
        assert handle.read() == re_fixtures.build_clean_container()
    clean, truth = re_fixtures.build_apk(planted=False)
    assert truth["planted"] == {}
    with open(os.path.join(ROOT, "tests", "fixtures", "dex_code", "clean.apk"), "rb") as handle:
        assert handle.read() == clean
