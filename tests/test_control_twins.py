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
    # The same judgement the control and the benchmark use, so this test cannot
    # disagree with them about what "fired" means for a tool that returns a list.
    verdict = controls.judge(tool_id, text)
    return {"fired": verdict["found"], "status": payload.get("status")}


def test_every_twin_belongs_to_a_check_that_has_a_positive_control():
    for tool_id in list(controls.NEGATIVE_TWINS) + list(controls.NEGATIVE_HOSTS):
        assert controls.url_for(tool_id) is not None, (
            "%s has a negative twin and no positive control, so the twin has nothing "
            "to be the other side of" % tool_id
        )


REQUIREMENTS = os.path.join(ROOT, "config", "tool_requirements.json")

# A control whose tool cannot run without a container cannot have a host-side twin:
# the twin would refuse with no_container_runtime, and a test that accepted that
# refusal would pass on a tool that never worked. So the rule is a category, not an
# exemption by name - a container tool is proven two-sided in the image job, and the
# two sides are named here. Remove either name and this test goes red.
IMAGE_JOB_PROOFS = {
    "security_lab_deep": (
        "tests/test_security_lab_deep_container.py",
        "test_a_package_goes_in_through_the_product_and_a_checked_report_comes_out",
        "test_a_package_with_nothing_planted_reports_no_finding",
    ),
}


def _container_tools():
    """The tools the deployment needs a container for, from their own declaration."""
    data = json.load(open(REQUIREMENTS, encoding="utf-8"))
    return {tool_id for tool_id, row in (data.get("tools") or {}).items()
            if (row or {}).get("runtime") == "container"}


def test_every_positive_control_now_has_a_twin():
    """A positive control with no twin measures half of what it could."""
    container = _container_tools()
    missing = [tool_id for tool_id in controls.CONTROLS
               if not controls.negatives_for(tool_id)
               and not (tool_id in container and tool_id in IMAGE_JOB_PROOFS)]
    assert missing == [], missing


def test_a_container_control_names_both_of_its_sides_in_the_image_job():
    """The two sides exist, and they exist where the tool can run."""
    container = _container_tools()
    for tool_id, (path, positive, negative) in IMAGE_JOB_PROOFS.items():
        assert tool_id in container, (
            "%s is proven in the image job but is not declared as needing a container"
            % tool_id)
        text = open(os.path.join(ROOT, path), encoding="utf-8").read()
        assert ("def %s(" % positive) in text, (
            "%s: the firing side is not in %s any more" % (tool_id, path))
        assert ("def %s(" % negative) in text, (
            "%s: the silent side is not in %s any more" % (tool_id, path))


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


def _text_of(target):
    """The bytes a tool reads at this target, as text; a URL is not a fixture."""
    if not target:
        return ""
    if os.path.isfile(target):
        with open(target, "rb") as handle:
            return handle.read().decode("utf-8", "replace")
    return target


def _marker_controls():
    return {tool_id: controls.marker_for(tool_id) for tool_id in controls.CONTROLS
            if controls.marker_for(tool_id)}


def test_a_marker_is_absent_from_the_fixture_it_is_supposed_to_prove():
    """A marker the tool can read is not evidence of work: an echo would satisfy it."""
    markers = _marker_controls()
    assert markers, "no control is judged by a marker, so the next assertion is vacuous"
    echoed = [(tool_id, marker) for tool_id, marker in markers.items()
              if marker in _text_of(controls.fixture_for(tool_id))]
    assert echoed == [], (
        "these markers appear in the fixture the tool reads, so a tool that echoed its "
        "input would pass its control: %r" % (echoed,))


def test_every_marker_is_absent_from_its_twin():
    """The twin has to prove the marker absent, not merely that the tool stayed quiet."""
    offenders = []
    for tool_id, marker in _marker_controls().items():
        for twin in controls.negatives_for(tool_id):
            if marker in _text_of(twin):
                offenders.append((tool_id, twin))
    assert offenders == [], (
        "these twins contain the marker their positive side is judged on: %r" % (offenders,))


def test_the_marker_controls_are_counted():
    """How many controls rest on a marker, stated so the count cannot drift quietly.

    A marker is only evidence where the tool transforms its input, which is why the
    count is small and why a control that cannot satisfy the absence test above is
    judged on the list it returns, or on a sentinel bound to a flow, instead of being
    given a marker it cannot prove.
    """
    assert sorted(_marker_controls()) == ["multi_decoder_v2"]
    assert [t for t in controls.CONTROLS if controls.extract_for(t)] == ["url_extractor"]
    assert [t for t in controls.CONTROLS if controls.binds_for(t)] == ["taint_flow"]


def test_a_marker_is_unique_per_control_and_never_empty():
    """Two controls sharing a marker measure one thing twice, and an empty one proves nothing."""
    markers = _marker_controls()
    assert markers, "no control is judged by a marker, so this test would pass vacuously"
    empty = [tool_id for tool_id, marker in markers.items() if not marker.strip()]
    assert empty == [], "these controls declare an empty marker: %r" % (empty,)
    seen = {}
    for tool_id, marker in markers.items():
        assert marker not in seen, (
            "%r is the marker of both %s and %s, so it proves neither"
            % (marker, seen[marker], tool_id))
        seen[marker] = tool_id
    sentinels = [spec["sentinel"] for spec in
                 (controls.binds_for(t) for t in controls.CONTROLS) if spec]
    assert sentinels, "no control is judged by a sentinel, so this assertion is vacuous"
    assert len(set(sentinels)) == len(sentinels), "two controls share a sentinel: %r" % (sentinels,)


def test_the_marker_is_judged_inside_the_field_the_tool_fills():
    """The marker has to be where the work goes, not anywhere in the output."""
    marker = controls.marker_for("multi_decoder_v2")
    inside = controls.judge("multi_decoder_v2", json.dumps({"decoded": {"base64": marker}}))
    assert inside["found"] is True and inside["judged_by"] == "marker", inside
    elsewhere = controls.judge("multi_decoder_v2", json.dumps({"stdout": marker, "decoded": {}}))
    assert elsewhere["found"] is False, "the marker outside the field it is judged in passed"


def test_a_finding_must_bind_the_sentinel_to_a_source_and_a_sink():
    """A finding that names the sentinel without a flow proves nothing about taint."""
    spec = controls.binds_for("taint_flow")
    assert spec, "taint_flow must declare the binding its finding is judged on"

    def finding(**over):
        base = {"rule": spec["rule"],
                "detail": "a value reaches a sink",
                "flow": {"source": spec["source_contains"] + "(\"id\")",
                         "sink": spec["sink_contains"] + "(query)"},
                "evidence": [{"snippet": "query = ... " + spec["sentinel"]}]}
        base.update(over)
        return base

    bound = controls.judge("taint_flow", json.dumps({"findings": [finding()]}))
    assert bound["bound"] is True and bound["judged_by"] == "binds", bound

    no_flow = controls.judge("taint_flow", json.dumps({"findings": [finding(flow=None)]}))
    assert no_flow["bound"] is False, "a finding with no flow was bound"

    no_sentinel = controls.judge("taint_flow", json.dumps({"findings": [{
        "rule": spec["rule"], "flow": {"source": spec["source_contains"], "sink": spec["sink_contains"]}}]}))
    assert no_sentinel["bound"] is False, "a finding without the sentinel was bound"

    wrong_rule = controls.judge("taint_flow", json.dumps({"findings": [finding(rule="other")]}))
    assert wrong_rule["bound"] is False, "a finding under another rule was bound"


def test_the_sentinel_is_absent_from_both_files():
    """The sentinel has to exist in the tainted element and nowhere else."""
    spec = controls.binds_for("taint_flow")
    sentinel = spec["sentinel"]
    positive = _text_of(controls.fixture_for("taint_flow"))
    assert sentinel in positive, "the sentinel is not in the tainted element it marks"
    for twin in controls.negatives_for("taint_flow"):
        assert sentinel not in _text_of(twin), (
            "the sentinel appears in the twin at %s, so the twin is not clean" % (twin,))


def test_an_extractor_is_judged_on_the_list_it_returns_and_not_on_a_substring():
    """Every URL an extractor can report is in the file, so the list is the evidence."""
    wanted = controls.extract_for("url_extractor")
    assert wanted, "url_extractor must declare the list its control holds"
    fixture = _text_of(controls.fixture_for("url_extractor"))

    echo = controls.judge("url_extractor", json.dumps({"urls": [fixture]}))
    assert echo["found"] is False, "an echo of the whole file passed the control"

    listed = controls.judge("url_extractor", json.dumps({"urls": list(wanted)}))
    assert listed["found"] is True and listed["judged_by"] == "extract"

    partial = controls.judge("url_extractor", json.dumps({"urls": [wanted[0]]}))
    assert partial["found"] is False, "one URL of the two is not the list the fixture holds"


def test_the_benchmark_and_the_control_judge_one_run_the_same_way():
    """Two judgements of one run is how a benchmark and a control start disagreeing."""
    wanted = controls.extract_for("url_extractor")
    sample = json.dumps({"results": {"urls": list(wanted)}})
    assert controls.judge("url_extractor", sample)["found"] is True
    assert controls.judge("url_extractor", json.dumps({"results": {"urls": wanted[:-1]}}))["found"] is False
    assert controls.judge("multi_decoder_v2", json.dumps({"decoded": {"base64": "arsenal control"}}))["judged_by"] == "marker"
    assert controls.judge("xss_reflected", json.dumps({"findings": [{"id": 1}]}))["judged_by"] == "finding"
