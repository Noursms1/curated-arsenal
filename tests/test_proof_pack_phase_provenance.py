"""A phase's seconds are evidence only on the machine that produced the record.

A pack that prints a timing taken on someone's workstation, inside a document about a
run on a runner, puts a number without provenance where a reader will take it for the
run's own. These tests hold the rule from both sides: a phase measured elsewhere does
not print and is not in the total, and a phase measured on the record's machine does.
"""

import importlib.util
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine import proof_pack  # noqa: E402


def _builder():
    path = os.path.join(ROOT, "scripts", "build_proof_pack_sample.py")
    spec = importlib.util.spec_from_file_location("build_proof_pack_sample_prov", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_a_phase_measured_elsewhere_does_not_print_and_is_not_in_the_total():
    builder = _builder()
    phases = [
        {"phase": "intake (hash the supplied files)", "seconds": 0.25,
         "machine": "workstation:someone-else"},
        {"phase": "local run (one intent from the harness on an emulator)", "seconds": 11.64,
         "machine": "runner"},
    ]
    kept = builder.phases_for_record(phases, "runner")
    intake, local = kept
    assert intake["seconds"] is None
    assert intake["measured_elsewhere_seconds"] == 0.25
    assert "workstation:someone-else" in intake["why"]
    assert "runner" in intake["why"]
    assert local["seconds"] == 11.64 and local["machine"] == "runner"

    total = sum(phase["seconds"] for phase in kept if phase.get("seconds") is not None)
    assert total == 11.64


def test_an_unknown_record_origin_matches_no_machine():
    builder = _builder()
    assert builder.record_machine({"source": {"run":
                                              "https://github.com/o/r/actions/runs/1"}}) == "runner"
    assert builder.record_machine({"source": {"run": ""}}) == "unknown"
    assert builder.record_machine({}) == "unknown"

    kept = builder.phases_for_record(
        [{"phase": "intake", "seconds": 1.0, "machine": "workstation:x"}], "unknown")
    assert kept[0]["seconds"] is None


def test_the_rendered_pack_says_where_an_excluded_number_came_from():
    """The document itself carries the exclusion, not only the JSON."""
    builder = _builder()
    # Pinned so the test means the same thing on a runner and on a desk.
    builder.machine = lambda: "workstation:test-box"
    pack = builder.build_pack()
    rendered = proof_pack.render(pack)
    assert "not measured on the run's machine" in rendered
    assert "workstation:test-box" in rendered
    assert "Not in that number:" in rendered
    # The record's own measurement survives, because it was measured on the runner.
    local = next(phase for phase in pack["time"]["phases"]
                 if phase["phase"].startswith("local run"))
    assert local["machine"] == "runner"
    assert local["seconds"] is not None
