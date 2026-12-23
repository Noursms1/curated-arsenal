# -*- coding: utf-8 -*-
"""The taint engine is tested by the two ways it can be wrong.

A tool that reports every dangerous-looking call is noise, and a tool that reports
nothing is silence that reads as clean. So the control is one file with four cases
in it - a flow it must find with the path that carried it, a parameterised twin and
a cast it must not report, and a parameter named like input that it must report as a
lead and not as a flow - and a second file where nothing may fire at all.

Every assertion here is about the answer, not about the exit code: the flow has to
come out at the line that carries it, with the source and the names between it and
the sink. A tool that printed "1 finding" would pass a truthiness check and fail
these.
"""
from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "data", "scripts"))

import taint_flow  # noqa: E402

FIXTURES = os.path.join(ROOT, "tests", "fixtures", "taint_flow")
FLOW = os.path.join(FIXTURES, "flow.py")
SAFE = os.path.join(FIXTURES, "safe.py")


def _scan(path):
    return taint_flow.build_report(path)


def _line_of(path, needle, nth=0):
    """The 1-based line number of the nth line containing `needle` in a fixture.

    The expectations are read out of the fixture instead of being typed as numbers:
    a comment added above a case moved every line below it and turned correct
    assertions into failures about line 12, 17, 23 and 33. A number a comment can move
    is not an expectation, it is a copy of the file's layout.
    """
    with open(path, "r", encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    hits = [index + 1 for index, line in enumerate(lines) if needle in line]
    assert len(hits) > nth, "the fixture no longer contains %r (hit %d)" % (needle, nth)
    return hits[nth]


def _by_rule(payload, rule):
    return [item for item in payload["findings"] if item["rule"] == rule]


# --------------------------------------------------------------------------
# The control: the tool fires where it must, and stays silent where it must
# --------------------------------------------------------------------------
def test_the_control_is_declared_and_fires_through_the_harness():
    """The matrix row is only as good as this: the real runner, the real control."""
    from engine import controls

    controls._VERIFIED.clear()
    result = controls.verify("taint_flow", timeout=60)
    assert result["state"] == controls.PROVEN, result
    assert result["fired"] is True


def test_the_flow_is_found_with_the_path_that_carried_it():
    payload = _scan(FLOW)
    flows = [item for item in payload["findings"] if item["basis"] == "source"]
    assert len(flows) == 1, payload["findings"]
    flow = flows[0]
    assert flow["rule"] == "sql_injection"
    assert flow["cwe"] == "CWE-89"
    assert flow["line"] == _line_of(FLOW, "cursor.execute(query)")
    assert flow["function"] == "sql_from_request"
    assert flow["flow"] == {
        "source": "request.args.get",
        "path": ["user_id", "query"],
        "sink": "cursor.execute",
    }


def test_the_parameterised_twin_and_the_cast_stay_silent():
    payload = _scan(FLOW)
    lines = {item["line"] for item in payload["findings"]}
    bound = _line_of(FLOW, "cursor.execute(\"SELECT * FROM accounts WHERE id = ?\"")
    cast = _line_of(FLOW, "LIMIT %d")
    constant = _line_of(FLOW, 'open("/etc/hostname")')
    assert bound not in lines, "the bound parameter was reported"
    assert cast not in lines, "a value cast to int was reported"
    assert constant not in lines, "a constant path was reported"


def test_a_parameter_that_only_looks_like_input_is_a_lead_and_says_so():
    payload = _scan(FLOW)
    leads = [item for item in payload["findings"] if item["basis"] == "name"]
    assert len(leads) == 1, leads
    lead = leads[0]
    assert lead["rule"] == "path_traversal"
    assert lead["confidence"] == "tentative"
    assert lead["flow"] is None
    assert "by its name only" in lead["detail"]
    # The count is kept apart from the flows, so a reader cannot add them up.
    assert payload["results"]["flows"] == 1
    assert payload["results"]["name_only_leads"] == 1


def test_the_safe_file_raises_nothing():
    payload = _scan(SAFE)
    assert payload["findings"] == []
    assert payload["status"] == "completed"
    # Silence is only readable because the coverage travels with it.
    assert payload["results"]["files_read"] == 1


# --------------------------------------------------------------------------
# The ways it was wrong on a real tree, kept as tests
# --------------------------------------------------------------------------
def test_a_byte_order_mark_does_not_hide_a_file(tmp_path):
    """Python runs a file with a BOM; a plain utf-8 decode made one unparseable.

    The first real tree this was pointed at had eight such files, and the largest
    module in it was one of them: the report said "no findings" about a file it
    had never read.
    """
    target = tmp_path / "bom.py"
    target.write_bytes(b"\xef\xbb\xbfimport os\n\n"
                       b"def handler(request):\n"
                       b"    name = request.args.get('n')\n"
                       b"    return open(name).read()\n")
    payload = taint_flow.build_report(str(target))
    assert payload["results"]["unparsed"] == []
    assert [item["rule"] for item in payload["findings"]] == ["path_traversal"]
    assert payload["findings"][0]["basis"] == "source"


def test_a_list_form_subprocess_is_an_argument_and_not_a_shell(tmp_path):
    """`[python, path] + argv` keeps the shell out; calling it shell injection is wrong.

    The first real tree had this call in its largest module and the coarse rule
    reported it as command injection. It is a flow, and it is a different class.
    """
    target = tmp_path / "runner.py"
    target.write_text(
        "import subprocess, sys\n\n"
        "def run(request):\n"
        "    body = request.get_json(silent=True) or {}\n"
        "    extra = body.get('args', '').split()\n"
        "    return subprocess.run([sys.executable, 'tool.py'] + extra)\n",
        encoding="utf-8")
    payload = taint_flow.build_report(str(target))
    rules = [item["rule"] for item in payload["findings"]]
    assert rules == ["argument_injection"], payload["findings"]
    assert payload["findings"][0]["flow"]["path"] == ["body", "extra"]


def test_a_shell_string_is_still_command_injection(tmp_path):
    target = tmp_path / "shell.py"
    target.write_text(
        "import os\n\n"
        "def ping(request):\n"
        "    host = request.args.get('host')\n"
        "    os.system('ping -c 1 ' + host)\n",
        encoding="utf-8")
    payload = taint_flow.build_report(str(target))
    assert [item["rule"] for item in payload["findings"]] == ["command_injection"]


# --------------------------------------------------------------------------
# Silence has to be measurable
# --------------------------------------------------------------------------
def test_a_file_that_cannot_be_parsed_is_reported_not_counted_as_clean(tmp_path):
    target = tmp_path / "broken.py"
    target.write_text("def oops(:\n", encoding="utf-8")
    payload = taint_flow.build_report(str(target))
    assert payload["status"] == "completed"
    assert payload["results"]["files_read"] == 1
    assert payload["results"]["unparsed"], "a file that did not parse was not reported"
    assert payload["diagnostics"], "the report has to carry what did not run"
    assert "could not be read or parsed" in payload["summary"]


def test_a_missing_path_is_not_checked_rather_than_clean():
    payload = taint_flow.build_report(os.path.join(FIXTURES, "no-such-file.py"))
    assert payload["status"] == "not_checked"
    assert payload["findings"] == []
    assert payload["error"]


def test_a_directory_walk_reports_what_it_read():
    payload = _scan(FIXTURES)
    assert payload["results"]["files_in_scope"] == 2
    assert payload["results"]["files_read"] == 2
    assert payload["results"]["flows"] == 1
    assert payload["results"]["name_only_leads"] == 1
    assert payload["results"]["sanitiser_model"] == ["int", "float", "bool"]


def test_the_report_is_deterministic():
    first = _scan(FIXTURES)["findings"]
    second = _scan(FIXTURES)["findings"]
    assert first == second
    keys = [(item["file"], item["line"], item["column"], item["rule"]) for item in first]
    assert keys == sorted(keys)
