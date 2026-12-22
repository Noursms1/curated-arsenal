"""A case file has to outlive the process, or the no-repeat key is a promise it cannot keep.

The (tool, angle, target) key is only as good as the record behind it. These tests hold
two things: the default case path is inside the repository rather than scratch, and a
record written by one process is honoured by the next - the same triple is skipped, a
different target is not.
"""

import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from engine import investigation  # noqa: E402
import investigate as hunt  # noqa: E402


def test_the_default_case_file_is_committed_not_in_scratch(monkeypatch):
    monkeypatch.delenv("ARSENAL_CASES", raising=False)
    path = hunt._default_case_path("https://example.com/")
    resolved = Path(path).resolve()
    assert ROOT in resolved.parents, "a case file in scratch does not survive a restart"
    # What matters is containment in the repository, not the path avoiding one
    # directory: a checkout that lives under the system temp directory is a
    # legitimate working location, and failing there says nothing about whether the
    # case file outlives the process. The check below keeps the original intent - a
    # default that lands in scratch while the repository is somewhere else - without
    # failing when the repository itself is the thing in scratch.
    scratch = Path(tempfile.gettempdir()).resolve()
    if scratch != ROOT and scratch not in ROOT.parents:
        assert scratch not in resolved.parents, (
            "the default case file is in scratch, which does not survive a restart")
    assert resolved.name == "example.com.json"


def test_the_environment_can_still_move_the_case_dir(monkeypatch, tmp_path):
    monkeypatch.setenv("ARSENAL_CASES", str(tmp_path))
    path = hunt._default_case_path("https://example.com:8443/")
    assert path == str(tmp_path / "example.com_8443.json")


def test_a_second_process_skips_the_triple_and_allows_a_different_target(tmp_path):
    path = str(tmp_path / "case.json")
    first = investigation.CaseFile(path, target="https://a.example/")
    first.record("reflected_input", tool="xss_reflected", angle="query parameter",
                 outcome=investigation.CLEAN, pair=True, detail="clean, one request",
                 target="https://a.example/", requests_sent=1)
    first.save()

    # A new object on the same path is what the next run sees: a different process,
    # nothing in memory, everything in the file.
    second = investigation.CaseFile(path, target="https://a.example/")
    assert {"tool": "xss_reflected", "angle": "query parameter", "target": "https://a.example/"} in second.tried("reflected_input")

    ran = []

    def run_one(tool, angle):
        ran.append((tool, angle))
        return {"findings": [], "requests_sent": 1, "paired": True, "proof": None}

    investigation.investigate(
        target="https://a.example/",
        question="reflected_input",
        angles=[
            {"tool": "xss_reflected", "angle": "query parameter"},
            {"tool": "xss_reflected", "angle": "a second parameter the first pass did not carry"},
        ],
        case=second,
        run_one=run_one,
    )
    assert ran == [("xss_reflected", "a second parameter the first pass did not carry")]

    # The same tool and angle on another asset is a new question, not a repeat.
    ran.clear()
    investigation.investigate(
        target="https://b.example/",
        question="reflected_input",
        angles=[{"tool": "xss_reflected", "angle": "query parameter"}],
        case=second,
        run_one=run_one,
    )
    assert ran == [("xss_reflected", "query parameter")]

    saved = json.load(open(path, encoding="utf-8"))
    targets = {a["target"] for a in saved["questions"]["reflected_input"]["attempts"]}
    assert targets == {"https://a.example/", "https://b.example/"}


def test_the_repository_cases_directory_is_where_the_hunt_looks():
    cases = ROOT / "cases"
    assert cases.is_dir(), "the hunt writes here; it has to exist in a fresh clone"
    assert any(cases.glob("*.json")), "the night's case files belong in the repository"
    assert os.path.exists(str(cases / "superhuman.com.json"))
