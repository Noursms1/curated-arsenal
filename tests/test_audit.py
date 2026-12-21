# -*- coding: utf-8 -*-
"""The run record: one line per run, no secrets, written even without a volume."""
from __future__ import annotations

import json
import os

from engine import audit


def _record(**overrides):
    payload = dict(
        scan_id="scan_abc",
        key_label="test-caller",
        program="any-program",
        scope_entry="*.any-program.test",
        verification="attested",
        attested_by="test-caller",
        tool_id="crtsh",
        tool_version="1.0.0",
        target="api.any-program.test",
        status="ok",
        http_status=200,
        verdict="found",
    )
    payload.update(overrides)
    return audit.record_run(**payload)


def test_record_is_written_to_the_file_and_returned(tmp_path):
    path = tmp_path / "runs.jsonl"
    os.environ["ARSENAL_RUN_LOG"] = str(path)
    try:
        record = _record()
    finally:
        os.environ.pop("ARSENAL_RUN_LOG", None)
    assert record["verification"] == "attested"
    lines = path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    stored = json.loads(lines[0])
    assert stored["scan_id"] == "scan_abc"
    assert stored["program"] == "any-program"
    assert stored["scope_entry"] == "*.any-program.test"
    assert stored["key_label"] == "test-caller"
    assert stored["attested_by"] == "test-caller"


def test_record_goes_to_stderr_when_no_file_is_configured(capsys):
    os.environ.pop("ARSENAL_RUN_LOG", None)
    _record(scan_id="scan_xyz")
    captured = capsys.readouterr()
    assert "scan_xyz" in captured.err


def test_record_never_carries_a_secret(tmp_path):
    path = tmp_path / "runs.jsonl"
    os.environ["ARSENAL_RUN_LOG"] = str(path)
    try:
        _record()
    finally:
        os.environ.pop("ARSENAL_RUN_LOG", None)
    body = path.read_text(encoding="utf-8")
    assert "sha256" not in body
    assert "key-" not in body


def test_unwritable_log_path_does_not_raise(monkeypatch):
    monkeypatch.setenv("ARSENAL_RUN_LOG", "/proc/nope/runs.jsonl")
    record = _record(scan_id="scan_2")
    assert record["scan_id"] == "scan_2"
