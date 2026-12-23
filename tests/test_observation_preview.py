# -*- coding: utf-8 -*-
"""The review screen is a preview, bound to its inputs, and never a verdict."""
from __future__ import annotations

import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine.observation import pins, preview  # noqa: E402

INPUTS = {"target": "https://in-scope.test/", "class": "open_redirect", "claim": "reflected"}


def make(inputs=None):
    return preview.build(inputs or INPUTS, {"state": "cannot_determine"},
                         engine_version=pins.engine_version(), at="2026-12-23T18:00:00Z")


def test_a_preview_says_it_is_not_a_verdict():
    record = make()
    assert record["is_a_verdict"] is False
    with pytest.raises(preview.PreviewIsNotVerdict):
        preview.refuse_as_verdict(record)


def test_a_preview_holds_while_its_inputs_hold():
    record = make()
    assert preview.current(record, INPUTS) is True
    assert preview.stale_reason(record, INPUTS) is None


def test_changing_an_input_makes_the_preview_stale():
    record = make()
    changed = dict(INPUTS, claim="something else")
    assert preview.current(record, changed) is False
    assert "input" in preview.stale_reason(record, changed)


def test_changing_the_engine_makes_the_preview_stale(monkeypatch):
    record = make()
    monkeypatch.setattr(pins, "engine_version", lambda: "sha256:" + "b" * 64)
    assert preview.current(record, INPUTS) is False
    assert "engine" in preview.stale_reason(record, INPUTS)
