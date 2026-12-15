# -*- coding: utf-8 -*-
"""The response contract: envelope keys, timestamps, one severity enum."""
from __future__ import annotations

import re

import pytest

from engine import contract

ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")

REQUIRED_KEYS = (
    "api_version",
    "scan_id",
    "started_at",
    "finished_at",
    "duration_ms",
    "tool_id",
    "tool_version",
    "status",
    "authorization",
    "error",
    "result",
    "meta",
)


def test_isoformat_is_utc_with_milliseconds_and_z():
    assert ISO_RE.match(contract.isoformat(contract.utc_now()))


def test_scan_id_is_unique_and_prefixed():
    first = contract.new_scan_id()
    second = contract.new_scan_id()
    assert re.match(r"^scan_[0-9a-f]{32}$", first)
    assert first != second


def test_envelope_has_every_required_key():
    payload = contract.envelope(
        scan_id="scan_abc", started_at=contract.utc_now(), tool_id="t", tool_version="1.0.0"
    )
    for key in REQUIRED_KEYS:
        assert key in payload, key
    assert payload["status"] == "ok"
    assert payload["authorization"] is None
    assert payload["error"] is None


def test_envelope_rejects_unknown_status():
    with pytest.raises(ValueError):
        contract.envelope(scan_id="s", started_at=contract.utc_now(), status="fine")


def test_error_codes_are_closed():
    with pytest.raises(ValueError):
        contract.error("made_up", "nope")
    assert contract.error("scope_denied", "no")["code"] == "scope_denied"


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("Low", "low"),
        ("LOW", "low"),
        (" high ", "high"),
        ("Critical", "critical"),
        ("Informational", "info"),
        ("safe", "info"),
        ("none", "unknown"),
        ("", "unknown"),
        (None, "unknown"),
        (7, "unknown"),
        ("\U0001F7E2 \u0622\u0645\u0646", "info"),
        ("\U0001F7E1 \u0645\u0646\u062e\u0641\u0636", "low"),
        (
            "\U0001F7E0 \u0645\u062a\u0648\u0633\u0637 \u0627\u0644\u062e\u0637\u0648\u0631\u0629",
            "medium",
        ),
        ("\U0001F534 \u062e\u0637\u064a\u0631", "critical"),
        ("\u0639\u0627\u0644\u064a\u0629", "high"),
        ("High severity", "high"),
    ],
)
def test_severity_aliases_are_canonical(raw, expected):
    assert contract.canonical_severity(raw) == expected


def test_normalize_payload_rewrites_severity_fields_only():
    payload = {
        "level": "\U0001F534 \u062e\u0637\u064a\u0631",
        "severity": "High",
        "findings": [{"severity": "\U0001F7E1 \u0645\u0646\u062e\u0641\u0636", "name": "x"}],
        "notes": "\u0645\u0644\u0627\u062d\u0638\u0629 \u0628\u0627\u0644\u0639\u0631\u0628\u064a\u0629",
    }
    out = contract.normalize_payload(payload)
    assert out["level"] == "critical"
    assert out["severity"] == "high"
    assert out["findings"][0]["severity"] == "low"
    assert out["notes"] == payload["notes"]


def test_every_severity_value_is_in_the_enum():
    for raw in ("\U0001F534 \u062e\u0637\u064a\u0631", "weird", "Moderate"):
        assert contract.canonical_severity(raw) in contract.SEVERITIES
