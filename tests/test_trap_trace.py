# -*- coding: utf-8 -*-
"""The trace format: order, chain, fingerprints, and what may be carried forward.

The pair that matters here is the actor test: the same trace, with the actor field
changed and nothing else, is upgradable or not. That is what shows the refusal is
the missing attribution rather than the absence of a touch.
"""
from __future__ import annotations

import json
import os

import pytest

from engine import trap_trace


def _start(path, *, trap_id="trap-1", driver="driver-7"):
    head = trap_trace.envelope(trace_id="trace-1", trap_id=trap_id,
                               hypothesis_id="H-1", environment="local_container",
                               driver=driver, scope_ref="local")
    trap_trace.write(path, head)
    return head


def _three_events(path, *, actor="driver"):
    trap_trace.append(path, trap_trace.event(source="driver", kind="plant",
                                             actor="driver", ts_host_ns=1))
    trap_trace.append(path, trap_trace.event(source="trap", kind="touch", actor=actor,
                                             correlation={"canary": "hmac:9f2c"},
                                             ts_host_ns=2))
    trap_trace.append(path, trap_trace.event(source="egress", kind="egress_out",
                                             actor="target", effect="request left the service",
                                             ts_host_ns=3))


# ------------------------------------------------------------------- the chain
def test_a_clean_chain_verifies(tmp_path):
    path = str(tmp_path / "trace.jsonl")
    _start(path)
    _three_events(path)

    result = trap_trace.verify(path)
    assert result["ok"] is True, result
    assert result["events"] == 3
    assert result["broken_at"] is None


def test_a_tampered_event_is_named_by_the_verifier(tmp_path):
    """An edited event is a broken link with a number, not a suspicion."""
    path = str(tmp_path / "trace.jsonl")
    _start(path)
    _three_events(path)

    lines = open(path, encoding="utf-8").read().splitlines()
    row = json.loads(lines[2])
    row["effect"] = "nothing to see here"
    lines[2] = json.dumps(row)
    open(path, "w", encoding="utf-8").write("\n".join(lines) + "\n")

    result = trap_trace.verify(path)
    assert result["ok"] is False
    assert result["broken_at"] == 2
    assert result["reason"] == "hash_mismatch"


def test_a_removed_event_is_a_sequence_gap(tmp_path):
    path = str(tmp_path / "trace.jsonl")
    _start(path)
    _three_events(path)
    lines = open(path, encoding="utf-8").read().splitlines()
    del lines[2]
    open(path, "w", encoding="utf-8").write("\n".join(lines) + "\n")

    result = trap_trace.verify(path)
    assert result["ok"] is False
    assert result["reason"] == "sequence_gap"


def test_a_trace_is_not_rewritten(tmp_path):
    path = str(tmp_path / "trace.jsonl")
    head = _start(path)
    with pytest.raises(trap_trace.TraceError):
        trap_trace.write(path, head)


# --------------------------------------------------------------- the actor rule
def test_an_unknown_actor_trace_is_not_upgradable(tmp_path):
    """A touch nobody is attributed to is a signal to investigate, not evidence."""
    path = str(tmp_path / "trace.jsonl")
    _start(path)
    _three_events(path, actor="unknown")

    result = trap_trace.outcome(path)
    assert result["chain_ok"] is True
    assert result["upgradable"] is False
    assert result["reason"] == "unattributed_touch"


def test_the_same_trace_with_a_named_actor_is_upgradable(tmp_path):
    """The control: the actor field is what decides, not the absence of a touch."""
    path = str(tmp_path / "trace.jsonl")
    _start(path)
    _three_events(path, actor="driver")

    result = trap_trace.outcome(path)
    assert result["upgradable"] is True, result
    assert result["reason"] == "attributed_effect_recorded"


def test_a_touch_with_no_effect_is_not_upgradable(tmp_path):
    path = str(tmp_path / "trace.jsonl")
    _start(path)
    trap_trace.append(path, trap_trace.event(source="trap", kind="touch", actor="driver",
                                             ts_host_ns=1))
    result = trap_trace.outcome(path)
    assert result["upgradable"] is False
    assert result["reason"] == "no_effect_recorded"


def test_a_trace_with_no_touch_is_not_upgradable(tmp_path):
    path = str(tmp_path / "trace.jsonl")
    _start(path)
    trap_trace.append(path, trap_trace.event(source="driver", kind="plant", actor="driver",
                                             ts_host_ns=1))
    result = trap_trace.outcome(path)
    assert result["upgradable"] is False
    assert result["reason"] == "no_touch"


# ------------------------------------------------------------- the value itself
def test_a_value_is_recorded_as_a_fingerprint_not_as_itself():
    value = "arsenal-canary-2f9c1e"
    record = trap_trace.record_value(value, "key-in-the-vault")

    assert value not in json.dumps(record)
    assert record["fingerprint"] == trap_trace.fingerprint(value, "key-in-the-vault")
    assert record["fingerprint"] != trap_trace.fingerprint(value, "another-key")
    assert record["length"] == len(value)


def test_a_fingerprint_without_a_key_is_refused():
    """A digest of a secret is a verifier; the key is what closes the guess space."""
    with pytest.raises(ValueError):
        trap_trace.fingerprint("value", "")


# ---------------------------------------------------------------- the clock rule
def test_an_event_without_a_host_clock_is_marked_unanchored(tmp_path):
    path = str(tmp_path / "trace.jsonl")
    _start(path)
    trap_trace.append(path, trap_trace.event(source="trap", kind="touch", actor="driver"))

    result = trap_trace.verify(path)
    assert result["ok"] is True
    assert result["unanchored"] == [1]


def test_an_unknown_kind_or_actor_is_refused_by_the_format():
    with pytest.raises(ValueError):
        trap_trace.event(source="trap", kind="polite_knock", actor="driver")
    with pytest.raises(ValueError):
        trap_trace.event(source="trap", kind="touch", actor="somebody")
    with pytest.raises(ValueError):
        trap_trace.event(source="satellite", kind="touch", actor="driver")
