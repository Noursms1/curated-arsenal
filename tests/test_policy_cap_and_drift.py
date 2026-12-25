# -*- coding: utf-8 -*-
"""The cap that was too small, and the version signal that says a reading is stale.

Two claims: a policy longer than 20,000 characters is read rather than cut, because 25 of
the 427 open programs published one; and a verdict is true for one policy version, so the
platform's own version list is the formal way to know it moved.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from engine import hackerone_api, policy_read, program_rules, step_policy

# the longest policy seen on 24 Dec 2026: 30 programs over 20,000 across the 592 the
# account can see, the longest being `files` at 77,215
LONGEST_SEEN = 77215


def test_the_cap_clears_the_longest_policy_seen_with_headroom():
    assert hackerone_api.POLICY_LIMIT > LONGEST_SEEN, hackerone_api.POLICY_LIMIT
    # about 1.7x headroom: sized to what has been seen plus room to grow, not to a
    # number chosen for its shape
    assert hackerone_api.POLICY_LIMIT >= 1.5 * LONGEST_SEEN, hackerone_api.POLICY_LIMIT
    assert hackerone_api.POLICY_LIMIT < 4 * LONGEST_SEEN


def test_a_sentence_past_the_old_cap_is_read_now():
    """The defect in one sentence: a permission after character 20,000 read as silence."""
    filler = "This paragraph is about the programme and its history. " * 500  # ~27,500
    sentence = "Automated scanning is welcome. Stay under 5 requests per second."
    text = filler + sentence
    assert len(filler) > 20000

    cut = policy_read.PolicyRead(program="acme", text=text[:20000], truncated=True)
    assert cut.verdict("automated")["status"] != "allowed"

    whole = policy_read.PolicyRead(program="acme", text=text,
                                   truncated=len(text) > hackerone_api.POLICY_LIMIT)
    assert whole.card()["truncated"] is False
    assert whole.verdict("automated")["status"] == "allowed"


def test_a_policy_over_the_cap_still_says_it_was_cut():
    text = "A working proof of concept is required. " * 6000      # ~228,000 characters
    assert len(text) > hackerone_api.POLICY_LIMIT
    cut = text[:hackerone_api.POLICY_LIMIT]
    reader = policy_read.PolicyRead(program="acme", text=cut, truncated=True)
    assert reader.card()["truncated"] is True


STORED = {"kind": policy_read.VERSION_POLICY, "id": "v1",
          "created_at": "2026-12-22T15:27:00Z", "sha256": "a"}


def test_a_new_version_id_makes_a_stored_verdict_stale():
    current = dict(STORED, id="v2", created_at="2026-12-22T15:35:00Z")
    moved = policy_read.drift(STORED, current)
    assert moved["stale"] is True and moved["reason"] == "a new policy version", moved


def test_a_moved_created_at_under_the_same_id_is_stale_too():
    current = dict(STORED, created_at="2026-12-22T15:35:00Z")
    moved = policy_read.drift(STORED, current)
    assert moved["stale"] is True, moved
    assert moved["reason"] == "the same version with a moved created_at", moved


def test_the_same_version_is_not_stale():
    assert policy_read.drift(STORED, dict(STORED))["stale"] is False


def test_without_a_version_list_the_hash_is_the_signal():
    stored = {"kind": policy_read.VERSION_HASH, "id": None, "created_at": None, "sha256": "a"}
    assert policy_read.drift(stored, dict(stored))["stale"] is False
    changed = dict(stored, sha256="b")
    moved = policy_read.drift(stored, changed)
    assert moved["stale"] is True and moved["reason"] == "the policy text changed", moved


def test_a_version_with_nothing_to_compare_reads_stale():
    moved = policy_read.drift({"kind": "unknown"}, {"kind": "unknown"})
    assert moved["stale"] is True, moved
    assert "no id and no hash" in moved["reason"], moved


def _policy_with_ban_past_cap():
    permission = "Automated scanning is welcome. Stay under 5 requests per second. "
    prefix = permission + ("This paragraph is about the programme and its history. " * 3000)
    ban = "DO NOT use automated tools or scanners. Reports as such will be closed as N/A."
    assert len(prefix) > hackerone_api.POLICY_LIMIT
    return prefix + ban, prefix[:hackerone_api.POLICY_LIMIT]


def test_a_cut_policy_cannot_clear_a_run_on_the_part_that_was_read():
    """The prefix permits a run, but a prohibition is wholly past the cap."""
    full, prefix = _policy_with_ban_past_cap()
    assert policy_read.PolicyRead(program="acme", text=full).verdict()["status"] == "blocked"
    assert policy_read.PolicyRead(program="acme", text=prefix).verdict()["status"] == "allowed"
    reader = policy_read.PolicyRead(program="acme", text=prefix, truncated=True)
    verdict = reader.verdict()
    assert verdict["status"] == "unknown", verdict
    assert verdict["reason"] == "policy_truncated", verdict
    assert "explicitly permits" in verdict["message"], verdict
    assert "the rest of the policy was not read" in verdict["message"], verdict
    reading = reader.reading()
    assert reading["value"] == "unstated", reading
    assert reading["state"] == "could_not_tell", reading
    assert reading["truncated"] is True, reading
    card = reader.card()
    assert card["truncated"] is True
    assert reader.item("automated_testing")["state"] == "not_stated"


def test_a_cut_conditional_gate_status_cannot_clear_the_run(monkeypatch):
    """A conditional gate status is distinct from a reading of a prohibition."""
    gate = {"status": "restricted", "automation_reading": {
        "value": "allowed", "rate_condition": "Stay under 5 requests per second."}}
    monkeypatch.setattr(program_rules, "check", lambda *args, **kwargs: gate)
    whole = policy_read.PolicyRead(program="acme", text="Policy condition.")
    cut = policy_read.PolicyRead(program="acme", text="Policy condition.", truncated=True)
    assert whole.verdict()["status"] == "restricted"
    assert cut.verdict()["status"] == "unknown"
    assert cut.verdict()["reason"] == "policy_truncated"
    assert cut.reading()["state"] == "could_not_tell"
    assert cut.reading()["rate_condition"] == gate["automation_reading"]["rate_condition"]


def test_a_prohibition_inside_the_part_that_was_read_still_forbids():
    """Cut or not, a ban that was read is a ban: the guard only ever removes a permission."""
    text = ("DO NOT use automated tools or scanners. Reports as such will be closed as N/A. "
            + ("This paragraph is about the programme and its history. " * 3000))
    assert len(text) > hackerone_api.POLICY_LIMIT
    reader = policy_read.PolicyRead(program="acme",
                                    text=text[:hackerone_api.POLICY_LIMIT], truncated=True)
    verdict = reader.verdict("automated")
    assert verdict["status"] == "blocked", verdict
    assert verdict["reason"] == "automated_scanning_forbidden", verdict


def _run_step():
    return step_policy.step(kind=step_policy.STEP_TOOL_RUN, id="tool_run:dns_enum",
                            tool="dns_enum", target="acme.test", program="acme")


def _record(app, reader):
    step = _run_step()
    inputs = app._panel_for_step(reader=reader, call=None, program="acme",
                                 step=step, tool="dns_enum")
    return reader.step(step, inputs=inputs)


def test_the_live_record_says_the_policy_was_cut():
    import app

    _, prefix = _policy_with_ban_past_cap()
    reader = policy_read.PolicyRead(program="acme", text=prefix, truncated=True)
    reading = _record(app, reader)
    assert reading["verdict"] == step_policy.VERDICT_NOT_STATED, reading
    assert reading["reason_code"] == "policy_truncated", reading
    policy_input = reading["inputs"]["policy"]
    assert policy_input["state"] == "live", policy_input
    assert policy_input["value"]["chars"] == len(prefix), policy_input
    assert policy_input["value"]["truncated"] is True, policy_input
    assert "what was read" in policy_input["note"], policy_input
    assert step_policy.ledger_entry(reading)["policy"]["policy_truncated"] is True


@pytest.mark.parametrize("expected", [True, False, None], ids=["cut", "complete", "unknown"])
def test_profile_only_truncation_reaches_the_record_without_guessing(expected):
    import app

    fetched_at = "2026-12-22T15:27:00Z"
    source = {"fetched_at": fetched_at}
    if expected is not None:
        source["truncated"] = expected
    profile = {"handle": "acme", "source": source}
    with app.app.app_context():
        reader = app._policy_read_for(None, "acme", profile=profile)
        # Use the same handle, time, and request to catch cache collisions between
        # an explicitly complete profile and a legacy one whose status is unknown.
        for other in (True, False, None):
            if other is expected:
                continue
            alternate_source = {"fetched_at": fetched_at}
            if other is not None:
                alternate_source["truncated"] = other
            alternate = app._policy_read_for(
                None, "acme", profile=dict(profile, source=alternate_source))
            assert alternate is not reader
            assert alternate.snapshot()["truncated"] is other
    assert reader.snapshot()["truncated"] is expected
    assert reader.card()["status"] == "profile_only"
    assert reader.card()["truncated"] is expected
    reading = _record(app, reader)
    policy_input = reading["inputs"]["policy"]
    assert policy_input["state"] == "cached", policy_input
    assert policy_input["at"] == fetched_at, policy_input
    assert policy_input["value"]["truncated"] is expected, policy_input
    assert "not from a fresh read" in policy_input["note"], policy_input
    assert ("cut at the reader's character cap" in policy_input["note"]) is (expected is True)
    assert ("character cap is unknown" in policy_input["note"]) is (expected is None)
    assert step_policy.ledger_entry(reading)["policy"]["policy_truncated"] is expected


def test_attestation_does_not_turn_a_cut_policy_into_a_gate_clearance(monkeypatch):
    import app

    _, prefix = _policy_with_ban_past_cap()
    scope = SimpleNamespace(program="acme", policy=prefix, policy_truncated=True)
    monkeypatch.setattr(app, "_policy_versions", lambda *a: [])
    monkeypatch.setattr(app, "_intigriti_conduct_or_deny", lambda *a: None)
    monkeypatch.setattr(app, "_bugcrowd_conduct_or_deny", lambda *a: None)
    with app.app.test_request_context():
        with pytest.raises(app.ApiDenied, match="the rest of the policy was not read"):
            app._policy_gate_or_deny({}, "acme", lambda handle: scope, True,
                                     program_rules.CLASS_AUTOMATED)
