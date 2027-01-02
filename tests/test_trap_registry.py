# -*- coding: utf-8 -*-
"""The register: armed only through the gate, burned on touch, and disarmed by a person.

The store here is a dictionary rather than the deployment's store, because what is
under test is the life cycle and not Redis. The store interface is the same one run
history and the OAST registration use, so a passing test says the module speaks the
interface the deployment provides.
"""
from __future__ import annotations

import copy

from engine import trap


class _Store:
    """The two methods every state store in this tree provides."""

    kind = "file"

    def __init__(self):
        self.doc = None
        self.saves = 0

    def load_doc(self):
        return self.doc

    def save_doc(self, doc):
        self.doc = doc
        self.saves += 1


def _record(**overrides):
    record = {
        "kind": "canary",
        "environment": "local_container",
        "hypothesis_id": "H-1",
        "hypothesis": {
            "entry_surface": "POST /api/import",
            "gap": "the destination is not checked before the fetch",
            "precondition": "a signed-in test account inside the environment",
            "effect": "the service fetches a URL it was given",
            "invariant": "no request leaves the service's own scope",
        },
        "approved_by": "nour",
        "planted_at": "2027-01-02T18:00:00+00:00",
        "expires_at": "2027-01-03T18:00:00+00:00",
        "kill_switch": "ks-1",
        "control_ref": "control-1",
        "rate_cap": {"max_events": 10, "events_per_minute": 2},
        "single_use": True,
        "canary_fingerprint": "hmac:9f2c",
        "scope_ref": "local",
    }
    record.update(overrides)
    return record


def test_a_registered_trap_is_armed_and_named():
    store = _Store()
    result = trap.register(_record(), store=store)

    assert result["ok"] is True, result
    row = result["trap"]
    assert row["state"] == "armed"
    assert row["trap_id"].startswith("trap-")
    assert row["approved_by"] == "nour"
    assert store.doc["traps"][0]["trap_id"] == row["trap_id"]
    assert [event["kind"] for event in store.doc["events"]] == ["arm"]


def test_a_refused_record_is_not_stored():
    store = _Store()
    result = trap.register(_record(approved_by="agent"), store=store)

    assert result["ok"] is False
    assert result["refusals"] == ["approver_not_a_person"]
    assert store.doc is None, "a refused record reached the register"


def test_a_single_use_canary_is_burned_by_its_first_touch():
    store = _Store()
    trap_id = trap.register(_record(), store=store)["trap"]["trap_id"]

    first = trap.note_touch(trap_id, actor="target", effect="fetched", store=store)
    assert first["ok"] is True
    assert first["state"] == "fired"
    assert first["touches"] == 1

    second = trap.note_touch(trap_id, actor="target", effect="fetched again", store=store)
    assert second["ok"] is False
    assert second["reason"] == "trap_fired"
    assert second["touches"] == 1, "a burned canary counted a second touch"


def test_an_agent_cannot_disarm_a_trap():
    store = _Store()
    trap_id = trap.register(_record(), store=store)["trap"]["trap_id"]

    refused = trap.disarm(trap_id, by="agent", reason="cleanup", store=store)
    assert refused["ok"] is False
    assert refused["reason"] == "not_a_person"
    assert trap.load(trap_id, store=store)["state"] == "armed"

    no_reason = trap.disarm(trap_id, by="nour", reason="", store=store)
    assert no_reason["reason"] == "no_reason"

    done = trap.disarm(trap_id, by="nour", reason="hypothesis answered", store=store)
    assert done["ok"] is True
    assert done["trap"]["state"] == "disarmed"
    assert done["trap"]["disarmed_by"] == "nour"


def test_the_kill_switch_disarms_every_armed_trap():
    store = _Store()
    first = trap.register(_record(), store=store)["trap"]["trap_id"]
    second = trap.register(_record(), store=store)["trap"]["trap_id"]
    trap.disarm(second, by="nour", reason="answered", store=store)
    third = trap.register(_record(), store=store)["trap"]["trap_id"]

    refused = trap.kill_all(by="system", reason="something is wrong", store=store)
    assert refused["ok"] is False
    assert trap.load(first, store=store)["state"] == "armed"

    pulled = trap.kill_all(by="nour", reason="something is wrong", store=store)
    assert pulled["ok"] is True
    assert sorted(pulled["disarmed"]) == sorted([first, third])
    for trap_id in (first, second, third):
        assert trap.load(trap_id, store=store)["state"] == "disarmed"


def test_a_trap_past_its_date_refuses_a_touch():
    store = _Store()
    trap_id = trap.register(_record(), store=store)["trap"]["trap_id"]

    expired = trap.expire_due(store=store, now="2027-01-04T00:00:00+00:00")
    assert expired["expired"] == [trap_id]

    refused = trap.note_touch(trap_id, actor="target", store=store)
    assert refused["ok"] is False
    assert refused["reason"] == "trap_expired"


def _verifier(**overrides):
    record = _record(kind="fake_verifier", single_use=False, canary_fingerprint="")
    record["value_proof"] = {"kind": "fake_processor"}
    record["dataset"] = {"provenance": "generated"}
    record.update(overrides)
    return record


def test_a_trap_that_reaches_its_event_cap_stops_answering():
    store = _Store()
    trap_id = trap.register(_verifier(rate_cap={"max_events": 2, "events_per_minute": 1}),
                            store=store)["trap"]["trap_id"]

    assert trap.note_touch(trap_id, actor="target", store=store)["state"] == "armed"
    second = trap.note_touch(trap_id, actor="target", store=store)
    assert second["state"] == "expired"
    assert trap.note_touch(trap_id, actor="target", store=store)["reason"] == "trap_expired"


def test_an_unknown_trap_and_an_unknown_actor_are_refused():
    store = _Store()
    assert trap.note_touch("trap-nobody", actor="target", store=store)["reason"] == "unknown_trap"
    trap_id = trap.register(_record(), store=store)["trap"]["trap_id"]
    assert trap.note_touch(trap_id, actor="somebody", store=store)["reason"] == "unknown_actor"


def test_the_status_counts_are_computed_from_the_rows():
    store = _Store()
    armed = trap.register(_record(), store=store)["trap"]["trap_id"]
    fired = trap.register(_record(), store=store)["trap"]["trap_id"]
    trap.note_touch(fired, actor="target", store=store)

    status = trap.status(store=store)
    assert status["traps"] == 2
    assert status["by_state"] == {"armed": 1, "fired": 1, "expired": 0, "disarmed": 0}
    assert status["touches"] == 1
    assert status["events"] >= 3
    assert armed in [row["trap_id"] for row in trap.traps(store=store)]


def test_the_system_can_halt_acceptance_without_a_person():
    """The emergency stop has to work when nobody is at a keyboard.

    Disarming is a person's act because it ends a trap. A halt ends nothing: it stops
    planting and stops accepting touches, and the system is allowed to pull it.
    """
    store = _Store()
    trap_id = trap.register(_record(), store=store)["trap"]["trap_id"]

    pulled = trap.halt(reason="the environment is not behaving", store=store)
    assert pulled["ok"] is True
    assert pulled["halt"]["by"] == "system"
    assert trap.halted(store=store)["reason"] == "the environment is not behaving"

    planting = trap.register(_record(), store=store)
    assert planting["ok"] is False
    assert planting["refusals"] == ["halted"]

    touching = trap.note_touch(trap_id, actor="target", store=store)
    assert touching["ok"] is False
    assert touching["reason"] == "halted"

    no_reason = trap.halt(reason="", store=store)
    assert no_reason["reason"] == "no_reason"


def test_a_halt_changes_no_trap_and_no_recorded_event():
    """The control: a halt stops what comes next and leaves what is there exactly as it is."""
    store = _Store()
    first = trap.register(_record(), store=store)["trap"]["trap_id"]
    second = trap.register(_record(), store=store)["trap"]["trap_id"]
    trap.note_touch(first, actor="target", effect="fetched", store=store)

    before = copy.deepcopy(store.doc)
    trap.halt(reason="stop", store=store)
    after = store.doc

    assert after["traps"] == before["traps"], "a halt edited a trap row"
    assert after["events"][:len(before["events"])] == before["events"], (
        "a halt edited or removed a recorded event")
    assert after["events"][-1]["kind"] == "halt"
    assert after["events"][-1]["by"] == "system"
    assert after["events"][-1]["reason"] == "stop"
    assert trap.load(first, store=store)["state"] == "fired"
    assert trap.load(second, store=store)["state"] == "armed"


def test_resuming_is_a_persons_act():
    store = _Store()
    trap.halt(reason="stop", store=store)

    refused = trap.resume(by="agent", reason="carry on", store=store)
    assert refused["reason"] == "not_a_person"
    assert trap.halted(store=store) is not None

    resumed = trap.resume(by="nour", reason="checked, carry on", store=store)
    assert resumed["ok"] is True
    assert trap.halted(store=store) is None
    assert trap.register(_record(), store=store)["ok"] is True
