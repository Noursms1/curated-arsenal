import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from engine import acceptance, evidence_contract as ec

HASH = "a" * 64


def full_record():
    return {
        "evidence": [{"location": "https://a.example/.git/HEAD", "sha256": HASH}],
        "control": {"fired": True, "ref": "tests/test_exposure.py"},
        "context": {"asset": "a.example", "method": "GET", "path": "/.git/HEAD"},
        "reproducibility": {"stored_request": {"method": "GET", "url": "https://a.example/.git/HEAD"},
                            "sha256": HASH},
        "confidence": "firm",  # claimed; the module must recompute it
        "scope": {"authorization": "hackerone:example", "in_scope": True},
        "provenance": {"build": "engine@2026-12-20", "source": "engine.exposure"},
    }


def test_confidence_is_not_an_input_it_is_computed():
    rec = full_record()
    rec.pop("confidence")
    out = ec.validate(rec)
    assert out["ok"] is True and out["confidence"] == "firm"


def test_a_complete_record_passes():
    out = ec.validate(full_record())
    assert out["ok"] is True and out["confidence"] == "firm"


@pytest.mark.parametrize("field", [f for f in ec.REQUIRED if f != "confidence"])
def test_each_missing_field_is_named(field):
    rec = full_record()
    rec.pop(field)
    out = ec.validate(rec)
    assert out["ok"] is False
    assert field in out["missing"]


def test_confidence_is_derived_and_a_self_claim_is_ignored():
    rec = full_record()
    rec["confidence"] = "firm"
    rec["control"] = {"fired": False, "ref": "tests/test_exposure.py"}
    out = ec.validate(rec)
    assert out["confidence"] == "tentative"
    assert out["ok"] is False


def test_evidence_without_a_hash_is_not_evidence():
    rec = full_record()
    rec["evidence"] = [{"location": "https://a.example/x"}]
    assert ec.validate(rec)["ok"] is False


def test_reproducibility_means_stored_not_regenerable():
    rec = full_record()
    rec["reproducibility"] = {"note": "can be regenerated from the script"}
    assert ec.validate(rec)["missing"] == ["reproducibility"]


def test_an_external_target_needs_scope_and_authorization():
    rec = full_record()
    rec["scope"] = {"in_scope": True}
    assert ec.validate(rec, external=True)["ok"] is False
    assert ec.validate(rec, external=False)["ok"] is True


def test_the_pipeline_promotes_only_on_its_stated_condition():
    item = acceptance.record("r1", kind="exposed_file", target="a.example",
                             contract={"control": {"fired": False}})
    assert acceptance.transition(item, acceptance.VALIDATED)["ok"] is False
    item["contract"]["control"] = {"fired": True, "ref": "tests/test_exposure.py"}
    out = acceptance.transition(item, acceptance.VALIDATED)
    assert out["ok"] is True
    refused = acceptance.transition(out["record"], acceptance.ACCEPTED)
    assert refused["ok"] is False and "evidence" in refused["reason"]


def test_a_validated_record_with_a_full_contract_is_accepted():
    item = acceptance.record("r2", kind="exposed_file", target="a.example",
                             contract=full_record())
    item = acceptance.transition(item, acceptance.VALIDATED)["record"]
    out = acceptance.transition(item, acceptance.ACCEPTED)
    assert out["ok"] is True and out["record"]["state"] == acceptance.ACCEPTED


def test_an_illegal_transition_is_refused():
    item = acceptance.record("r3", kind="x", contract=full_record())
    assert acceptance.transition(item, acceptance.ACCEPTED)["ok"] is False


def test_the_counters_read_the_records_and_keep_false_positives_separate():
    recs = [
        {"state": "candidate"}, {"state": "candidate"},
        {"state": "validated"}, {"state": "validated"},
        {"state": "accepted"},
        {"state": "false_positive"}, {"state": "false_positive"}, {"state": "false_positive"},
    ]
    out = acceptance.counters(recs)
    assert out["validated"] == 3 and out["accepted"] == 1
    assert out["false_positives"] == 3 and out["undecided"] == 4
    assert abs(out["acceptance_rate"] - 1/3) < 1e-9


def test_no_accepted_findings_is_a_rate_of_none_not_a_division_by_zero():
    out = acceptance.counters([{"state": "candidate"}])
    assert out["acceptance_rate"] is None
    assert "n/a" in out["sentence"]
