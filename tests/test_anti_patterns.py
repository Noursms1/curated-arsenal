"""Each rule here exists because a case got it wrong first."""
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from engine import anti_patterns as ap

NOW = datetime(2026, 12, 20, 8, 0, tzinfo=timezone.utc)


def test_a_record_with_no_impact_is_informational_however_loud_its_evidence():
    out = ap.classify(impact="nothing", control="proved", proven=True)
    assert out["kind"] == "informational"


def test_an_impact_with_no_control_is_a_signal_not_a_finding():
    assert ap.classify(impact="any site can read the response", control="", proven=True)["kind"] == "signal"
    assert ap.classify(impact="any site can read the response", control="cors-stub", proven=False)["kind"] == "signal"
    assert ap.classify(impact="any site can read the response", control="cors-stub", proven=True)["kind"] == "finding"


def test_a_target_from_an_infostealer_log_is_a_lead_never_a_queued_target():
    out = ap.admit_target("moe.gov.eg", provenance="infostealer", in_scope=True, automation_permitted=True)
    assert out["admitted"] is False and out["state"] == "lead_only"
    assert "lead" in out["reason"]


def test_a_target_must_come_from_the_programs_own_scope_and_permit_automation():
    assert ap.admit_target("a.example", provenance="structured_scope", in_scope=True,
                           automation_permitted=True)["admitted"] is True
    assert ap.admit_target("a.example", provenance="structured_scope", in_scope=False,
                           automation_permitted=True)["state"] == "out_of_scope"
    assert ap.admit_target("a.example", provenance="structured_scope", in_scope=True,
                           automation_permitted=False)["state"] == "blocked_by_policy"


def test_the_counter_counts_proven_items_and_never_matches():
    items = [{"verdict": "finding"}, {"proven": True}, {"verdict": "clean"},
             {"verdict": "unproven"}, {"match": True}, {"kind": "signal"}]
    assert ap.count_proven(items) == 2
    summary = ap.summarise(items)
    assert summary["matched"] == 6 and summary["proven"] == 2
    assert "not a finding count" in summary["sentence"]


def test_evidence_without_a_time_cannot_hold_anything_open():
    out = ap.can_hold_open({}, now=NOW)
    assert out["holds"] is False and out["state"] == "unproven"


def test_stale_evidence_cannot_hold_a_finding_open():
    old = (NOW - timedelta(days=4)).isoformat()
    out = ap.can_hold_open({"observed_at": old}, now=NOW)
    assert out["holds"] is False and out["state"] == "stale"
    fresh = (NOW - timedelta(hours=2)).isoformat()
    assert ap.can_hold_open({"observed_at": fresh}, now=NOW)["holds"] is True


def test_the_gate_downgrades_what_it_cannot_support():
    base = {"impact": "any origin can read it", "control": "cors-stub", "proven": True,
            "observed_at": (NOW - timedelta(hours=1)).isoformat()}
    assert ap.validate_finding(base, now=NOW)["reported_as"] == "finding"
    stale = dict(base, observed_at=(NOW - timedelta(days=10)).isoformat())
    assert ap.validate_finding(stale, now=NOW)["reported_as"] == "lead"
    no_impact = dict(base, impact="none")
    assert ap.validate_finding(no_impact, now=NOW)["reported_as"] == "informational"


def test_a_configuration_seen_once_is_never_reported_as_a_finding():
    # the tequila.kiwi.com record: reflected origin, credentials, public body
    record = {"impact": "a page on that origin could read this public body",
              "control": "", "proven": True,
              "observed_at": (NOW - timedelta(hours=3)).isoformat()}
    assert ap.validate_finding(record, now=NOW)["reported_as"] == "lead"
