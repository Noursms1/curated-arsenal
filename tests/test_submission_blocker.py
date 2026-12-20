"""Controls for the submission-blocker diagnosis.

The module's whole value is that it will not give one confident answer where several
rules fit, and that it never presents an unconfirmed rule as a documented one.
"""

import os

from engine import submission_blocker as sb


def test_control_1_low_signal_with_trial_used_ranks_the_allowance():
    out = sb.diagnose({"signal_low": True, "trial_reports_used": True})
    ids = [c["rule_id"] for c in out["causes"]]
    assert "trial_report_allowance" in ids
    assert out["verdict"] in ("multiple_possible", "one_possible")


def test_control_2_two_rules_fitting_is_never_one_diagnosis():
    out = sb.diagnose({"signal_low": True, "trial_reports_used": True, "program_requires_signal": True})
    assert len(out["causes"]) >= 2
    assert out["verdict"] == "multiple_possible"
    assert "not a diagnosis" in out["warning"]


def test_control_3_unconfirmed_rule_is_labelled_unconfirmed():
    out = sb.diagnose({"submitted_many_today": True})
    cause = [c for c in out["causes"] if c["rule_id"] == "rate_limit_cooldown"][0]
    assert cause["status"] == "unconfirmed"
    assert cause["note"]


def test_control_4_no_matching_symptom_returns_insufficient_not_a_guess():
    out = sb.diagnose({"something_else": True})
    assert out["causes"] == []
    assert out["verdict"] == "insufficient"
    assert "exact refusal text" in out["next_step"]


def test_second_account_is_always_named_as_the_wrong_move():
    out = sb.diagnose({"considering_another_account": True})
    assert out["causes"][0]["rule_id"] == "second_account_evasion"
    assert "never" in out["never"].lower()


def test_every_rule_declares_a_status_and_nothing_is_silently_documented():
    for r in sb.RULES:
        assert r["status"] in ("documented", "unconfirmed")
        assert r["confirm_with"]
        assert r["next_step"]
    unconfirmed = [r["id"] for r in sb.RULES if r["status"] == "unconfirmed"]
    assert "signal_calculation" in unconfirmed
    assert "rate_limit_cooldown" in unconfirmed


def test_it_needs_no_key_and_makes_no_requests():
    assert sb.REQUESTS == 0
    src = open(os.path.join(os.path.dirname(sb.__file__), "submission_blocker.py")).read()
    for banned in ("urllib", "import requests", "api.hackerone.com", "vault"):
        assert banned not in src, banned
